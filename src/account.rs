//! MSC4191 account management page and MSC4312 cross-signing reset flow.
//!
//! Provides:
//! - `GET /account` — renders the account management page
//! - `GET /account/nonce` — server-issued single-use CAIP-122 nonce for a re-auth
//! - `POST /account/wallet` — wallet (CAIP-122) re-auth + action execution
//! - `POST /account/action` — action execution on an existing account session
//! - `POST /account/passkey/start` — start passkey authentication
//! - `POST /account/passkey/finish` — finish passkey auth + action execution

use axum::response::Html;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::Config;
use crate::localpart::resolve_identity;
use crate::oidc::{constant_time_eq, CustomError};
use crate::synapse_client::{DeviceInfo, SynapseClient};
use crate::webauthn as wa;
use siwx_oidc::db::{DBClient, OwnSession, RedisClient, CAIP122_NONCE_TTL_SECS};

// -- Authenticated account-management session ---------------------------------
//
// The account page is a sequence of sensitive actions (list sessions, sign one
// out, view the profile, erase). Requiring a fresh wallet/passkey signature for
// EACH action is the "multiple authentications" defect. Instead, the first
// successful re-auth mints a short-lived session bound to the verified DID; the
// page then executes subsequent actions against `POST /account/action` carrying
// only the session cookie (no new signature) until it expires.
//
// Security: the cookie is HttpOnly + SameSite=Strict + Path=/account and lives
// for [`ACCOUNT_SESSION_TTL`] only. Every action POST must also echo the
// session's CSRF token (defence in depth on top of SameSite=Strict). The session
// is bound to one verified DID and never grants cross-user access.

/// CAIP-122 nonce-store category for account re-auth nonces (C1). The stored
/// binding is the `action` the nonce was minted for, so a signature minted for
/// one action (e.g. `cross_signing_reset`) cannot be replayed for another (e.g.
/// `account_erase`).
pub const CAIP122_NONCE_CATEGORY_ACCOUNT: &str = "account";

/// The Resources audience an account-action CAIP-122 message must name. It embeds
/// the specific `action`, so the signed message is bound to that exact operation
/// (operation binding, defence in depth on top of the action-bound nonce).
fn account_action_resource(config: &Config, action: &str) -> String {
    format!(
        "{}/account?action={}",
        config.base_url.as_str().trim_end_matches('/'),
        action
    )
}

/// Cookie name for the authenticated account-management session.
pub const ACCOUNT_SESSION_COOKIE: &str = "acct_session";
/// How long one re-auth keeps the account page authenticated (seconds).
pub const ACCOUNT_SESSION_TTL: u64 = 600; // 10 minutes

/// A short-lived authenticated account-management session.
#[derive(Serialize, Deserialize)]
pub struct AccountSession {
    /// The verified DID this session acts as.
    pub did: String,
    /// CSRF token that every `/account/action` POST must echo.
    pub csrf: String,
    /// Absolute Unix-seconds expiry (defence in depth on top of the Redis TTL).
    pub exp: i64,
}

/// Mint a fresh account session bound to `did`, store it under the digest of
/// its token ([`OwnSession::Account`], TTL [`ACCOUNT_SESSION_TTL`]), and return
/// `(session_token, csrf_token)`.
pub async fn create_account_session(
    db: &RedisClient,
    did: &str,
) -> Result<(String, String), CustomError> {
    let csrf = Uuid::new_v4().simple().to_string();
    let session = AccountSession {
        did: did.to_string(),
        csrf: csrf.clone(),
        exp: Utc::now().timestamp() + ACCOUNT_SESSION_TTL as i64,
    };
    let json = serde_json::to_string(&session)
        .map_err(|e| anyhow::anyhow!("serialize account session: {e}"))?;
    let token = db
        .create_own_session(OwnSession::Account, did, &json, ACCOUNT_SESSION_TTL)
        .await?;
    Ok((token, csrf))
}

/// Look up a live account session by token, or `None` if it is missing, expired,
/// or unreadable (fail-safe: any failure forces a fresh re-auth).
pub async fn lookup_account_session(db: &RedisClient, token: &str) -> Option<AccountSession> {
    let raw = db
        .lookup_own_session(OwnSession::Account, token)
        .await
        .ok()??;
    let session: AccountSession = serde_json::from_str(&raw).ok()?;
    if session.exp < Utc::now().timestamp() {
        return None;
    }
    Some(session)
}

/// Delete an account session (used after a terminal action like erase/deactivate
/// invalidates the identity it was bound to). Best-effort.
pub async fn destroy_account_session(db: &RedisClient, token: &str) {
    let _ = db.end_own_session(OwnSession::Account, token).await;
}

// -- Request/response types ---------------------------------------------------

#[derive(Deserialize)]
pub struct AccountPageQuery {
    pub action: Option<String>,
    /// MSC4191 target device for `device_view` / `device_delete`.
    #[serde(default)]
    pub device_id: Option<String>,
    #[allow(dead_code)]
    pub id_token_hint: Option<String>,
}

#[derive(Deserialize)]
pub struct AccountWalletRequest {
    pub action: String,
    pub did: String,
    pub message: String,
    pub signature: String,
    /// MSC4191 target device for `device_view` / `device_delete`.
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Deserialize)]
pub struct AccountPasskeyFinishRequest {
    pub action: String,
    /// MSC4191 target device for `device_view` / `device_delete`.
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(flatten)]
    pub credential: serde_json::Value,
}

#[derive(Serialize, Debug)]
pub struct AccountActionResponse {
    pub status: String,
    pub action: String,
    /// CSRF token for the active account session, returned so the page JS can
    /// drive subsequent `POST /account/action` calls without a new signature.
    /// Present only when this response established/continued a session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// What the (re-authenticated) action produced, for the page to render.
    #[serde(flatten)]
    pub outcome: ActionOutcome,
}

/// A successfully re-authenticated action plus the verified DID it ran as, so the
/// route handler can mint the account session cookie.
pub struct AuthedAction {
    pub response: AccountActionResponse,
    pub did: String,
}

/// Body of `POST /account/action`: execute an action using the existing account
/// session (no fresh signature). The session cookie carries the identity; `csrf`
/// must match the session's stored token.
#[derive(Deserialize)]
pub struct AccountActionRequest {
    pub action: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub csrf: Option<String>,
}

/// The result of a successfully executed account action, tagged by `kind` so
/// the account page's client JS can render the appropriate view.
#[derive(Serialize, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionOutcome {
    /// A side-effecting action with nothing to render (cross_signing_reset).
    /// The page shows "Reset approved": the client still publishes the new keys,
    /// and the page asks the window that opened it to do that now
    /// (`notifyOpenerResetApproved` in the page script).
    Completed,
    /// A cross-signing reset whose grant could NOT be confirmed effective.
    ///
    /// The MAS `allow_cross_signing_reset` call returned 2xx, but the post-grant
    /// readback (`has_cross_signing_keys`) could not confirm the reset is in a
    /// state Synapse's `keys/device_signing/upload` gate will honor (e.g. the
    /// readback itself failed, so effectiveness is indeterminate). This is the
    /// TRUTHFUL non-success outcome that replaces the historical unconditional
    /// success banner whenever effectiveness is not established,
    /// so the user is never told a half-applied reset succeeded. Carries
    /// human-readable `guidance` the page renders verbatim.
    ResetUnconfirmed { guidance: String },
    /// The user's identity (profile).
    Profile { did: String, user_id: String },
    /// The user's full device list (devices_list).
    Devices { devices: Vec<DeviceInfo> },
    /// A single device's details (device_view).
    Device { device: DeviceInfo },
    /// Confirmation that a device was signed out (device_delete).
    Deleted { device_id: String },
    /// Confirmation that the account was deactivated (account_deactivate).
    Deactivated,
    /// Confirmation that the account was irreversibly erased (account_erase).
    Erased,
    /// Confirmation that the account was reactivated (account_reactivate).
    Reactivated,
}

// -- Supported actions --------------------------------------------------------

const ACTION_CROSS_SIGNING_RESET: &str = "org.matrix.cross_signing_reset";

/// The two actions this project adds to MSC4191's set. They are not in the
/// Matrix spec, so they carry this project's namespace, not `org.matrix.`,
/// which belongs to matrix.org.
/// Refusal for reactivating an erased account (see `Action::Reactivate`).
const ERASED_NOT_REACTIVATABLE_MSG: &str =
    "This account was erased. An erased account cannot be reactivated.";
/// 503 when the erasure marker cannot be read, so reactivation is refused.
const ERASURE_CHECK_UNAVAILABLE_MSG: &str =
    "The server could not check this account right now. Please try again later.";
/// A step of the shared erase sequence failed other than the tombstone and Synapse: the
/// action is idempotent, so repeating it finishes the job.
const ERASURE_INCOMPLETE_MSG: &str =
    "Erasing the account did not complete; nothing is lost, repeat the request.";
/// 503 when the erasure cannot be recorded, so nothing is erased.
const ERASURE_NOT_RECORDED_MSG: &str =
    "The server could not erase this account right now. It was not erased; please try again later.";

const ACTION_ACCOUNT_ERASE: &str = "io.inblock.account_erase";
const ACTION_ACCOUNT_REACTIVATE: &str = "io.inblock.account_reactivate";

/// The names those two actions were advertised under until 2026-09. Still
/// accepted as aliases for one upgrade cycle, so a client or bookmarked link
/// that learned them keeps working; no longer advertised. Remove after the
/// next release.
const LEGACY_ACTION_ACCOUNT_ERASE: &str = "org.matrix.account_erase";
const LEGACY_ACTION_ACCOUNT_REACTIVATE: &str = "org.matrix.account_reactivate";

/// A normalized MSC4191 account-management action.
///
/// The wire protocol has two generations of action strings: the stable
/// `device_*` set (Matrix v1.18) and the older `session_*` aliases. Both are
/// accepted on input (see [`canonical_action`]) and collapse onto these
/// variants, so the rest of the code only ever reasons about one set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// `org.matrix.profile` — view the account profile/identity.
    Profile,
    /// `org.matrix.devices_list` / `org.matrix.sessions_list`.
    DevicesList,
    /// `org.matrix.device_view` / `org.matrix.session_view` (needs `device_id`).
    DeviceView,
    /// `org.matrix.device_delete` / `org.matrix.session_end` (needs `device_id`).
    DeviceDelete,
    /// `org.matrix.cross_signing_reset` (MSC4312).
    CrossSigningReset,
    /// `org.matrix.account_deactivate`: deactivate the account until the user
    /// reactivates it (keeps profile/media; reversible via [`Action::Reactivate`]).
    AccountDeactivate,
    /// `io.inblock.account_erase` (legacy alias `org.matrix.account_erase`):
    /// irreversibly erase the account (GDPR `erase:true` + Redis identity purge).
    AccountErase,
    /// `io.inblock.account_reactivate` (legacy alias
    /// `org.matrix.account_reactivate`): restore an `erase:false`-deactivated
    /// account. Refused for an erased one (the durable marker, not Synapse).
    Reactivate,
}

/// The full superset of MSC4191 action strings this server advertises in
/// `account_management_actions_supported`, in stable-then-alias order.
///
/// This is the single source of truth: it drives the discovery metadata
/// (`oidc::provider_metadata_value`), page validation, and dispatch
/// ([`canonical_action`]). matrix.org advertises both naming generations and
/// different client versions emit different ones, so we advertise the superset.
pub const SUPPORTED_ACTIONS: &[&str] = &[
    "org.matrix.profile",
    "org.matrix.devices_list",
    "org.matrix.device_view",
    "org.matrix.device_delete",
    ACTION_CROSS_SIGNING_RESET,
    "org.matrix.account_deactivate",
    ACTION_ACCOUNT_ERASE,
    ACTION_ACCOUNT_REACTIVATE,
    // session_* aliases (older naming, accepted for compatibility):
    "org.matrix.sessions_list",
    "org.matrix.session_view",
    "org.matrix.session_end",
];

/// Map an action string (stable `device_*` or legacy `session_*`, and the
/// legacy `org.matrix.` names of erase and reactivate) to its canonical
/// [`Action`]. Returns `None` for unknown/unsupported actions.
pub fn canonical_action(action: &str) -> Option<Action> {
    match action {
        "org.matrix.profile" => Some(Action::Profile),
        "org.matrix.devices_list" | "org.matrix.sessions_list" => Some(Action::DevicesList),
        "org.matrix.device_view" | "org.matrix.session_view" => Some(Action::DeviceView),
        "org.matrix.device_delete" | "org.matrix.session_end" => Some(Action::DeviceDelete),
        ACTION_CROSS_SIGNING_RESET => Some(Action::CrossSigningReset),
        "org.matrix.account_deactivate" => Some(Action::AccountDeactivate),
        ACTION_ACCOUNT_ERASE | LEGACY_ACTION_ACCOUNT_ERASE => Some(Action::AccountErase),
        ACTION_ACCOUNT_REACTIVATE | LEGACY_ACTION_ACCOUNT_REACTIVATE => Some(Action::Reactivate),
        _ => None,
    }
}

/// Parse an account action string, distinguishing an absent action from an
/// unknown one so the client gets an actionable error.
///
/// Element Web's generic "Manage account" entry opens the account page with no
/// `action`, then re-auth POSTs an empty action string; surfacing "Missing
/// action" (rather than "Unsupported action: ") tells the client this is a
/// menu-only page, not a bad action.
fn parse_action(raw: &str) -> Result<Action, CustomError> {
    if raw.is_empty() {
        return Err(CustomError::BadRequest("Missing action".to_string()));
    }
    canonical_action(raw)
        .ok_or_else(|| CustomError::BadRequest(format!("Unsupported action: {}", raw)))
}

/// Sanitize a user-supplied action string for safe HTML interpolation.
fn sanitize_action(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_')
        .take(64)
        .collect()
}

/// Escape a user-supplied device id for safe interpolation into the
/// `data-device-id="..."` HTML attribute, PRESERVING the exact id.
///
/// A character allowlist (the previous approach) corrupts real device ids:
/// matrix-rust-sdk / Element X mint device ids as standard base64, which contain
/// `/`, `+`, and `=`. Stripping those produced a different id, so the MSC4191
/// `device_view` / `device_delete` deep links ("Manage this session") could never
/// match the device — the page showed "That device is not among your active
/// sessions". Escaping the five HTML metacharacters keeps the attribute injection
/// -safe while the browser hands the id back verbatim via `dataset.deviceId`. A
/// length cap bounds pathological input.
fn escape_device_id_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars().take(255) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

// -- Action prerequisites -----------------------------------------------------

fn require_synapse(synapse: Option<&SynapseClient>) -> Result<&SynapseClient, CustomError> {
    synapse.ok_or_else(|| {
        CustomError::BadRequest("This action requires Synapse integration".to_string())
    })
}

fn require_server_name(server_name: Option<&str>) -> Result<&str, CustomError> {
    server_name.filter(|s| !s.is_empty()).ok_or_else(|| {
        CustomError::BadRequest(
            "This action requires the Matrix server_name to be configured".to_string(),
        )
    })
}

fn require_device_id(device_id: Option<&str>) -> Result<&str, CustomError> {
    device_id
        .filter(|d| !d.is_empty())
        .ok_or_else(|| CustomError::BadRequest("This action requires a device_id".to_string()))
}

// -- Cross-signing-reset truthful-success gating ------------------------------
//
// The reset lever is `SynapseClient::allow_cross_signing_reset`, which plants a
// 10-minute, per-user, master-row-scoped UIA-bypass window via Synapse's MAS
// admin endpoint (`UPDATE e2e_cross_signing_keys SET
// updatable_without_uia_before_ms WHERE keytype='master'`). Empirically
// (Synapse 1.154.0):
//
//   - master row exists + window planted  -> `keys/device_signing/upload` OK
//   - NO master row                        -> the upload gate is SKIPPED entirely
//     (`is_cross_signing_setup` is false), so the upload is honored ANYWAY; the
//     `UPDATE` matched 0 rows but that is harmless here.
//   - master row exists + window NOT planted (a genuine Synapse write error) ->
//     the upload still 401s. THIS is the only "allow returned 2xx but the reset
//     is not effective" case, and historically siwx-oidc still rendered SUCCESS
//     because it inspected only its own 2xx.
//
// The MAS call NEVER returns the window timestamp, so siwx-oidc cannot read the
// window back directly. What it CAN read back is master-row presence
// (`has_cross_signing_keys`). [`reset_outcome`] turns `(allow_ok, readback)` into
// a truthful [`ActionOutcome`]: success is rendered ONLY when effectiveness is
// established by the contract above; otherwise a truthful non-success is returned
// (fail-closed), never the success banner.

/// Stable `tracing` target for every cross-signing-reset log line, so a future
/// "reset shown success but upload 401" occurrence is greppable in aggregated
/// logs (the prod logs for the original incident were lost). Grep: `target=cross_signing_reset`.
pub(crate) const CROSS_SIGNING_RESET_LOG_TARGET: &str = "cross_signing_reset";

/// Guidance shown to the user when a cross-signing reset grant could not be
/// confirmed effective (the truthful non-success path). Kept as one constant so
/// the wording is testable and consistent across the wallet/passkey/session
/// re-auth entry points.
pub(crate) const RESET_UNCONFIRMED_GUIDANCE: &str =
    "We could not confirm your encryption identity reset took effect. Your keys were \
     not changed. Please try again in a moment, or contact support if this keeps happening.";

/// The post-grant readback of the user's master cross-signing key, the load-bearing
/// input to [`reset_outcome`]. Distinguishes the three states siwx-oidc can observe
/// after calling `allow_cross_signing_reset`:
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ResetReadback {
    /// A published master row exists. Per the contract the MAS `UPDATE … WHERE
    /// keytype='master'` had a row to plant the window on, so the reset is taken to
    /// be effective for the next `device_signing/upload`.
    MasterPresent,
    /// No published master row. The Synapse upload gate is skipped entirely
    /// (`is_cross_signing_setup` is false), so the next upload is honored anyway —
    /// effective by a different branch of the contract.
    NoMaster,
    /// The readback itself could not be performed (Synapse unreachable / malformed
    /// response). Effectiveness is INDETERMINATE; we fail closed and refuse to
    /// claim success.
    Indeterminate,
}

/// Pure decision: given whether `allow_cross_signing_reset` returned Ok(2xx) and
/// the post-grant master-key [`ResetReadback`], decide the truthful
/// [`ActionOutcome`]. This is the testable seam for the honesty fix.
///
/// Truth table (Synapse 1.154.0 contract):
///
/// | `allow_ok` | `readback`      | outcome                              |
/// |------------|-----------------|--------------------------------------|
/// | `false`    | (any)           | (caller already errored — see below) |
/// | `true`     | `MasterPresent` | `Completed` (window planted)         |
/// | `true`     | `NoMaster`      | `Completed` (gate skipped, upload OK) |
/// | `true`     | `Indeterminate` | `ResetUnconfirmed` (fail closed)     |
///
/// `allow_ok == false` is handled at the call site by the existing error path
/// (`allow_cross_signing_reset` bails on a non-2xx, mapped to `CustomError`), so it
/// never reaches a rendered `Completed`; it is included here for completeness and
/// to lock the invariant in tests: a failed allow can NEVER yield `Completed`.
pub(crate) fn reset_outcome(allow_ok: bool, readback: ResetReadback) -> ActionOutcome {
    match (allow_ok, readback) {
        // The grant landed AND a master row exists -> the UIA-bypass window was
        // planted on it; the reset is effective.
        (true, ResetReadback::MasterPresent) => ActionOutcome::Completed,
        // The grant landed and there is no master row -> Synapse skips the upload
        // gate, so the next upload is honored regardless. Effective.
        (true, ResetReadback::NoMaster) => ActionOutcome::Completed,
        // Either the grant did not land, or we could not confirm effectiveness.
        // Fail closed: never claim success when it is not established.
        (_, ResetReadback::Indeterminate) | (false, _) => ActionOutcome::ResetUnconfirmed {
            guidance: RESET_UNCONFIRMED_GUIDANCE.to_string(),
        },
    }
}

// -- Action execution ---------------------------------------------------------

/// The retryable answer when a strict teardown (SS4 flag 1) stopped.
const STRICT_TEARDOWN_RETRY_MSG: &str =
    "Your sessions could not all be signed out right now; nothing was changed. Try again.";

/// Deactivate and erase under SS4 flag 1 (8.13, 8.23, audit r2 #7): list the
/// account's devices first and tear each down strictly (delete, marker, revoke),
/// before anything else is touched. One failed device does not stop the loop;
/// any failure (or a failed listing) is a 503 and the action does not run, so
/// the retry starts again. Flag 1 off, flag 2 on (8.13): the listed devices are
/// deleted best-effort first and each deleted one gets its deleted-id marker
/// (Synapse would drop them with the account, unmarked) and then has its grants
/// revoked, in flag 1's order (delete, marker, revoke), so no grant outlives its
/// deleted, marked device if the Synapse deactivation then fails; a failed
/// listing, a marker that could not be written or a failed revoke is the same
/// 503. Both off: nothing (today's sequence).
async fn strict_pre_teardown(
    synapse: &SynapseClient,
    db_client: &RedisClient,
    server: &str,
    localpart: &str,
    ctx: &str,
) -> Result<(), CustomError> {
    if !synapse.strict_teardown() {
        if synapse.deleted_marker_ttl().is_none() {
            return Ok(());
        }
        let devices = synapse.list_devices(localpart, server).await.map_err(|e| {
            warn!(error = %e, ctx, "list_devices failed before the deleted-id markers");
            CustomError::ServiceUnavailable(STRICT_TEARDOWN_RETRY_MSG.to_string())
        })?;
        let mut marked = true;
        for device in devices {
            match crate::compat::best_effort_delete_device(
                db_client,
                synapse,
                server,
                localpart,
                &device.device_id,
                ctx,
            )
            .await
            {
                Ok(true) => {
                    if let Err(e) = db_client
                        .revoke_device_tokens(localpart, &device.device_id)
                        .await
                    {
                        warn!(error = %e, ctx, device = %siwx_oidc::redact::fingerprint(&device.device_id),
                            "revoke failed after the delete and the marker; retryable");
                        marked = false;
                    }
                }
                Ok(false) => {}
                Err(_) => marked = false,
            }
        }
        return if marked {
            Ok(())
        } else {
            Err(CustomError::ServiceUnavailable(
                STRICT_TEARDOWN_RETRY_MSG.to_string(),
            ))
        };
    }
    let devices = synapse.list_devices(localpart, server).await.map_err(|e| {
        warn!(error = %e, ctx, "list_devices failed before a strict teardown");
        CustomError::ServiceUnavailable(STRICT_TEARDOWN_RETRY_MSG.to_string())
    })?;
    let mut all = true;
    for device in devices {
        all &= crate::compat::strict_teardown_device(
            db_client,
            synapse,
            server,
            localpart,
            &device.device_id,
            ctx,
        )
        .await
        .is_ok();
    }
    if all {
        Ok(())
    } else {
        Err(CustomError::ServiceUnavailable(
            STRICT_TEARDOWN_RETRY_MSG.to_string(),
        ))
    }
}

/// Execute a (canonicalized) account action for an already-authenticated `did`.
///
/// `device_id` is required only for [`Action::DeviceView`] / [`Action::DeviceDelete`].
/// Device actions need both a Synapse client and a configured `server_name`;
/// when either is absent a clear `BadRequest` is returned rather than panicking,
/// so standalone (no-Synapse) deployments degrade gracefully.
async fn execute_action(
    action: Action,
    device_id: Option<&str>,
    did: &str,
    synapse_client: Option<&SynapseClient>,
    db_client: &RedisClient,
    server_name: Option<&str>,
) -> Result<ActionOutcome, CustomError> {
    // EVERY action (all 8 variants, including Profile, which needs it only to
    // format "@localpart:server") requires a configured server_name. Validate
    // it FIRST, before `resolve_identity` below can make a network call, so a
    // request that is missing this prerequisite still fails fast with a clean
    // local `BadRequest` regardless of whether Synapse is even reachable —
    // each arm still binds its own `server` from `server_name` where it needs
    // the value; this call is deliberately for the fail-fast ordering only.
    require_server_name(server_name)?;

    // Account actions operate on an EXISTING account only (the caller already
    // ran `reject_if_new_identity` before this is reached). Resolve via
    // `resolve_identity` — grandfathered legacy first, then modern — rather
    // than guessing a fixed scheme, and propagate a resolution failure as a
    // genuine error instead of falling back to a guess: unlike the
    // best-effort provisioning paths, this action already requires Synapse
    // and can safely fail the request rather than risk operating against the
    // wrong account.
    let localpart = resolve_identity(did, synapse_client).await?.localpart;
    match action {
        Action::CrossSigningReset => {
            let synapse = require_synapse(synapse_client)?;
            // The readback needs the mxid, so the reset now requires a configured
            // server_name (consistent with the other Synapse-backed actions). In the
            // MSC3861 deployment where reset runs, SIWEOIDC_MATRIX_SERVER_NAME is set;
            // a clear BadRequest (never a 500) is returned if it is absent.
            let server = require_server_name(server_name)?;

            // 1) Plant the grant. A non-2xx here is a genuine failure: surface it as
            //    the existing error path so the user is NEVER shown success. Logged on
            //    the stable target with the localpart for forensics.
            if let Err(e) = synapse.allow_cross_signing_reset(&localpart).await {
                warn!(
                    target: CROSS_SIGNING_RESET_LOG_TARGET,
                    localpart = %localpart,
                    allow_ok = false,
                    error = %e,
                    "allow_cross_signing_reset failed during account action"
                );
                return Err(CustomError::BadRequest(
                    "Failed to reset cross-signing keys".to_string(),
                ));
            }

            // 2) Truthful-success readback (the honesty fix). The MAS call never
            //    returns the bypass-window timestamp, so confirm effectiveness via the
            //    master-row presence the upload gate keys on. A readback I/O failure is
            //    INDETERMINATE -> fail closed (ResetUnconfirmed), never a false success.
            let readback = match synapse.has_cross_signing_keys(&localpart, server).await {
                Ok(true) => ResetReadback::MasterPresent,
                Ok(false) => ResetReadback::NoMaster,
                Err(e) => {
                    warn!(
                        target: CROSS_SIGNING_RESET_LOG_TARGET,
                        localpart = %localpart,
                        allow_ok = true,
                        readback = "indeterminate",
                        error = %e,
                        "has_cross_signing_keys readback failed; cannot confirm reset effectiveness"
                    );
                    ResetReadback::Indeterminate
                }
            };

            // 3) Decide truthfully and log the derived decision with evidence so a
            //    future "success shown but upload 401" is captured (greppable).
            let outcome = reset_outcome(true, readback);
            let effective = matches!(outcome, ActionOutcome::Completed);
            info!(
                target: CROSS_SIGNING_RESET_LOG_TARGET,
                did = %did,
                localpart = %localpart,
                allow_ok = true,
                master_present_after = matches!(readback, ResetReadback::MasterPresent),
                readback = ?readback,
                effective = effective,
                "cross-signing reset reauth: derived effectiveness decision"
            );
            if !effective {
                warn!(
                    target: CROSS_SIGNING_RESET_LOG_TARGET,
                    did = %did,
                    localpart = %localpart,
                    "cross-signing reset could not be confirmed effective; returning truthful non-success"
                );
            }
            Ok(outcome)
        }
        Action::Profile => {
            let server = require_server_name(server_name)?;
            Ok(ActionOutcome::Profile {
                did: did.to_string(),
                user_id: format!("@{localpart}:{server}"),
            })
        }
        Action::DevicesList => {
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            let devices = synapse
                .list_devices(&localpart, server)
                .await
                .map_err(|e| {
                    warn!(error = %e, "list_devices failed during account action");
                    CustomError::BadRequest(format!("Failed to list devices: {e}"))
                })?;
            Ok(ActionOutcome::Devices { devices })
        }
        Action::DeviceView => {
            let device_id = require_device_id(device_id)?;
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            let device = synapse
                .get_device(&localpart, device_id, server)
                .await
                .map_err(|e| {
                    warn!(error = %e, "get_device failed during account action");
                    CustomError::BadRequest(
                        "Could not reach the homeserver to fetch this device".to_string(),
                    )
                })?
                // get_device is scoped to this user, so a missing/foreign id is "not found".
                .ok_or_else(|| {
                    CustomError::BadRequest(
                        "That device is not among your active sessions".to_string(),
                    )
                })?;
            Ok(ActionOutcome::Device { device })
        }
        Action::DeviceDelete => {
            let device_id = require_device_id(device_id)?;
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            // Confirm the device belongs to the authenticated user before deleting
            // (defence in depth; the MAS delete is already scoped to the localpart).
            let owned = synapse
                .get_device(&localpart, device_id, server)
                .await
                .map_err(|e| {
                    warn!(error = %e, "get_device (pre-delete) failed during account action");
                    CustomError::BadRequest(
                        "Could not reach the homeserver to verify this device".to_string(),
                    )
                })?
                .is_some();
            if !owned {
                return Err(CustomError::BadRequest(
                    "That device is not among your active sessions".to_string(),
                ));
            }
            if synapse.strict_teardown() {
                // Flag 1 (8.23): delete, marker, revoke; a transient fault is a 503
                // the user retries (the steps are idempotent).
                let revoked = crate::compat::strict_teardown_device(
                    db_client,
                    synapse,
                    server,
                    &localpart,
                    device_id,
                    "account_device_delete",
                )
                .await
                .map_err(|_| {
                    CustomError::ServiceUnavailable(STRICT_TEARDOWN_RETRY_MSG.to_string())
                })?;
                info!(did = %did, device_id = %device_id, revoked = revoked as u64, "device signed out via account management (strict)");
                return Ok(ActionOutcome::Deleted {
                    device_id: device_id.to_string(),
                });
            }
            synapse
                .delete_device(&localpart, device_id, server)
                .await
                .map_err(|e| {
                    warn!(error = %e, "delete_device failed during account action");
                    CustomError::BadRequest("Failed to sign out device".to_string())
                })?;
            // Flag 2: the deleted-id marker before the revoke; not written = 503,
            // nothing revoked (the retry is idempotent).
            crate::compat::plant_deleted_marker(db_client, synapse, &localpart, device_id)
                .await
                .map_err(|e| {
                    warn!(error = %e, "deleted-id marker not written during account action");
                    CustomError::ServiceUnavailable(STRICT_TEARDOWN_RETRY_MSG.to_string())
                })?;
            // Revoke the OAuth session so introspection reports it inactive (AC3).
            // Key on the localpart (== TokenMetadata.username), which is stable
            // across address-case differences between sign-in and re-auth DIDs.
            // Best-effort: the Synapse device is already gone if this fails.
            let revoked = db_client
                .revoke_device_tokens(&localpart, device_id)
                .await
                .unwrap_or_else(|e| {
                    warn!(error = %e, "revoke_device_tokens failed during account action");
                    0
                });
            info!(did = %did, device_id = %device_id, revoked = revoked as u64, "device signed out via account management");
            Ok(ActionOutcome::Deleted {
                device_id: device_id.to_string(),
            })
        }
        Action::AccountDeactivate => {
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            strict_pre_teardown(synapse, db_client, server, &localpart, "account_deactivate")
                .await?;
            // Set the user epoch FIRST (S3-4 / H6, I9): from now on every grant
            // of this user authenticated until now is refused by both refresh
            // endpoints and the access check, so a refresh racing the sweep
            // below cannot resurrect access. Best-effort: the sweep sets it
            // again, so a transient error here is not fatal.
            if let Err(e) = db_client.set_user_epoch(&localpart).await {
                warn!(error = %e, "set_user_epoch failed (pre-deactivate)");
            }
            synapse
                .deactivate_user(&localpart, server, false)
                .await
                .map_err(|e| {
                    warn!(error = %e, "deactivate_user failed during account action");
                    CustomError::BadRequest(format!("Failed to deactivate account: {e}"))
                })?;
            // Revoke ALL of the user's OAuth sessions so introspection reports every
            // session inactive (Synapse deactivate already drops Synapse-side tokens).
            let revoked = db_client
                .revoke_all_user_tokens(&localpart)
                .await
                .unwrap_or_else(|e| {
                    warn!(error = %e, "revoke_all_user_tokens failed during account deactivation");
                    0
                });
            // End the user's own sessions on this provider too: every `siwx_user`
            // picker hint and `acct_session` account session of the DID.
            let ended = db_client
                .revoke_own_sessions(did)
                .await
                .unwrap_or_else(|e| {
                    warn!(error = %e, "revoke_own_sessions failed during account deactivation");
                    0
                });
            info!(did = %did, revoked = revoked as u64, own_sessions = ended as u64, "account deactivated via account management");
            Ok(ActionOutcome::Deactivated)
        }
        Action::AccountErase => {
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            strict_pre_teardown(synapse, db_client, server, &localpart, "account_erase").await?;
            // The shared, idempotent sequence (`teardown::erase_account`, S5): epoch and
            // revoke every grant, then the tombstones, THEN Synapse, then the passkey
            // purge. The tombstones precede the Synapse erase for the reason they always
            // did: Synapse would let an erased account come back (`reactivate_user`
            // 1.161.0 clears its erased flag), so an erasure that cannot be recorded is
            // not performed, and a failure after it leaves the marker, which can only
            // refuse a later reactivation. Unlike before, a failed revoke, session sweep
            // or purge is now returned (503, nothing is lost: the action is idempotent
            // and the user repeats it) instead of logged; the order is revoke first.
            crate::teardown::erase_account(&crate::teardown::Erasure {
                redis: db_client,
                synapse,
                server_name: server,
                localpart: &localpart,
                did,
                devices: &[],
                guest: false,
                missing_account_ok: false,
                purge_with: Some(wa::derive_did_from_credential_json),
            })
            .await
            .map_err(|e| match e.step {
                crate::teardown::Step::Markers => {
                    warn!(error = %e, "could not record the erasure; nothing was erased");
                    CustomError::ServiceUnavailable(ERASURE_NOT_RECORDED_MSG.to_string())
                }
                crate::teardown::Step::Synapse => {
                    warn!(error = %e, "deactivate_user(erase=true) failed during account action");
                    CustomError::BadRequest(format!("Failed to erase account: {}", e.source))
                }
                _ => {
                    warn!(error = %e, "account erasure did not complete");
                    CustomError::ServiceUnavailable(ERASURE_INCOMPLETE_MSG.to_string())
                }
            })?;
            info!(did = %did, "account erased via account management");
            Ok(ActionOutcome::Erased)
        }
        Action::Reactivate => {
            let synapse = require_synapse(synapse_client)?;
            let server = require_server_name(server_name)?;
            // Only an `erase: false` deactivation comes back. Synapse does not
            // enforce that (see `reactivation_gate`), so ask the marker written
            // at erase time BEFORE Synapse is asked to reactivate.
            reactivation_gate(did, db_client.is_account_erased(&localpart, did).await)?;
            synapse
                .reactivate_user(&localpart, server)
                .await
                .map_err(|e| {
                    warn!(error = %e, "reactivate_user failed during account action");
                    // A genuine error (Synapse unreachable, a rejected shared
                    // secret, an unknown user): the endpoint itself reactivates
                    // any deactivated account. A server admin can still
                    // reactivate directly.
                    CustomError::BadRequest(
                        "Reactivation failed. Try again later, or ask a server admin to \
                         reactivate the account."
                            .to_string(),
                    )
                })?;
            info!(did = %did, "account reactivated via account management");
            Ok(ActionOutcome::Reactivated)
        }
    }
}

/// Whether an account may be reactivated, given its erasure marker.
///
/// Synapse keeps nothing final: its `reactivate_user` (1.161.0) calls
/// `activate_account`, which clears the erased flag and recreates the profile
/// row, and `query_user` does not report erasure. So the marker written by
/// `Action::AccountErase` decides. A marker that cannot be read refuses with a
/// 503, never allows: an erasure the user was told cannot be undone must not
/// be undone because Redis could not answer.
fn reactivation_gate(did: &str, erased: anyhow::Result<bool>) -> Result<(), CustomError> {
    match erased {
        Ok(false) => Ok(()),
        Ok(true) => {
            info!(did = %did, "reactivation refused: the account was erased");
            Err(CustomError::BadRequest(
                ERASED_NOT_REACTIVATABLE_MSG.to_string(),
            ))
        }
        Err(e) => {
            warn!(did = %did, error = %e, "could not read the erasure marker; refusing reactivation");
            Err(CustomError::ServiceUnavailable(
                ERASURE_CHECK_UNAVAILABLE_MSG.to_string(),
            ))
        }
    }
}

// -- Server-issued single-use nonce (C1) --------------------------------------

/// Server-issued single-use nonce for an account action (C1). The account page
/// fetches this immediately before asking the wallet to sign, then embeds the
/// returned `nonce` + `expiration_time` + `resources` in the CAIP-122 message.
/// The nonce is bound to this exact `action` and consumed once in `account_wallet`.
#[derive(Serialize)]
pub struct AccountNonceResponse {
    pub nonce: String,
    /// RFC3339 Expiration Time the page must copy into the signed message.
    pub expiration_time: String,
    /// Resource URIs the page must include in the message `Resources:` block.
    pub resources: Vec<String>,
}

pub async fn account_nonce(
    config: &Config,
    db_client: &RedisClient,
    action: &str,
) -> Result<AccountNonceResponse, CustomError> {
    // Only mint for a recognised action (reject empty/unknown up front).
    parse_action(action)?;
    let nonce = db_client
        .mint_caip122_nonce(CAIP122_NONCE_CATEGORY_ACCOUNT, action)
        .await?;
    let exp = Utc::now() + chrono::Duration::seconds(CAIP122_NONCE_TTL_SECS as i64);
    Ok(AccountNonceResponse {
        nonce,
        expiration_time: exp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        resources: vec![account_action_resource(config, action)],
    })
}

// -- Wallet re-authentication -------------------------------------------------

pub async fn account_wallet(
    config: &Config,
    req: AccountWalletRequest,
    synapse_client: Option<&SynapseClient>,
    db_client: &RedisClient,
    server_name: Option<&str>,
) -> Result<AuthedAction, CustomError> {
    let action = parse_action(&req.action)?;

    let sig_hex = req.signature.strip_prefix("0x").unwrap_or(&req.signature);
    let sig_bytes = hex::decode(sig_hex)
        .map_err(|e| CustomError::BadRequest(format!("Bad signature: {}", e)))?;

    let did_method = aqua_auth::find_did_method(&req.did)
        .ok_or_else(|| CustomError::BadRequest(format!("Unsupported DID: {}", req.did)))?;

    if !config
        .supported_did_methods
        .iter()
        .any(|m| m == did_method.method_name())
    {
        return Err(CustomError::BadRequest(format!(
            "DID method '{}' is not enabled on this server",
            did_method.method_name()
        )));
    }

    let valid = did_method
        .verify(&req.did, &req.message, &sig_bytes)
        .map_err(|e| CustomError::BadRequest(format!("Verification error: {}", e)))?;
    if !valid {
        return Err(CustomError::Unauthorized(
            "Signature verification failed".to_string(),
        ));
    }

    // M6: a guest DID never re-authenticates an account action by signature.
    crate::oidc::refuse_guest_did(db_client, &req.did).await?;

    // C1: a bare valid signature is NOT enough. The message must carry the exact
    // server-issued single-use nonce minted for THIS action (GET /account/nonce),
    // an unexpired Expiration Time, and the action-specific Resources audience.
    // Consume the nonce (single-use) and confirm it was minted for this very
    // action, so a captured/replayed signature — or one minted for a different
    // action (e.g. cross_signing_reset replayed for account_erase) — is rejected.
    let msg_nonce = crate::oidc::extract_nonce_pub(&req.message).ok_or_else(|| {
        CustomError::BadRequest("Nonce not found in CAIP-122 message".to_string())
    })?;
    let bound_action = db_client
        .try_consume_caip122_nonce(CAIP122_NONCE_CATEGORY_ACCOUNT, msg_nonce)
        .await?
        .ok_or_else(|| {
            CustomError::Unauthorized("Invalid, expired, or replayed account nonce".to_string())
        })?;
    if bound_action != req.action {
        return Err(CustomError::Unauthorized(
            "Account nonce was issued for a different action".to_string(),
        ));
    }
    let resources = [account_action_resource(config, &req.action)];
    crate::oidc::validate_caip122_envelope(
        &req.message,
        &crate::oidc::Caip122Expectation {
            nonce: msg_nonce,
            resources: &resources,
        },
        Utc::now(),
    )?;

    // New-account creation is reachable ONLY from the login screen. Account
    // management operates on an EXISTING account, so a wallet DID with no Synapse
    // account is REJECTED here (nothing is provisioned). No-op when the DID
    // already has an account or when no Synapse client is configured.
    wa::reject_if_new_identity(synapse_client, &req.did).await?;
    // The account page re-authenticates directly (it does not require a prior
    // login), so a deactivated user can still reach it — the deactivation gate
    // therefore applies here too, or the sign-in fix would just move rather than
    // close. ONE deliberate exemption: `Reactivate` is the documented, auditable
    // way back from an `erase:false` deactivation, and gating it would make
    // self-service reactivation impossible. An erased account stays erased even
    // so: Synapse itself would restore it, so `execute_action` refuses
    // Reactivate for an account carrying the marker written at erase time.
    if !matches!(action, Action::Reactivate) {
        wa::reject_if_deactivated(synapse_client, &req.did).await?;
    }

    let outcome = execute_action(
        action,
        req.device_id.as_deref(),
        &req.did,
        synapse_client,
        db_client,
        server_name,
    )
    .await?;

    Ok(AuthedAction {
        response: AccountActionResponse {
            status: "completed".to_string(),
            action: req.action,
            csrf: None,
            outcome,
        },
        did: req.did,
    })
}

// -- Passkey re-authentication ------------------------------------------------

/// Result of `/account/passkey/finish`: either a prompt for a second assertion
/// on an un-hinted unified-RP login (zero side effects), or a completed action.
pub enum AccountPasskeyFinishOutcome {
    NeedSecondAssertion(webauthn_rs::prelude::RequestChallengeResponse),
    Done {
        authed: AuthedAction,
        hint_cookie: Option<String>,
    },
}

#[allow(clippy::too_many_arguments)]
pub async fn account_passkey_finish(
    db_client: &RedisClient,
    session_id: &str,
    rp_dispatch: &wa::RpDispatch,
    hints: &[aqua_auth::DidHint],
    req: AccountPasskeyFinishRequest,
    synapse_client: Option<&SynapseClient>,
    server_name: Option<&str>,
) -> Result<AccountPasskeyFinishOutcome, CustomError> {
    let action = parse_action(&req.action)?;

    let auth_response: webauthn_rs::prelude::PublicKeyCredential =
        serde_json::from_value(req.credential)
            .map_err(|e| CustomError::BadRequest(format!("Invalid credential: {}", e)))?;

    let step =
        wa::verify_credential_step(db_client, session_id, rp_dispatch, &auth_response, hints)
            .await
            // Route the stale-passkey case to the structured 401 discriminator; keep every
            // other verification failure as the existing 400 BadRequest for this flow.
            .map_err(|e| match e {
                wa::VerifyError::UnknownCredential(id) => CustomError::UnknownCredential(id),
                wa::VerifyError::Other(inner) => CustomError::BadRequest(inner.to_string()),
            })?;
    let hint_cookie = wa::login_hint_cookie(rp_dispatch, &step);
    let resp = match step {
        wa::LoginStep::NeedSecondAssertion(options) => {
            siwx_oidc::state::emit_state_marker(
                siwx_oidc::state::CanonicalState::OwnedAcctPasskeyNeedSecondAssertion,
                "rust:account",
                siwx_oidc::state::MarkerMode::Asserted,
            );
            return Ok(AccountPasskeyFinishOutcome::NeedSecondAssertion(options));
        }
        wa::LoginStep::Done { resp, .. } => resp,
    };

    // M6: a guest DID never re-authenticates an account action.
    crate::oidc::refuse_guest_did(db_client, &resp.did).await?;

    // New-account creation is reachable ONLY from the login screen. Account
    // management operates on an EXISTING account, so a passkey resolving to a DID
    // with no Synapse account is REJECTED here (nothing is provisioned). No-op when
    // the DID already has an account or when no Synapse client is configured.
    wa::reject_if_new_identity(synapse_client, &resp.did).await?;
    // The account page re-authenticates directly (it does not require a prior
    // login), so a deactivated user can still reach it — the deactivation gate
    // therefore applies here too, or the sign-in fix would just move rather than
    // close. ONE deliberate exemption: `Reactivate` is the documented, auditable
    // way back from an `erase:false` deactivation, and gating it would make
    // self-service reactivation impossible. An erased account stays erased even
    // so: Synapse itself would restore it, so `execute_action` refuses
    // Reactivate for an account carrying the marker written at erase time.
    if !matches!(action, Action::Reactivate) {
        wa::reject_if_deactivated(synapse_client, &resp.did).await?;
    }

    let outcome = execute_action(
        action,
        req.device_id.as_deref(),
        &resp.did,
        synapse_client,
        db_client,
        server_name,
    )
    .await?;

    Ok(AccountPasskeyFinishOutcome::Done {
        authed: AuthedAction {
            response: AccountActionResponse {
                status: "completed".to_string(),
                action: req.action,
                csrf: None,
                outcome,
            },
            did: resp.did,
        },
        hint_cookie,
    })
}

// -- Session-backed action (no fresh signature) -------------------------------

/// Execute an account action using an existing authenticated account session
/// (the [`ACCOUNT_SESSION_COOKIE`] established by a prior wallet/passkey re-auth),
/// so the user does not have to sign again for every action.
///
/// `session_token` is the cookie value; `csrf` is the token the page echoed.
/// Fails closed: a missing/expired session is `Unauthorized` (the page falls
/// back to re-auth), a CSRF mismatch is `Unauthorized` as well.
pub async fn account_action(
    db_client: &RedisClient,
    session_token: Option<&str>,
    req: AccountActionRequest,
    synapse_client: Option<&SynapseClient>,
    server_name: Option<&str>,
) -> Result<AccountActionResponse, CustomError> {
    let action = parse_action(&req.action)?;

    let token =
        session_token.ok_or_else(|| CustomError::Unauthorized("No account session".to_string()))?;
    let session = lookup_account_session(db_client, token)
        .await
        .ok_or_else(|| CustomError::Unauthorized("Account session expired".to_string()))?;

    // CSRF: the page must echo the session's token (defence in depth over
    // SameSite=Strict). Compared in constant time — `constant_time_eq` checks
    // equal length first then `ct_eq`s the bytes, so it does not short-circuit
    // on the first differing byte. A mismatch (or absent token) is unauthorized.
    if !constant_time_eq(req.csrf.as_deref().unwrap_or(""), session.csrf.as_str()) {
        return Err(CustomError::Unauthorized("CSRF token mismatch".to_string()));
    }

    let outcome = execute_action(
        action,
        req.device_id.as_deref(),
        &session.did,
        synapse_client,
        db_client,
        server_name,
    )
    .await?;

    Ok(AccountActionResponse {
        status: "completed".to_string(),
        action: req.action,
        csrf: Some(session.csrf),
        outcome,
    })
}

// -- Account management page --------------------------------------------------

/// Wallet sign-in button. `{disabled}` is either `""` or `" disabled"` so the
/// deactivate confirmation gate can render it disabled until the user confirms.
const WALLET_BUTTON_HTML: &str = r##"<button class="btn btn-primary" id="btn-wallet" onclick="authWallet()"{disabled}>
          <svg xmlns="http://www.w3.org/2000/svg" clip-rule="evenodd" fill-rule="evenodd" viewBox="170 30 220 350" class="btn-icon eth-icon">
            <g fill-rule="nonzero" transform="matrix(.781253 0 0 .781253 180 37.1453)">
              <path d="m127.961 0-2.795 9.5v275.668l2.795 2.79 127.962-75.638z" fill="#343434"/>
              <path d="m127.962 0-127.962 212.32 127.962 75.639v-133.801z" fill="#8c8c8c"/>
              <path d="m127.961 312.187-1.575 1.92v98.199l1.575 4.601 128.038-180.32z" fill="#3c3c3b"/>
              <path d="m127.962 416.905v-104.72l-127.962-75.6z" fill="#8c8c8c"/>
              <path d="m127.961 287.958 127.96-75.637-127.96-58.162z" fill="#141414"/>
              <path d="m.001 212.321 127.96 75.637v-133.799z" fill="#393939"/>
            </g>
          </svg>
          <span>Sign with wallet</span>
        </button>"##;

/// `or` divider between the wallet and passkey buttons.
const BUTTON_DIVIDER_HTML: &str = r##"<div class="divider">
          <div class="divider-line"></div>
          <span class="divider-text">or</span>
          <div class="divider-line"></div>
        </div>"##;

/// Passkey sign-in button. `{disabled}` works as for [`WALLET_BUTTON_HTML`].
const PASSKEY_BUTTON_HTML: &str = r##"<button class="btn btn-secondary" id="btn-passkey" onclick="authPasskey()"{disabled}>
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="btn-icon">
            <path fill-rule="evenodd" d="M15.75 1.5a6.75 6.75 0 0 0-6.651 7.906c.067.39-.032.717-.221.906l-6.5 6.499a3 3 0 0 0-.878 2.121v2.818c0 .414.336.75.75.75H6a.75.75 0 0 0 .75-.75v-1.5h1.5A.75.75 0 0 0 9 19.5V18h1.5a.75.75 0 0 0 .53-.22l2.658-2.658c.19-.189.517-.288.906-.22A6.75 6.75 0 1 0 15.75 1.5Zm0 3a.75.75 0 0 0 0 1.5A2.25 2.25 0 0 1 18 8.25a.75.75 0 0 0 1.5 0 3.75 3.75 0 0 0-3.75-3.75Z" clip-rule="evenodd"/>
          </svg>
          <span>Sign with passkey</span>
        </button>"##;

/// Legacy-RP passkey fallback button (only rendered in two-RP mode).
const PASSKEY_LEGACY_BUTTON_HTML: &str = r##"<button class="btn btn-secondary" id="btn-passkey-legacy" onclick="authPasskey(false, true)"{disabled} style="margin-top:8px;">
          <span>Sign in with a passkey linked to a wallet</span>
        </button>"##;

/// The wallet + passkey re-auth buttons, optionally rendered `disabled` (used by
/// the danger confirmation gates, which enable them once their box is checked).
fn auth_buttons_html(disabled: bool, two_rp: bool) -> String {
    let attr = if disabled { " disabled" } else { "" };
    let legacy = if two_rp {
        format!(
            "\n\n        {}",
            PASSKEY_LEGACY_BUTTON_HTML.replace("{disabled}", attr)
        )
    } else {
        String::new()
    };
    // `passkey-scope` is populated by the page JS (renderPasskeyScope) once the
    // /account/passkey/start response reveals whether the picker is identity-scoped.
    // `passkey-second-assertion` holds the Safari-safe click-to-continue button
    // shown when a two-RP passkey needs a second assertion.
    format!(
        "{wallet}\n\n        {divider}\n\n        {passkey}{legacy}\n\n        {scope}\n\n        {second}",
        wallet = WALLET_BUTTON_HTML.replace("{disabled}", attr),
        divider = BUTTON_DIVIDER_HTML,
        passkey = PASSKEY_BUTTON_HTML.replace("{disabled}", attr),
        legacy = legacy,
        scope = r#"<p id="passkey-scope" class="hidden" style="font-size:13px;opacity:0.75;margin-top:10px;text-align:center;"></p>"#,
        second = r##"<div id="passkey-second-assertion" class="hidden" style="margin-top:12px;text-align:center;">
          <p style="font-size:13px;opacity:0.8;margin-bottom:8px;">Confirm your passkey to finish authenticating.</p>
          <button type="button" class="btn btn-primary" id="btn-passkey-continue">
            <span>Continue with passkey</span>
          </button>
        </div>"##,
    )
}

/// A danger confirmation gate: a warning box + a single confirm checkbox that
/// gates the (initially disabled) auth buttons. Shared by deactivate and erase
/// so there is one rendering path; the checkbox `id` is what the page JS keys on
/// to enable the buttons (see `gateButtons` in the embedded JS).
fn danger_gate_html(checkbox_id: &str, warning: &str, confirm_label: &str, two_rp: bool) -> String {
    format!(
        r##"<div class="warning-box">
          {warning}
        </div>
        <label class="confirm-label">
          <input type="checkbox" id="{checkbox_id}">
          <span>{confirm_label}</span>
        </label>
        {buttons}"##,
        warning = warning,
        checkbox_id = checkbox_id,
        confirm_label = confirm_label,
        buttons = auth_buttons_html(true, two_rp)
    )
}

/// An already-authenticated single-click action button (no signature). `id` is
/// `btn-confirm`, which the page JS wires to `confirmAction()`. Used when the
/// account session is live, so a destructive action needs one click, not a fresh
/// wallet/passkey ceremony.
fn authed_confirm_button_html(label: &str, danger: bool, disabled: bool) -> String {
    let cls = if danger {
        "btn btn-danger"
    } else {
        "btn btn-primary"
    };
    let attr = if disabled { " disabled" } else { "" };
    format!(
        r##"<button class="{cls}" id="btn-confirm" onclick="confirmAction()"{attr}>
          <span>{label}</span>
        </button>"##
    )
}

/// An already-authenticated danger gate: warning + confirm checkbox gating a
/// single confirm button (no signature). The checkbox `id` matches the
/// non-authenticated gate so the page JS gate wiring is shared.
fn danger_gate_authed_html(
    checkbox_id: &str,
    warning: &str,
    confirm_label: &str,
    button_label: &str,
) -> String {
    format!(
        r##"<div class="warning-box">
          {warning}
        </div>
        <label class="confirm-label">
          <input type="checkbox" id="{checkbox_id}">
          <span>{confirm_label}</span>
        </label>
        {button}"##,
        button = authed_confirm_button_html(button_label, true, true)
    )
}

/// The deactivate confirmation, shared by both page states. It does not say
/// "permanent" or "cannot be undone": the user can reverse an `erase: false`
/// deactivation themselves with [`Action::Reactivate`], which is deliberately
/// exempt from `reject_if_deactivated`. Only an erasure is irreversible, and
/// only its warning says so.
const DEACTIVATE_WARNING: &str = "This deactivates your Matrix account and signs you out of \
     every session. Your account stays deactivated until you reactivate it from this page. \
     To delete your data permanently, use Erase instead.";

/// The deactivate checkbox label: what the user actually confirms.
const DEACTIVATE_CONFIRM_LABEL: &str =
    "I understand my account will be deactivated until I reactivate it";

/// The account-home menu of links (shown for the empty/landing action).
fn menu_html(base: &str) -> String {
    format!(
        r##"<div class="menu-list">
          <a class="btn btn-secondary" href="{base}/account?action=org.matrix.profile">Your account</a>
          <a class="btn btn-secondary" href="{base}/account?action=org.matrix.devices_list">Your sessions</a>
          <a class="btn btn-danger" href="{base}/account?action=org.matrix.account_deactivate">Deactivate account</a>
          <a class="btn btn-danger" href="{base}/account?action={erase}">Erase account</a>
          <a class="btn btn-secondary" href="{base}/account?action={reactivate}">Reactivate account</a>
        </div>"##,
        base = base,
        erase = ACTION_ACCOUNT_ERASE,
        reactivate = ACTION_ACCOUNT_REACTIVATE,
    )
}

/// Build the inner HTML of `#auth-section`, keyed on the (canonical) action and
/// whether an account session is already live (`authed`).
///
/// - empty action: the account-home MENU of links (both states);
/// - `authed == false`: the original re-auth shapes (wallet/passkey buttons, or a
///   danger gate above them for deactivate/erase);
/// - `authed == true`: NO signature needed. Destructive actions render a single
///   confirm button (gated by the danger checkbox for deactivate/erase); the
///   read actions render a placeholder and the page JS auto-runs them.
#[cfg(test)]
fn auth_section_html(
    action_opt: Option<Action>,
    action_is_empty: bool,
    base: &str,
    authed: bool,
) -> String {
    auth_section_html_with_rp(action_opt, action_is_empty, base, authed, false)
}

fn auth_section_html_with_rp(
    action_opt: Option<Action>,
    action_is_empty: bool,
    base: &str,
    authed: bool,
    two_rp: bool,
) -> String {
    if action_is_empty {
        return menu_html(base);
    }

    if !authed {
        return match action_opt {
            Some(Action::AccountDeactivate) => danger_gate_html(
                "confirm-deactivate",
                DEACTIVATE_WARNING,
                DEACTIVATE_CONFIRM_LABEL,
                two_rp,
            ),
            Some(Action::AccountErase) => danger_gate_html(
                "confirm-erase",
                "This is irreversible. Erasing your account permanently deletes your profile, media, and room memberships, and signs you out of every session. This cannot be undone.",
                "I understand my account and all its data will be permanently erased",
                two_rp,
            ),
            _ => auth_buttons_html(false, two_rp),
        };
    }

    // Authenticated: reuse the live session, no fresh signature.
    match action_opt {
        Some(Action::AccountDeactivate) => danger_gate_authed_html(
            "confirm-deactivate",
            DEACTIVATE_WARNING,
            DEACTIVATE_CONFIRM_LABEL,
            "Deactivate my account",
        ),
        Some(Action::AccountErase) => danger_gate_authed_html(
            "confirm-erase",
            "This is irreversible. Erasing your account permanently deletes your profile, media, and room memberships, and signs you out of every session. This cannot be undone.",
            "I understand my account and all its data will be permanently erased",
            "Erase my account",
        ),
        Some(Action::DeviceDelete) => authed_confirm_button_html("Sign out this device", true, false),
        // Read actions + benign actions: the page JS auto-runs them on load.
        _ => r##"<p class="subtitle" id="auto-hint">Loading…</p>"##.to_string(),
    }
}

/// Render the account page with no active session (the common unauthenticated
/// entry, and the signature used by the page-rendering unit tests).
#[allow(dead_code)]
pub fn account_page(query: AccountPageQuery, base_url: &str) -> Html<String> {
    account_page_inner(query, base_url, None, "")
}

/// Render the account page. `authed_csrf` is `Some(csrf)` when the request
/// carried a live account session, which switches the page into "already
/// authenticated" mode: no fresh signature, and subsequent actions are driven
/// in-page against `POST /account/action` carrying `csrf`.
///
/// `legal_footer` is [`crate::oidc::legal_footer_html`] for this deployment
/// (empty when no terms or privacy policy are configured).
pub fn account_page_inner(
    query: AccountPageQuery,
    base_url: &str,
    authed_csrf: Option<&str>,
    legal_footer: &str,
) -> Html<String> {
    account_page_with_rp(query, base_url, authed_csrf, legal_footer, false)
}

/// Render the account page with explicit two-RP toggle (`two_rp`).
pub fn account_page_with_rp(
    query: AccountPageQuery,
    base_url: &str,
    authed_csrf: Option<&str>,
    legal_footer: &str,
    two_rp: bool,
) -> Html<String> {
    let action = query
        .action
        .as_deref()
        .map(sanitize_action)
        .unwrap_or_default();
    let device_id = query
        .device_id
        .as_deref()
        .map(escape_device_id_attr)
        .unwrap_or_default();
    let base = base_url.trim_end_matches('/');

    // Title/subtitle keyed on the canonical action so session_* aliases render
    // identically to their device_* form.
    let (title, subtitle) = match canonical_action(&action) {
        Some(Action::CrossSigningReset) => (
            "Reset encryption keys",
            "Authenticate to confirm resetting your cross-signing keys. \
             This allows your client to set up new encryption keys.",
        ),
        Some(Action::Profile) => ("Your account", "Authenticate to view your account."),
        Some(Action::DevicesList) => (
            "Your sessions",
            "Authenticate to view and manage your signed-in devices.",
        ),
        Some(Action::DeviceView) => ("Session details", "Authenticate to view this device."),
        Some(Action::DeviceDelete) => ("Sign out device", "Authenticate to sign this device out."),
        Some(Action::AccountDeactivate) => {
            ("Deactivate account", "Confirm to deactivate your account.")
        }
        Some(Action::AccountErase) => (
            "Erase account",
            "Confirm to irreversibly erase your account and all of its data.",
        ),
        Some(Action::Reactivate) => (
            "Reactivate account",
            "Authenticate to reactivate your previously deactivated account.",
        ),
        None if action.is_empty() => ("Account", "Manage your account settings."),
        None => ("Account action", "Authenticate to continue."),
    };

    // Body of #auth-section depends on the action AND whether a session is live:
    // menu (empty), re-auth buttons / danger gate (unauthenticated), or a
    // single-click confirm / auto-run (authenticated).
    let authenticated = authed_csrf.is_some();
    let auth_section = auth_section_html_with_rp(
        canonical_action(&action),
        action.is_empty(),
        base,
        authenticated,
        two_rp,
    );

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{page_title}</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link href="https://api.fontshare.com/css?f[]=satoshi@300,400,500,700,900&display=swap" rel="stylesheet">
<style>{css}</style>
</head>
<body data-action="{action}" data-base="{base}" data-device-id="{device_id}" data-authenticated="{authenticated}" data-csrf="{csrf}" data-two-rp="{two_rp}">
<div class="login-page">
  <div class="ambient-glow"></div>
  <div class="login-card">
    <div class="card-inner">
      <div class="logo-area">
        <img src="/img/inblockio-logo.png" alt="inblock.io" class="logo logo-single">
      </div>

      <div id="auth-section" class="auth-section">
        <div class="action-badge">
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="action-icon">
            <path fill-rule="evenodd" d="M12 1.5a5.25 5.25 0 0 0-5.25 5.25v3a3 3 0 0 0-3 3v6.75a3 3 0 0 0 3 3h10.5a3 3 0 0 0 3-3v-6.75a3 3 0 0 0-3-3v-3c0-2.9-2.35-5.25-5.25-5.25Zm3.75 8.25v-3a3.75 3.75 0 1 0-7.5 0v3h7.5Z" clip-rule="evenodd"/>
          </svg>
        </div>
        <h1 class="title">{title}</h1>
        <p class="subtitle">{subtitle}</p>

        {auth_section}
      </div>

      <div id="terminal-section" class="auth-section hidden">
        <div class="success-badge" id="terminal-badge"></div>
        <h1 class="title" id="terminal-title"></h1>
        <p class="subtitle" id="terminal-subtitle">You can close this page.</p>
        <div id="terminal-actions"></div>
      </div>

      <div id="result-section" class="result-section hidden"></div>

      <button class="btn btn-secondary hidden" id="btn-sign-out" onclick="signOut()">Sign out</button>

      <div id="status" class="error-msg hidden">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="error-icon">
          <path fill-rule="evenodd" d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-8-5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-1.5 0v-4.5A.75.75 0 0 1 10 5Zm0 10a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z" clip-rule="evenodd"/>
        </svg>
        <span id="status-text"></span>
      </div>

      {legal_footer}
    </div>
  </div>
</div>
<script>{js}</script>
</body>
</html>"##,
        css = ACCOUNT_PAGE_CSS,
        js = ACCOUNT_PAGE_JS,
        page_title = crate::oidc::page_title(title, base_url),
        legal_footer = legal_footer,
        title = title,
        subtitle = subtitle,
        action = action,
        base = base,
        device_id = device_id,
        authenticated = authenticated,
        csrf = authed_csrf.unwrap_or(""),
        two_rp = two_rp,
        auth_section = auth_section,
    );
    Html(html)
}

pub(crate) const ACCOUNT_PAGE_CSS: &str = r##"
:root {
  --bg: #f5f5f5;
  --card-bg: #ffffff;
  --text: #1a1a1a;
  --text-dim: rgba(0,0,0,0.4);
  --text-mute: rgba(0,0,0,0.3);
  --border: rgba(0,0,0,0.06);
  --border-strong: rgba(0,0,0,0.12);
  --accent: #E8611A;
  --accent-strong: #EF5402;
  --accent-deep: #D4570F;
  --danger: #dc2626;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  width: 100%;
  min-height: 100%;
  background: var(--bg);
  overflow-x: hidden;
  font-family: 'Satoshi', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  color: var(--text);
}
.hidden { display: none !important; }
.login-page {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 100vh;
  padding: 24px;
  animation: fadeIn 0.6s ease both;
}
@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
.ambient-glow {
  position: fixed;
  top: -30%;
  left: 50%;
  transform: translateX(-50%);
  width: 800px;
  height: 600px;
  background: radial-gradient(ellipse at center,
    rgba(232,97,26,0.06) 0%,
    rgba(232,97,26,0.02) 40%,
    transparent 70%);
  pointer-events: none;
  z-index: 0;
}
.login-card {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 400px;
  border-radius: 20px;
  background: var(--card-bg);
  border: 1px solid var(--border);
  box-shadow: 0 1px 3px rgba(0,0,0,0.04), 0 8px 32px -8px rgba(0,0,0,0.08);
}
.card-inner {
  padding: 40px 36px 32px;
  display: flex;
  flex-direction: column;
}
.logo-area { display: flex; justify-content: center; margin-bottom: 32px; }
.logo { width: 56px; height: 56px; object-fit: contain; border-radius: 12px; }
.auth-section {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
}
.title {
  font-family: 'Satoshi', sans-serif;
  font-weight: 700;
  font-size: 22px;
  line-height: 1.3;
  color: var(--text);
  margin: 0 0 6px;
  letter-spacing: -0.3px;
}
.subtitle {
  font-size: 14px;
  line-height: 1.5;
  color: var(--text-dim);
  margin: 0 0 24px;
  max-width: 300px;
}
.action-badge {
  margin-bottom: 16px;
  display: flex;
  justify-content: center;
}
.action-icon {
  width: 44px;
  height: 44px;
  color: var(--accent);
}
.btn {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  height: 48px;
  padding: 0 20px;
  border-radius: 12px;
  font-family: 'Satoshi', sans-serif;
  font-weight: 600;
  font-size: 14px;
  letter-spacing: 0.1px;
  cursor: pointer;
  transition: all 0.15s ease;
  border: none;
  outline: none;
  width: 100%;
}
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn + .btn { margin-top: 10px; }
.btn-primary {
  background: linear-gradient(135deg, var(--accent-strong) 0%, var(--accent-deep) 100%);
  color: #fff;
  box-shadow: 0 1px 2px rgba(0,0,0,0.1), 0 0 0 1px rgba(232,97,26,0.12) inset;
}
.btn-primary:not(:disabled):hover {
  background: linear-gradient(135deg, #ff6a1a 0%, var(--accent-strong) 100%);
  box-shadow: 0 4px 16px rgba(232,97,26,0.25), 0 0 0 1px rgba(232,97,26,0.15) inset;
  transform: translateY(-1px);
}
.btn-primary:not(:disabled):active { transform: translateY(0); }
.btn-secondary {
  background: rgba(0,0,0,0.03);
  color: var(--text);
  border: 1px solid rgba(0,0,0,0.08);
}
.btn-secondary:not(:disabled):hover {
  background: rgba(0,0,0,0.06);
  border-color: rgba(0,0,0,0.12);
  transform: translateY(-1px);
}
.btn-icon { width: 18px; height: 18px; flex-shrink: 0; }
.eth-icon { width: 14px; height: 22px; }
.divider {
  display: flex;
  align-items: center;
  gap: 14px;
  margin: 14px 0;
  width: 100%;
}
.divider-line { flex: 1; height: 1px; background: rgba(0,0,0,0.07); }
.divider-text {
  font-size: 12px;
  color: rgba(0,0,0,0.25);
  text-transform: uppercase;
  letter-spacing: 1px;
  font-weight: 500;
}
.success-badge { margin-bottom: 16px; display: flex; justify-content: center; }
.success-icon { width: 44px; height: 44px; color: var(--accent); }
.error-msg {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-top: 16px;
  padding: 10px 14px;
  border-radius: 10px;
  background: rgba(239,68,68,0.05);
  border: 1px solid rgba(239,68,68,0.12);
}
.error-msg span {
  font-size: 13px;
  line-height: 1.4;
  color: var(--danger);
}
.error-icon {
  width: 16px;
  height: 16px;
  color: var(--danger);
  flex-shrink: 0;
  margin-top: 1px;
}
.footer {
  margin-top: 28px;
  padding-top: 20px;
  border-top: 1px solid rgba(0,0,0,0.05);
  text-align: center;
}
.footer p {
  font-size: 11px;
  line-height: 1.5;
  color: rgba(0,0,0,0.3);
  margin: 0;
}
.footer a {
  color: rgba(0,0,0,0.45);
  text-decoration: none;
  transition: color 0.15s ease;
}
.footer a:hover { color: rgba(0,0,0,0.7); }
.result-section { display: flex; flex-direction: column; align-items: stretch; text-align: center; }
.result-section .title { text-align: center; }
.menu-list { display: flex; flex-direction: column; width: 100%; gap: 10px; }
.menu-list .btn { text-decoration: none; margin-top: 0; }
.warning-box {
  width: 100%;
  margin: 4px 0 16px;
  padding: 12px 14px;
  border-radius: 12px;
  background: rgba(220,38,38,0.06);
  border: 1px solid rgba(220,38,38,0.18);
  font-size: 13px;
  line-height: 1.5;
  color: var(--danger);
  text-align: left;
}
.confirm-label {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  margin-bottom: 16px;
  font-size: 13px;
  color: var(--text);
  cursor: pointer;
}
.confirm-label input { width: 16px; height: 16px; flex-shrink: 0; accent-color: var(--danger); }
.btn-danger {
  background: var(--danger);
  color: #fff;
  text-decoration: none;
  margin-top: 16px;
}
.btn-danger:hover { background: #b91c1c; transform: translateY(-1px); }
.btn-secondary[href] { text-decoration: none; margin-top: 16px; }
.device-list { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; text-align: left; }
.device-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--border-strong);
  background: rgba(0,0,0,0.02);
}
.device-meta { min-width: 0; }
.device-name {
  font-weight: 600;
  font-size: 14px;
  color: var(--text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.device-sub {
  font-size: 12px;
  color: var(--text-dim);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.device-actions { display: flex; gap: 12px; flex-shrink: 0; }
.btn-link {
  appearance: none;
  -webkit-appearance: none;
  background: none;
  border: none;
  padding: 0;
  margin: 0;
  font-family: inherit;
  line-height: inherit;
  font-size: 13px;
  font-weight: 600;
  color: var(--accent-strong);
  text-decoration: none;
  cursor: pointer;
}
.btn-link:hover { text-decoration: underline; }
.btn-link.danger { color: var(--danger); }
.info-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 12px 0;
  text-align: left;
}
.info-row {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 10px 12px;
  border-radius: 10px;
  background: rgba(0,0,0,0.03);
}
.info-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--text-mute);
}
.info-value { font-size: 13px; color: var(--text); word-break: break-all; }
"##;

const ACCOUNT_PAGE_JS: &str = r#"
const BASE = document.body.dataset.base;
const ACTION = document.body.dataset.action;
const DEVICE_ID = document.body.dataset.deviceId || '';
const TWO_RP = document.body.dataset.twoRp === 'true';
// Session state: set by the server on load (returning visit), or by the first
// re-auth response (this visit). Once authenticated, actions run against
// /account/action with the CSRF token and no fresh signature.
let AUTHED = document.body.dataset.authenticated === 'true';
let CSRF = document.body.dataset.csrf || '';
const $ = (id) => document.getElementById(id);

const CHECK_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon"><path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd"/></svg>';

// -- Session-backed action (no fresh signature) ------------------------------
// Runs an action against the live account session. Returns true on success.
async function accountAction(action, deviceId) {
  hideStatus();
  try {
    const r = await fetch(BASE + '/account/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: action, device_id: deviceId || null, csrf: CSRF })
    });
    if (r.ok) {
      const data = await r.json();
      if (data.csrf) CSRF = data.csrf;
      renderOutcome(data);
      return true;
    }
    if (r.status === 401) {
      // Session expired/invalid: drop back to a fresh re-auth.
      AUTHED = false;
      showReauth('Your session expired — please authenticate again.');
      return false;
    }
    showStatus((await r.text()) || 'Action failed.');
    return false;
  } catch (e) {
    showStatus('Error: ' + (e.message || e));
    return false;
  }
}

// Single-click confirm button (authenticated device_delete / deactivate / erase).
function confirmAction() {
  setBusy('btn-confirm', true, 'Working...');
  accountAction(ACTION, DEVICE_ID).finally(() => setBusy('btn-confirm', false));
}

// Session gone: reload so the page renders the unauthenticated re-auth buttons.
function showReauth(msg) {
  if (msg) showStatus(msg);
  setTimeout(() => { try { location.reload(); } catch (_) {} }, 1200);
}

async function authWallet() {
  hideStatus();
  setBusy('btn-wallet', true, 'Requesting signature...');
  try {
    if (!window.ethereum) { showStatus('No wallet detected. Install MetaMask or another EIP-1193 wallet.'); return; }
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    const address = accounts[0];
    const did = 'did:pkh:eip155:1:' + address;
    const domain = new URL(BASE).hostname;
    // C1: fetch a server-issued single-use nonce (+ Expiration Time + Resources)
    // bound to THIS action. The wallet signs these exact values; the server
    // consumes the nonce once and rejects any replay or cross-action reuse.
    const nr = await fetch(BASE + '/account/nonce?action=' + encodeURIComponent(ACTION));
    if (!nr.ok) { const t = await nr.text(); showStatus(t || 'Could not start the action.'); return; }
    const np = await nr.json();
    const issuedAt = new Date().toISOString();
    let message = domain + ' wants you to sign in with your Ethereum account:\n' +
      address + '\n\nConfirm account action.\n\nURI: ' + BASE + '\nVersion: 1\nChain ID: 1\n' +
      'Nonce: ' + np.nonce + '\nIssued At: ' + issuedAt + '\nExpiration Time: ' + np.expiration_time;
    if (np.resources && np.resources.length) {
      message += '\nResources:';
      for (const r of np.resources) message += '\n- ' + r;
    }
    const signature = await window.ethereum.request({ method: 'personal_sign', params: [message, address] });
    const r = await fetch(BASE + '/account/wallet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: ACTION, did, message, signature, device_id: DEVICE_ID || null })
    });
    if (r.ok) {
      const data = await r.json();
      AUTHED = true; syncSignOut(); if (data.csrf) CSRF = data.csrf;
      renderOutcome(data);
    } else {
      const t = await r.text();
      showStatus(t || 'Action failed.');
    }
  } catch (e) {
    showStatus('Wallet error: ' + (e.message || e));
  } finally {
    setBusy('btn-wallet', false);
  }
}

function hideSecondAssertion() {
  const wrap = $('passkey-second-assertion');
  if (wrap) wrap.classList.add('hidden');
  const btn = $('btn-passkey-continue');
  if (btn) btn.onclick = null;
}

function decodeRequestOptions(raw) {
  const pk = Object.assign({}, raw.publicKey);
  pk.challenge = base64ToBuffer(pk.challenge);
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: base64ToBuffer(c.id) }));
  }
  return { publicKey: pk };
}

async function postPasskeyFinish(sessionId, credential) {
  return fetch(BASE + '/account/passkey/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action: ACTION,
      device_id: DEVICE_ID || null,
      session_id: sessionId,
      id: credential.id,
      rawId: bufferToBase64(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: bufferToBase64(credential.response.authenticatorData),
        clientDataJSON: bufferToBase64(credential.response.clientDataJSON),
        signature: bufferToBase64(credential.response.signature),
        userHandle: credential.response.userHandle ? bufferToBase64(credential.response.userHandle) : null
      }
    })
  });
}

async function handlePasskeyFinishResponse(finishR, options, sessionId, useLegacy) {
  if (finishR.ok) {
    const data = await finishR.json();
    if (data && data.need_second_assertion === true && data.options) {
      const wrap = $('passkey-second-assertion');
      const btn = $('btn-passkey-continue');
      if (wrap && btn) {
        btn.onclick = () => continuePasskeySecondAssertion(sessionId, data.options, useLegacy);
        wrap.classList.remove('hidden');
      }
      return;
    }
    hideSecondAssertion();
    AUTHED = true; syncSignOut(); if (data.csrf) CSRF = data.csrf;
    renderOutcome(data);
    return;
  }
  hideSecondAssertion();
  const errBody = await finishR.clone().json().catch(() => null);
  if (errBody && errBody.error === 'unknown_credential') {
    // Progressive enhancement: prune the stale passkey from the picker. Privacy-safe
    // (only signals an id the client just presented), best-effort + feature-detected.
    // Only on the legacy RP (the host of this page); never signal the unified RP.
    try {
      if (
        window.PublicKeyCredential &&
        typeof PublicKeyCredential.signalUnknownCredential === 'function' &&
        options.publicKey.rpId &&
        options.publicKey.rpId === window.location.hostname
      ) {
        await PublicKeyCredential.signalUnknownCredential({ rpId: options.publicKey.rpId, credentialId: errBody.credential_id });
      }
    } catch (e) { /* best-effort prune; ignore */ }
    showStatus(errBody.message || 'This passkey is no longer valid. Remove it from your device settings or use another sign-in method.');
  } else {
    const t = await finishR.text();
    showStatus(t || 'Passkey authentication failed.');
  }
}

function handlePasskeyCatch(e) {
  // A cancelled / no-credential ceremony (NotAllowedError) is common when the
  // scoped key lives on another device; steer to the escape hatch / wallet rather
  // than a raw error string.
  if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) {
    showStatus('No passkey was used. Try "Use a different passkey" above, approve on another device, or sign with your wallet.');
  } else {
    showStatus('Passkey error: ' + (e.message || e));
  }
}

async function continuePasskeySecondAssertion(sessionId, rawSecondOptions, useLegacy) {
  hideStatus();
  setBusy('btn-passkey-continue', true, 'Authenticating...');
  try {
    const options = decodeRequestOptions(rawSecondOptions);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    const finishR = await postPasskeyFinish(sessionId, credential);
    await handlePasskeyFinishResponse(finishR, options, sessionId, useLegacy);
  } catch (e) {
    handlePasskeyCatch(e);
  } finally {
    setBusy('btn-passkey-continue', false);
  }
}

async function authPasskey(forceAll, useLegacy) {
  hideStatus();
  hideSecondAssertion();
  const legacy = !!(useLegacy && TWO_RP);
  const busyId = legacy ? 'btn-passkey-legacy' : 'btn-passkey';
  setBusy(busyId, true, 'Authenticating...');
  try {
    const startR = await fetch(BASE + '/account/passkey/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // `all:true` is the escape hatch: re-run usernameless (offer every key) even
      // when the siwx_user cookie scoped this picker to one account.
      body: JSON.stringify({ action: ACTION, all: !!forceAll, legacy })
    });
    if (!startR.ok) { showStatus('Failed to start passkey authentication.'); return; }
    const startData = await startR.json();
    // Identity-scoped picker: when the server recognises this browser's account it
    // returns `detected_mxid` and an allowCredentials limited to that account's keys.
    // Surface "use a different passkey" so another account is never locked out.
    renderPasskeyScope(forceAll ? null : startData.detected_mxid, legacy);
    const sessionId = startData.session_id;
    const options = decodeRequestOptions(startData);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    const finishR = await postPasskeyFinish(sessionId, credential);
    await handlePasskeyFinishResponse(finishR, options, sessionId, legacy);
  } catch (e) {
    handlePasskeyCatch(e);
  } finally {
    setBusy(busyId, false);
  }
}

// Render the "Showing passkeys for @mxid — use a different passkey" hint when the
// picker is identity-scoped (detected_mxid present), or hide it (usernameless). The
// mxid is set via textContent (never innerHTML) so it can never inject markup, and
// the link is styled inline so it does not depend on a page-specific CSS class.
function renderPasskeyScope(mxid, useLegacy) {
  const el = $('passkey-scope');
  if (!el) return;
  el.textContent = '';
  if (!mxid) { el.classList.add('hidden'); return; }
  el.appendChild(document.createTextNode('Showing passkeys for ' + mxid + '. '));
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn-link';
  btn.id = 'passkey-escape';
  btn.textContent = 'Use a different passkey';
  btn.style.cssText = 'background:none;border:none;padding:0;font:inherit;color:inherit;text-decoration:underline;cursor:pointer;';
  btn.onclick = () => authPasskey(true, !!useLegacy);
  el.appendChild(btn);
  el.classList.remove('hidden');
}

// -- Outcome rendering (MSC4191) ---------------------------------------------

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function actionUrl(action, deviceId) {
  let u = BASE + '/account?action=' + encodeURIComponent(action);
  if (deviceId) u += '&device_id=' + encodeURIComponent(deviceId);
  return u;
}

function lastSeen(d) {
  if (!d.last_seen_ts) return 'never';
  try { return new Date(d.last_seen_ts).toLocaleString(); } catch (_) { return String(d.last_seen_ts); }
}

function infoRow(label, value) {
  return '<div class="info-row"><span class="info-label">' + esc(label) +
    '</span><span class="info-value">' + esc(value) + '</span></div>';
}

function setAccountPhase(phase) {
  document.body.dataset.uiPhase = phase;
}

function renderOutcome(data) {
  switch (data && data.kind) {
    case 'completed':
      // Only the cross-signing reset answers 'completed'. What it completes is the
      // approval: the client still has to publish its new keys, and the reset is not
      // done until it has.
      if (notifyOpenerResetApproved()) {
        setAccountPhase('reset_opener_notified');
        showTerminal('Reset approved',
          'Your app is finishing the reset of your encryption keys. You can close this page.', true);
      } else {
        setAccountPhase('reset_manual_retry');
        showTerminal('Reset approved',
          'Return to your app to finish resetting your encryption keys. In Element, select Retry.', false);
      }
      break;
    case 'reset_unconfirmed':
      // Truthful non-success: the reset grant could not be confirmed effective.
      // NEVER show the success banner here. Surface the server's guidance and keep
      // the page open so the user can retry.
      setAccountPhase('reset_unconfirmed');
      showStatus(data.guidance || 'We could not confirm your encryption identity reset took effect. Please try again or contact support.');
      break;
    case 'deleted':
      setAccountPhase('session_active');
      showTerminal('Session signed out', 'This device can no longer access your account.', false);
      // Stay in-session: re-list without a fresh signature.
      $('terminal-actions').innerHTML =
        '<button class="btn btn-secondary" data-act="org.matrix.devices_list">Back to your sessions</button>';
      break;
    case 'deactivated':
      setAccountPhase('deactivated');
      showTerminal('Account deactivated', 'Your account has been deactivated and you have been signed out everywhere.', false);
      break;
    case 'erased':
      setAccountPhase('erased');
      showTerminal('Account erased', 'Your account and all of its data have been permanently erased. This cannot be undone.', false);
      break;
    case 'reactivated':
      setAccountPhase('session_active');
      showTerminal('Account reactivated', 'Your account is active again. You can sign in as usual.', false);
      break;
    case 'profile':
      setAccountPhase('session_active');
      showResult('<div class="success-badge">' + CHECK_SVG + '</div>' +
        '<h1 class="title">Your account</h1>' +
        '<div class="info-list">' + infoRow('Matrix ID', data.user_id) + infoRow('DID', data.did) + '</div>');
      break;
    case 'devices':
      setAccountPhase('session_active');
      renderDevices(data.devices || []);
      break;
    case 'device':
      setAccountPhase('session_active');
      renderDevice(data.device);
      break;
    default:
      setAccountPhase('session_active');
      showTerminal('Done', 'You can close this page.', true);
  }
}

// Tell the client that opened this page that the reset is approved, so it publishes its
// new cross-signing keys at once. Element Web opens this page with window.open from its
// MSC4312 card ("Continue to account" / "Retry") and listens there for the message
// "authDone" from exactly that window (FallbackAuthEntry: it compares event.source);
// on it, it repeats the keys/device_signing/upload that Synapse refused. Without the
// message the person has to go back and select Retry; a reset left at that point is
// half done: the new private keys are already in secret storage, the server still
// publishes the old public ones, and the client can neither verify nor link a device.
// The target origin is '*' because this page cannot know the client's origin (a
// cross-origin opener's location is unreadable) and the message is the fixed word
// "authDone": it carries nothing about the account, and acting on it only repeats a
// request the opener itself must authorize with its own access token.
// Returns whether a message was sent.
function notifyOpenerResetApproved() {
  if (ACTION !== 'org.matrix.cross_signing_reset') return false;
  try {
    if (!window.opener || window.opener.closed) return false;
    window.opener.postMessage('authDone', '*');
    return true;
  } catch (_) {
    return false;
  }
}

function deviceRow(d) {
  const name = esc(d.display_name || d.device_id);
  const ip = d.last_seen_ip ? ' &middot; ' + esc(d.last_seen_ip) : '';
  return '<div class="device-row"><div class="device-meta">' +
    '<div class="device-name">' + name + '</div>' +
    '<div class="device-sub">' + esc(d.device_id) + ' &middot; ' + esc(lastSeen(d)) + ip + '</div>' +
    '</div><div class="device-actions">' +
    '<button class="btn-link" data-act="org.matrix.device_view" data-dev="' + esc(d.device_id) + '">View</button>' +
    '<button class="btn-link danger" data-act="org.matrix.device_delete" data-dev="' + esc(d.device_id) + '">Sign out</button>' +
    '</div></div>';
}

function renderDevices(devices) {
  const body = devices.length
    ? '<div class="device-list">' + devices.map(deviceRow).join('') + '</div>'
    : '<p class="subtitle">No active sessions.</p>';
  showResult('<h1 class="title">Your sessions</h1>' + body);
}

function renderDevice(d) {
  if (!d) { showStatus('Device not found.'); return; }
  showResult('<h1 class="title">Session details</h1>' +
    '<div class="info-list">' +
      infoRow('Name', d.display_name || '(unnamed)') +
      infoRow('Device ID', d.device_id) +
      infoRow('Last seen', lastSeen(d)) +
      (d.last_seen_ip ? infoRow('Last IP', d.last_seen_ip) : '') +
    '</div>' +
    '<button class="btn btn-danger" data-act="org.matrix.device_delete" data-dev="' + esc(d.device_id) + '">Sign out this session</button>' +
    // Clicks are handled in-page (preventDefault, no history entry), so browser
    // Back leaves the account page entirely. This is the only way back to the list.
    '<button class="btn btn-secondary" data-act="org.matrix.devices_list">Back to your sessions</button>');
}

function showResult(html) {
  $('auth-section').classList.add('hidden');
  $('terminal-section').classList.add('hidden');
  hideStatus();
  const el = $('result-section');
  el.innerHTML = html;
  el.classList.remove('hidden');
}

function showTerminal(title, subtitle, autoClose) {
  $('auth-section').classList.add('hidden');
  $('result-section').classList.add('hidden');
  hideStatus();
  const section = $('terminal-section');
  $('terminal-badge').innerHTML = CHECK_SVG;
  $('terminal-title').textContent = title;
  $('terminal-subtitle').textContent = subtitle || 'You can close this page.';
  $('terminal-actions').innerHTML = '';
  section.classList.remove('hidden');
  // Auto-close only for terminal side effects (works when opened by window.open).
  if (autoClose) setTimeout(() => { try { window.close(); } catch (_) {} }, 3000);
}

function showStatus(msg) {
  const el = $('status');
  $('status-text').textContent = msg;
  el.classList.remove('hidden');
}

function hideStatus() { $('status').classList.add('hidden'); }

function setBusy(id, busy, label) {
  const el = $(id);
  if (!el) return;
  el.disabled = !!busy;
  if (label !== undefined) {
    if (busy) {
      if (!el.dataset.origLabel) el.dataset.origLabel = el.querySelector('span').textContent;
      el.querySelector('span').textContent = label;
    } else if (el.dataset.origLabel) {
      el.querySelector('span').textContent = el.dataset.origLabel;
      delete el.dataset.origLabel;
    }
  }
}

function base64ToBuffer(b64) {
  const padding = '='.repeat((4 - (b64.length % 4)) % 4);
  const s = (b64 + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(s);
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  return buf.buffer;
}
function bufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  bytes.forEach((b) => s += String.fromCharCode(b));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Danger confirmation gate (deactivate or erase): keep the action buttons
// disabled until the user ticks the confirm box. Covers BOTH the unauthenticated
// re-auth buttons (btn-wallet/btn-passkey) and the authenticated single-click
// confirm button (btn-confirm). Only the checkbox id differs per gate.
(function () {
  const cb = $('confirm-deactivate') || $('confirm-erase');
  if (!cb) return;
  const sync = () => {
    ['btn-wallet', 'btn-passkey', 'btn-passkey-legacy', 'btn-confirm'].forEach((id) => {
      const b = $(id);
      if (b) b.disabled = !cb.checked;
    });
  };
  cb.addEventListener('change', sync);
  sync();
})();

// Explicit sign-out (POST /account/sign_out): ends this browser's account
// session and passkey-picker hint and clears both cookies. Shown while the page
// is authenticated.
function syncSignOut() {
  const b = $('btn-sign-out');
  if (b) b.classList.toggle('hidden', !AUTHED);
}
async function signOut() {
  hideStatus();
  try {
    const r = await fetch(BASE + '/account/sign_out', { method: 'POST' });
    if (!r.ok) { showStatus('Sign-out failed — please try again.'); return; }
    AUTHED = false; CSRF = ''; syncSignOut();
    showTerminal('Signed out', 'This browser is signed out of account management.', false);
  } catch (_) {
    showStatus('Sign-out failed — please try again.');
  }
}
syncSignOut();

// In-page session actions: device View/Sign out buttons and the "back to
// sessions" button carry data-act/data-dev and run against the live session
// (no navigation, no fresh signature).
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-act]');
  if (!b) return;
  ev.preventDefault();
  accountAction(b.getAttribute('data-act'), b.getAttribute('data-dev') || null);
});

// Authenticated landing: read actions auto-run on load (no button); destructive
// actions render their own single confirm button (handled above). The empty
// landing action shows the menu, which navigates normally.
(function () {
  if (!AUTHED || !ACTION) return;
  const AUTO_RUN = [
    'org.matrix.profile',
    'org.matrix.devices_list', 'org.matrix.sessions_list',
    'org.matrix.device_view', 'org.matrix.session_view',
    // The org.matrix. name is the legacy alias, accepted for one upgrade cycle.
    'io.inblock.account_reactivate', 'org.matrix.account_reactivate',
    'org.matrix.cross_signing_reset'
  ];
  if (AUTO_RUN.indexOf(ACTION) !== -1) accountAction(ACTION, DEVICE_ID);
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn account_page_renders_cross_signing_reset() {
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.cross_signing_reset".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html.contains("Reset encryption keys"));
        assert!(html.contains("cross-signing keys"));
        assert!(html.contains(r#"data-action="org.matrix.cross_signing_reset""#));
        assert!(html.contains(r#"data-base="https://siwx.example.com""#));
    }

    #[test]
    fn account_page_renders_without_action() {
        let html = account_page(
            AccountPageQuery {
                action: None,
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html.contains("Account"));
        assert!(html.contains("Manage your account"));
        assert!(html.contains(r#"data-action="""#));
    }

    #[test]
    fn account_page_empty_action_renders_menu() {
        // Element Web's generic "Manage account" opens the bare page (no action).
        // It must render a navigable menu, NOT the auth buttons.
        let html = account_page(
            AccountPageQuery {
                action: None,
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("action=org.matrix.profile"),
            "menu must link to profile"
        );
        assert!(
            html.contains("action=org.matrix.devices_list"),
            "menu must link to sessions"
        );
        assert!(
            html.contains("action=org.matrix.account_deactivate"),
            "menu must link to deactivate"
        );
        // The auth BUTTONS (which invoke authWallet on click) must be absent so
        // an empty action is never POSTed. The bare `authWallet` function lives
        // in the shared embedded JS regardless, so assert on the onclick that is
        // unique to the rendered button, not on the function name.
        assert!(
            !html.contains(r#"onclick="authWallet()""#),
            "menu must NOT render the auth buttons (no empty-action POST)"
        );
    }

    /// The account page carries the operator's legal links and no others, and
    /// its title names the issuer host rather than a brand.
    #[test]
    fn account_page_footer_and_title_follow_the_deployment() {
        let query = || AccountPageQuery {
            action: None,
            device_id: None,
            id_token_hint: None,
        };
        let bare = account_page_inner(query(), "https://id.example.org", None, "").0;
        assert!(!bare.contains("/legal/"), "no default legal links");
        assert!(
            !bare.contains(r#"class="footer""#),
            "no footer without legal links"
        );
        assert!(bare.contains("<title>Account · id.example.org</title>"));

        let tos = url::Url::parse("https://legal.example.org/terms").unwrap();
        let footer = crate::oidc::legal_footer_html(Some(&tos), None);
        let linked = account_page_inner(query(), "https://id.example.org", None, &footer).0;
        assert!(linked.contains(r#"<a href="https://legal.example.org/terms">Terms of Use</a>"#));
    }

    #[test]
    fn account_page_deactivate_shows_confirmation() {
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.account_deactivate".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains(
                "Your account stays deactivated until you reactivate it from this page. \
                 To delete your data permanently, use Erase instead."
            ),
            "deactivate gate must say how long it lasts and point to Erase"
        );
        assert!(
            html.contains("I understand my account will be deactivated until I reactivate it"),
            "the checkbox must name what the user confirms"
        );
        assert!(
            html.contains(r#"id="confirm-deactivate""#),
            "deactivate gate must have the confirm checkbox"
        );
        assert!(
            html.contains(r#"onclick="authWallet()" disabled>"#),
            "deactivate gate must start with the wallet button disabled"
        );
        assert!(
            html.contains(r#"onclick="authPasskey()" disabled>"#),
            "deactivate gate must start with the passkey button disabled"
        );
        assert!(
            html.contains(r#"onclick="authWallet()""#),
            "deactivate gate still has the (gated) auth buttons"
        );
    }

    /// The user can reverse a deactivation (`erase: false`) themselves with the
    /// reactivate action, so its page must say exactly that and must not call
    /// the deactivation permanent; an erasure cannot be reversed, so its warning
    /// keeps "cannot be undone". Both page states: before re-authentication and
    /// with a live account session.
    #[test]
    fn deactivation_is_described_as_reversible_and_only_erasure_as_final() {
        for authed in [false, true] {
            let deactivate = auth_section_html(
                Some(Action::AccountDeactivate),
                false,
                "https://siwx.example.com",
                authed,
            );
            assert!(
                deactivate.contains(
                    "Your account stays deactivated until you reactivate it from this page. \
                     To delete your data permanently, use Erase instead."
                ),
                "authed={authed}: {deactivate}"
            );
            assert!(
                deactivate
                    .contains("I understand my account will be deactivated until I reactivate it"),
                "authed={authed}: {deactivate}"
            );
            for claim in [
                "cannot be undone",
                "cannot undo",
                "permanently deactivat",
                "this is permanent",
                "irreversible",
            ] {
                assert!(
                    !deactivate.to_lowercase().contains(claim),
                    "authed={authed}: the user can reactivate, so a deactivation must not \
                     be described as final ({claim:?}): {deactivate}"
                );
            }

            let erase = auth_section_html(
                Some(Action::AccountErase),
                false,
                "https://siwx.example.com",
                authed,
            );
            assert!(
                erase.contains("This cannot be undone."),
                "authed={authed}: erasure is irreversible and must say so: {erase}"
            );
        }
    }

    #[test]
    fn account_page_erase_shows_stronger_confirmation() {
        // AC3/AC5: erasure is irreversible and must gate the auth buttons behind
        // a danger confirmation that is stronger than deactivate: it warns the
        // erasure is permanent AND that profile/media/room memberships are
        // deleted, behind a #confirm-erase checkbox.
        let html = account_page(
            AccountPageQuery {
                action: Some("io.inblock.account_erase".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("irreversible"),
            "erase gate must warn it is irreversible"
        );
        assert!(
            html.contains("permanently deletes"),
            "erase gate must warn it permanently deletes data"
        );
        assert!(
            html.to_lowercase().contains("room membership"),
            "erase gate must spell out profile/media/room memberships are deleted"
        );
        assert!(
            html.contains(r#"id="confirm-erase""#),
            "erase gate must have the #confirm-erase checkbox"
        );
        assert!(
            html.contains(r#"onclick="authWallet()" disabled>"#),
            "erase gate must start with the wallet button disabled"
        );
        assert!(
            html.contains(r#"onclick="authPasskey()" disabled>"#),
            "erase gate must start with the passkey button disabled"
        );
    }

    #[test]
    fn account_page_menu_links_erase() {
        // The bare /account home menu must offer a danger-styled erase entry.
        let html = account_page(
            AccountPageQuery {
                action: None,
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("action=io.inblock.account_erase"),
            "home menu must link to account_erase"
        );
        // It must be the danger-styled entry (stronger than deactivate's link).
        assert!(
            html.contains(r#"class="btn btn-danger" href="https://siwx.example.com/account?action=io.inblock.account_erase""#),
            "erase menu entry must be danger-styled"
        );
        assert!(
            html.contains("action=io.inblock.account_reactivate"),
            "home menu must link to account_reactivate under its new name"
        );
    }

    #[test]
    fn account_page_reactivate_is_benign_no_scary_gate() {
        // Reactivation is benign: it keeps the plain auth buttons (no confirm
        // gate, buttons NOT disabled) and renders its own title. The legacy
        // name renders the same page for as long as it is an alias.
        for action in [
            "io.inblock.account_reactivate",
            "org.matrix.account_reactivate",
        ] {
            let html = account_page(
                AccountPageQuery {
                    action: Some(action.to_string()),
                    device_id: None,
                    id_token_hint: None,
                },
                "https://siwx.example.com",
            )
            .0;
            assert!(
                html.contains("Reactivate account"),
                "{action}: reactivate page must have its own title"
            );
            assert!(
                html.contains(r#"onclick="authWallet()""#)
                    && !html.contains(r#"onclick="authWallet()" disabled>"#),
                "{action}: reactivate must keep the (enabled) auth buttons, no confirm gate"
            );
            assert!(
                !html.contains(r#"id="confirm-erase""#),
                "{action}: reactivate must not show the erase confirm gate"
            );
        }
    }

    #[test]
    fn account_page_js_renders_erased_and_reactivated_and_gates_confirm() {
        // The page JS must render the new outcomes and wire #confirm-erase.
        let html = account_page(
            AccountPageQuery {
                action: Some("io.inblock.account_erase".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("case 'erased':"),
            "JS must render the erased outcome"
        );
        assert!(
            html.contains("case 'reactivated':"),
            "JS must render the reactivated outcome"
        );
        assert!(
            html.contains("confirm-erase"),
            "JS must reference the confirm-erase checkbox"
        );
    }

    #[test]
    fn account_page_normal_action_keeps_auth_buttons() {
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.profile".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains(r#"onclick="authWallet()""#),
            "normal action keeps wallet button"
        );
        assert!(
            html.contains(r#"onclick="authPasskey()""#),
            "normal action keeps passkey button"
        );
        assert!(
            !html.contains(r#"id="confirm-deactivate""#),
            "normal action has no deactivate confirm gate"
        );
        assert!(
            !html.contains("action=org.matrix.devices_list"),
            "normal action does not render the menu"
        );
    }

    #[test]
    fn account_page_sanitizes_action() {
        let html = account_page(
            AccountPageQuery {
                action: Some("<script>alert(1)</script>".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("data-action=\"scriptalert1script\""));
    }

    #[test]
    fn account_page_uses_brand_styling() {
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.cross_signing_reset".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("api.fontshare.com/css?f[]=satoshi"),
            "Satoshi font must be loaded"
        );
        assert!(
            html.contains("--accent: #E8611A"),
            "brand accent must be set"
        );
        assert!(
            html.contains("ambient-glow"),
            "ambient glow must be present"
        );
        assert!(html.contains("inblockio-logo.png"), "logo must be present");
    }

    #[test]
    fn account_page_has_wallet_and_passkey_buttons() {
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.cross_signing_reset".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html.contains("Sign with wallet"));
        assert!(html.contains("Sign with passkey"));
        assert!(html.contains("/account/wallet"));
        assert!(html.contains("/account/passkey/start"));
        assert!(html.contains("/account/passkey/finish"));
    }

    #[test]
    fn account_page_renders_device_view_with_device_id() {
        // AC2: the device_view deep link must render without an "Unsupported
        // action" error and carry the device_id through to the client.
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.device_view".to_string()),
                device_id: Some("ABCDEFGHIJ".to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html.contains(r#"data-action="org.matrix.device_view""#));
        assert!(html.contains(r#"data-device-id="ABCDEFGHIJ""#));
        assert!(html.contains("Session details"));
        assert!(!html.contains("Unsupported action"));
    }

    #[test]
    fn account_page_renders_session_alias_like_device() {
        // session_view must render identically to device_view (same title).
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.session_view".to_string()),
                device_id: Some("DEV".to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html.contains("Session details"));
    }

    #[test]
    fn account_page_titles_match_action() {
        let title_for = |action: &str| {
            account_page(
                AccountPageQuery {
                    action: Some(action.to_string()),
                    device_id: Some("D".to_string()),
                    id_token_hint: None,
                },
                "https://siwx.example.com",
            )
            .0
        };
        assert!(title_for("org.matrix.devices_list").contains("Your sessions"));
        assert!(title_for("org.matrix.profile").contains("Your account"));
        assert!(title_for("org.matrix.device_delete").contains("Sign out device"));
    }

    #[test]
    fn account_page_escapes_device_id_no_xss() {
        // A malicious device_id must not break out of the data-device-id attribute
        // or inject a <script>: the HTML metacharacters are escaped, not stripped.
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.device_view".to_string()),
                device_id: Some(r#""><script>alert(1)</script>"#.to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(!html.contains("<script>alert"), "no raw script injection");
        assert!(
            !html.contains(r#"data-device-id=""><script"#),
            "the closing quote must be escaped so the attribute cannot break out"
        );
        assert!(
            html.contains(r#"data-device-id="&quot;&gt;&lt;script&gt;"#),
            "device_id metacharacters must be HTML-escaped, not stripped"
        );
    }

    #[test]
    fn account_page_preserves_base64_device_id() {
        // REGRESSION: matrix-rust-sdk / Element X device ids are standard base64
        // (contain '/', '+', '='). The page must embed them VERBATIM so the
        // device_view / device_delete deep link can match the real device.
        let dev = "MjGFNfjj95k5VngxejhaWTG0i0/apJk84AyFCtzlVjQ";
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.device_view".to_string()),
                device_id: Some(dev.to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains(&format!(r#"data-device-id="{dev}""#)),
            "base64 device id (with '/') must be preserved verbatim, got page:\n{}",
            &html[..html.find("data-device-id").map(|i| i + 80).unwrap_or(0)]
        );
        // And the plus/equals variants survive too.
        let dev2 = "dU+Mpp7R3CwoAmVUyJlVEFxpdxxDQbx3OD9Gtv0OxnU=";
        let html2 = account_page(
            AccountPageQuery {
                action: Some("org.matrix.device_delete".to_string()),
                device_id: Some(dev2.to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(html2.contains(&format!(r#"data-device-id="{dev2}""#)));
    }

    #[test]
    fn account_page_js_has_outcome_render_hooks() {
        // The page JS must render every ActionOutcome kind (H8).
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.devices_list".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        for hook in [
            "renderOutcome",
            "renderDevices",
            "renderDevice",
            "result-section",
            "org.matrix.device_delete",
            "org.matrix.devices_list",
            "DEVICE_ID",
        ] {
            assert!(html.contains(hook), "account page JS missing hook: {hook}");
        }
    }

    #[test]
    fn account_page_js_device_detail_offers_back_to_sessions() {
        // The session-detail view must offer a way back to the list. Every
        // `data-act` click is handled in-page (`preventDefault`, no history
        // entry), so browser Back leaves the account page entirely: without this
        // button the detail view is a dead end whose only exit is signing the
        // session out.
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.device_view".to_string()),
                device_id: Some("SIWX_abc".to_string()),
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        // Scope the assertion to renderDevice's own body. The 'deleted' terminal
        // carries a byte-identical button, so a page-wide `contains` would still
        // pass after the detail view lost its own.
        let start = html
            .find("function renderDevice(d) {")
            .expect("page JS must define renderDevice");
        let after_start = &html[start..];
        let end = after_start[1..]
            .find("\nfunction ")
            .map(|i| i + 1)
            .unwrap_or(after_start.len());
        let body = &after_start[..end];
        assert!(
            body.contains(r#"data-act="org.matrix.devices_list""#),
            "renderDevice must offer a back-to-sessions action, got: {body}"
        );
        assert!(
            body.contains("Back to your sessions"),
            "renderDevice back action must carry its user-facing label, got: {body}"
        );
    }

    #[test]
    fn account_page_js_renders_deactivated_and_gates_confirm() {
        // The page JS must render the 'deactivated' outcome and wire the
        // confirm-deactivate checkbox to the auth buttons.
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.account_deactivate".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("case 'deactivated':"),
            "JS must render the deactivated outcome"
        );
        assert!(
            html.contains("Account deactivated"),
            "deactivated terminal title must be present"
        );
        assert!(
            html.contains("confirm-deactivate"),
            "JS must reference the confirm-deactivate checkbox"
        );
    }

    #[test]
    fn sanitize_action_strips_unsafe_chars() {
        assert_eq!(sanitize_action(""), "");
        assert_eq!(
            sanitize_action("org.matrix.cross_signing_reset"),
            "org.matrix.cross_signing_reset"
        );
        assert_eq!(
            sanitize_action("<script>alert(1)</script>"),
            "scriptalert1script"
        );
        assert_eq!(sanitize_action("'; DROP TABLE--"), "DROPTABLE");
        assert_eq!(sanitize_action(&"A".repeat(100)).len(), 64);
    }

    #[test]
    fn canonical_action_maps_stable_names() {
        assert_eq!(
            canonical_action("org.matrix.profile"),
            Some(Action::Profile)
        );
        assert_eq!(
            canonical_action("org.matrix.devices_list"),
            Some(Action::DevicesList)
        );
        assert_eq!(
            canonical_action("org.matrix.device_view"),
            Some(Action::DeviceView)
        );
        assert_eq!(
            canonical_action("org.matrix.device_delete"),
            Some(Action::DeviceDelete)
        );
        assert_eq!(
            canonical_action("org.matrix.cross_signing_reset"),
            Some(Action::CrossSigningReset)
        );
    }

    #[test]
    fn canonical_action_accepts_account_deactivate() {
        assert_eq!(
            canonical_action("org.matrix.account_deactivate"),
            Some(Action::AccountDeactivate)
        );
    }

    #[test]
    fn canonical_action_accepts_erase_and_reactivate() {
        assert_eq!(
            canonical_action("io.inblock.account_erase"),
            Some(Action::AccountErase)
        );
        assert_eq!(
            canonical_action("io.inblock.account_reactivate"),
            Some(Action::Reactivate)
        );
    }

    /// The pre-rename `org.matrix.` names stay accepted, mapped to the same
    /// action, and parse like any other name, so a client that learned them
    /// keeps working for one upgrade cycle.
    #[test]
    fn legacy_erase_and_reactivate_names_are_accepted_as_aliases() {
        assert_eq!(
            canonical_action("org.matrix.account_erase"),
            canonical_action("io.inblock.account_erase")
        );
        assert_eq!(
            canonical_action("org.matrix.account_reactivate"),
            canonical_action("io.inblock.account_reactivate")
        );
        assert_eq!(
            parse_action("org.matrix.account_erase").unwrap(),
            Action::AccountErase
        );
        assert_eq!(
            parse_action("org.matrix.account_reactivate").unwrap(),
            Action::Reactivate
        );
    }

    /// With a live account session, reactivation runs on page load. The page
    /// JS keys that on the raw action string, so it must list the new name and,
    /// while it is accepted, the legacy alias.
    #[test]
    fn the_page_auto_runs_reactivation_under_both_names() {
        let html = account_page_inner(
            AccountPageQuery {
                action: Some("io.inblock.account_reactivate".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
            Some("csrf"),
            "",
        )
        .0;
        assert!(
            html.contains("'io.inblock.account_reactivate', 'org.matrix.account_reactivate'"),
            "AUTO_RUN must list both reactivate names"
        );
    }

    /// The two actions outside the Matrix spec are advertised only under this
    /// project's namespace; `org.matrix.` belongs to matrix.org.
    #[test]
    fn non_spec_actions_are_advertised_only_under_the_io_inblock_namespace() {
        for legacy in ["org.matrix.account_erase", "org.matrix.account_reactivate"] {
            assert!(
                !SUPPORTED_ACTIONS.contains(&legacy),
                "{legacy} is an alias only and must not be advertised"
            );
        }
        let menu = menu_html("https://siwx.example.com");
        assert!(
            !menu.contains("org.matrix.account_erase")
                && !menu.contains("org.matrix.account_reactivate"),
            "the menu must link the new names: {menu}"
        );
    }

    #[test]
    fn supported_actions_include_erase_and_reactivate() {
        // H6/AC5: both new lifecycle actions must be advertised (and so flow into
        // OIDC discovery), and every advertised action must be dispatchable.
        assert!(
            SUPPORTED_ACTIONS.contains(&"io.inblock.account_erase"),
            "SUPPORTED_ACTIONS must advertise account_erase"
        );
        assert!(
            SUPPORTED_ACTIONS.contains(&"io.inblock.account_reactivate"),
            "SUPPORTED_ACTIONS must advertise account_reactivate"
        );
        for action in SUPPORTED_ACTIONS {
            assert!(
                canonical_action(action).is_some(),
                "advertised action {action} has no canonical mapping"
            );
        }
    }

    #[test]
    fn erase_and_reactivate_outcomes_serialize_with_kind_tag() {
        use serde_json::json;
        assert_eq!(
            serde_json::to_value(ActionOutcome::Erased).unwrap(),
            json!({ "kind": "erased" })
        );
        assert_eq!(
            serde_json::to_value(ActionOutcome::Reactivated).unwrap(),
            json!({ "kind": "reactivated" })
        );
    }

    #[test]
    fn parse_action_empty_is_missing_action() {
        match parse_action("") {
            Err(CustomError::BadRequest(msg)) => assert!(
                msg.contains("Missing action"),
                "empty action message should say 'Missing action', got: {msg}"
            ),
            other => panic!("expected BadRequest(Missing action), got {other:?}"),
        }
    }

    #[test]
    fn parse_action_unknown_is_unsupported_action() {
        match parse_action("org.matrix.foo") {
            Err(CustomError::BadRequest(msg)) => assert!(
                msg.contains("Unsupported action: org.matrix.foo"),
                "unknown action message should echo the action, got: {msg}"
            ),
            other => panic!("expected BadRequest(Unsupported action), got {other:?}"),
        }
    }

    #[test]
    fn parse_action_known_returns_action() {
        assert_eq!(
            parse_action("org.matrix.account_deactivate").unwrap(),
            Action::AccountDeactivate
        );
    }

    #[test]
    fn canonical_action_collapses_session_aliases() {
        // session_* aliases must behave identically to their device_* form.
        assert_eq!(
            canonical_action("org.matrix.sessions_list"),
            canonical_action("org.matrix.devices_list")
        );
        assert_eq!(
            canonical_action("org.matrix.session_view"),
            canonical_action("org.matrix.device_view")
        );
        assert_eq!(
            canonical_action("org.matrix.session_end"),
            canonical_action("org.matrix.device_delete")
        );
    }

    #[test]
    fn canonical_action_rejects_unknown() {
        assert_eq!(canonical_action("org.matrix.unknown"), None);
        assert_eq!(canonical_action(""), None);
        assert_eq!(canonical_action("device_view"), None); // missing namespace
    }

    #[test]
    fn supported_actions_cover_acceptance_criteria() {
        // AC1: the advertised set must contain at least these four real actions
        // plus their session_* aliases, plus cross_signing_reset.
        for required in [
            "org.matrix.profile",
            "org.matrix.devices_list",
            "org.matrix.device_view",
            "org.matrix.device_delete",
            "org.matrix.cross_signing_reset",
            "org.matrix.account_deactivate",
            "org.matrix.sessions_list",
            "org.matrix.session_view",
            "org.matrix.session_end",
        ] {
            assert!(
                SUPPORTED_ACTIONS.contains(&required),
                "SUPPORTED_ACTIONS missing {required}"
            );
        }
        // Every advertised action must be dispatchable (no advertised-but-unhandled drift).
        for action in SUPPORTED_ACTIONS {
            assert!(
                canonical_action(action).is_some(),
                "advertised action {action} has no canonical mapping"
            );
        }
    }

    // -- Prerequisite guards (H6/H7) ------------------------------------------

    #[test]
    fn require_device_id_rejects_missing_and_empty() {
        assert!(require_device_id(None).is_err());
        assert!(require_device_id(Some("")).is_err());
        assert_eq!(require_device_id(Some("DEV")).unwrap(), "DEV");
    }

    #[test]
    fn require_server_name_rejects_missing_and_empty() {
        assert!(require_server_name(None).is_err());
        assert!(require_server_name(Some("")).is_err());
        assert_eq!(
            require_server_name(Some("matrix.example.com")).unwrap(),
            "matrix.example.com"
        );
    }

    #[test]
    fn require_synapse_rejects_absent_client() {
        assert!(require_synapse(None).is_err());
        let client = SynapseClient::new("http://synapse", "secret");
        assert!(require_synapse(Some(&client)).is_ok());
    }

    #[test]
    fn escape_device_id_attr_preserves_base64_escapes_markup() {
        // Plain Synapse ids and base64 (matrix-rust-sdk) ids pass through verbatim.
        assert_eq!(escape_device_id_attr("SIWX_2b1f-9c"), "SIWX_2b1f-9c");
        assert_eq!(escape_device_id_attr("OztBTB56qC"), "OztBTB56qC");
        assert_eq!(
            escape_device_id_attr("MjGFNfjj95k5VngxejhaWTG0i0/apJk84AyFCtzlVjQ"),
            "MjGFNfjj95k5VngxejhaWTG0i0/apJk84AyFCtzlVjQ"
        );
        assert_eq!(escape_device_id_attr("dU+Mpp/v0=="), "dU+Mpp/v0==");
        // HTML metacharacters are escaped (not stripped) so they cannot break out.
        assert_eq!(
            escape_device_id_attr(r#""><script>x</script>"#),
            "&quot;&gt;&lt;script&gt;x&lt;/script&gt;"
        );
        assert_eq!(escape_device_id_attr("a&b"), "a&amp;b");
        // Length is capped (after counting chars, before escaping expands).
        assert!(escape_device_id_attr(&"A".repeat(300)).len() <= 255);
    }

    // -- ActionOutcome wire contract (H3/H8) ----------------------------------

    #[test]
    fn action_outcome_serializes_with_kind_tag() {
        use serde_json::json;
        assert_eq!(
            serde_json::to_value(ActionOutcome::Completed).unwrap(),
            json!({"kind": "completed"})
        );
        assert_eq!(
            serde_json::to_value(ActionOutcome::Deleted {
                device_id: "DEV".to_string()
            })
            .unwrap(),
            json!({"kind": "deleted", "device_id": "DEV"})
        );
        assert_eq!(
            serde_json::to_value(ActionOutcome::Deactivated).unwrap(),
            json!({"kind": "deactivated"})
        );
        let profile = serde_json::to_value(ActionOutcome::Profile {
            did: "did:pkh:eip155:1:0xabc".to_string(),
            user_id: "@did-pkh-eip155-1-0xabc:matrix.example.com".to_string(),
        })
        .unwrap();
        assert_eq!(profile["kind"], "profile");
        assert_eq!(
            profile["user_id"],
            "@did-pkh-eip155-1-0xabc:matrix.example.com"
        );
    }

    #[test]
    fn account_action_response_flattens_outcome() {
        let resp = AccountActionResponse {
            status: "completed".to_string(),
            action: "org.matrix.device_view".to_string(),
            csrf: None,
            outcome: ActionOutcome::Device {
                device: DeviceInfo {
                    device_id: "DEV".to_string(),
                    display_name: Some("Element".to_string()),
                    last_seen_ip: None,
                    last_seen_ts: None,
                },
            },
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["status"], "completed");
        assert_eq!(v["action"], "org.matrix.device_view");
        assert_eq!(v["kind"], "device"); // flattened from the outcome
        assert_eq!(v["device"]["device_id"], "DEV");
    }

    // -- execute_action dispatch (H6/H7) --------------------------------------
    //
    // These need Redis and skip loudly without it (`siwx_oidc::test_support`).
    // The guard branches exercised here fail before any Synapse network call.

    async fn test_redis() -> Option<RedisClient> {
        siwx_oidc::test_support::redis().await
    }

    #[tokio::test]
    async fn execute_profile_builds_user_id_without_synapse() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let outcome = execute_action(
            Action::Profile,
            None,
            "did:pkh:eip155:1:0xABC",
            None, // no Synapse needed for profile
            &redis,
            Some("matrix.example.com"),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            ActionOutcome::Profile {
                did: "did:pkh:eip155:1:0xABC".to_string(),
                user_id: "@did-pkh-eip155-1-0xabc:matrix.example.com".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn execute_device_view_requires_device_id() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let err = execute_action(
            Action::DeviceView,
            None,
            "did:test",
            None,
            &redis,
            Some("matrix.example.com"),
        )
        .await;
        assert!(err.is_err(), "device_view without device_id must error");
    }

    #[tokio::test]
    async fn execute_device_actions_require_synapse() {
        let Some(redis) = test_redis().await else {
            return;
        };
        // DevicesList with no Synapse client -> clear error, no panic.
        let err = execute_action(
            Action::DevicesList,
            None,
            "did:test",
            None,
            &redis,
            Some("matrix.example.com"),
        )
        .await;
        assert!(err.is_err(), "devices_list requires Synapse");

        // cross_signing_reset preserves prior behaviour (requires Synapse).
        let err = execute_action(
            Action::CrossSigningReset,
            None,
            "did:test",
            None,
            &redis,
            None,
        )
        .await;
        assert!(err.is_err(), "cross_signing_reset requires Synapse");
    }

    #[tokio::test]
    async fn execute_action_deactivate_requires_synapse() {
        let Some(redis) = test_redis().await else {
            return;
        };
        // account_deactivate with no Synapse client must degrade to a clear
        // BadRequest (never a 500), matching the device actions.
        let err = execute_action(
            Action::AccountDeactivate,
            None,
            "did:test",
            None,
            &redis,
            Some("matrix.example.com"),
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::BadRequest(_))),
            "account_deactivate without Synapse must be a BadRequest, got {err:?}"
        );
    }

    #[tokio::test]
    async fn execute_action_erase_requires_synapse() {
        let Some(redis) = test_redis().await else {
            return;
        };
        // AccountErase with no Synapse client must degrade to a clear BadRequest
        // (never a 500), matching the other Synapse-backed actions.
        let err = execute_action(
            Action::AccountErase,
            None,
            "did:test",
            None,
            &redis,
            Some("matrix.example.com"),
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::BadRequest(_))),
            "account_erase without Synapse must be a BadRequest, got {err:?}"
        );
    }

    #[tokio::test]
    async fn execute_action_reactivate_requires_synapse() {
        let Some(redis) = test_redis().await else {
            return;
        };
        // Reactivate with no Synapse client must degrade to a clear BadRequest.
        let err = execute_action(
            Action::Reactivate,
            None,
            "did:test",
            None,
            &redis,
            Some("matrix.example.com"),
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::BadRequest(_))),
            "account_reactivate without Synapse must be a BadRequest, got {err:?}"
        );
    }

    #[tokio::test]
    async fn execute_action_reactivate_requires_server_name() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let client = SynapseClient::new("http://synapse", "secret");
        // Synapse present but server_name missing -> error before any network call.
        let err = execute_action(
            Action::Reactivate,
            None,
            "did:test",
            Some(&client),
            &redis,
            None,
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::BadRequest(_))),
            "reactivate without server_name must be a BadRequest, got {err:?}"
        );
    }

    #[tokio::test]
    async fn execute_device_view_requires_server_name() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let client = SynapseClient::new("http://synapse", "secret");
        // device_id present + Synapse present, but server_name missing -> error
        // before any network call.
        let err = execute_action(
            Action::DeviceView,
            Some("DEV"),
            "did:test",
            Some(&client),
            &redis,
            None,
        )
        .await;
        assert!(err.is_err(), "device_view requires server_name");
    }

    // -- Erasure is final (A2) ---------------------------------------------------
    //
    // Synapse 1.161.0 does not keep an erasure final: `reactivate_user` calls
    // `activate_account`, which clears the erased flag and recreates the profile
    // row. The homeserver below models exactly that, so a refusal can only come
    // from siwx-oidc. The marker lives in Redis, so these skip loudly without it.

    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    struct Lifecycle {
        deactivated: bool,
        erased: bool,
    }

    #[derive(Clone, Default)]
    struct Homeserver {
        users: Arc<Mutex<HashMap<String, Lifecycle>>>,
        calls: Arc<Mutex<Vec<String>>>,
        fail_delete_user: bool,
    }

    impl Homeserver {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn lifecycle(&self, localpart: &str) -> Lifecycle {
            self.users.lock().unwrap()[localpart]
        }
    }

    /// A homeserver holding one existing account, `localpart`, with Synapse
    /// 1.161.0's MAS semantics for the three routes these actions use.
    async fn spawn_homeserver(
        localpart: &str,
        fail_delete_user: bool,
    ) -> (SynapseClient, Homeserver) {
        use axum::extract::{Query, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        async fn available(
            State(hs): State<Homeserver>,
            Query(q): Query<HashMap<String, String>>,
        ) -> axum::response::Response {
            if hs.users.lock().unwrap().contains_key(&q["localpart"]) {
                let body = serde_json::json!({"errcode": "M_USER_IN_USE", "error": "in use"});
                (StatusCode::BAD_REQUEST, Json(body)).into_response()
            } else {
                (StatusCode::OK, Json(serde_json::json!({}))).into_response()
            }
        }
        async fn delete_user(
            State(hs): State<Homeserver>,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            hs.calls.lock().unwrap().push("delete_user".to_string());
            if hs.fail_delete_user {
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
            let lp = body["localpart"].as_str().unwrap().to_string();
            let erase = body["erase"].as_bool().unwrap();
            hs.users.lock().unwrap().insert(
                lp,
                Lifecycle {
                    deactivated: true,
                    erased: erase,
                },
            );
            StatusCode::OK
        }
        // `activate_account`: mark_user_not_erased + set_user_deactivated_status(False).
        async fn reactivate_user(
            State(hs): State<Homeserver>,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            hs.calls.lock().unwrap().push("reactivate_user".to_string());
            let lp = body["localpart"].as_str().unwrap().to_string();
            hs.users.lock().unwrap().insert(lp, Lifecycle::default());
            StatusCode::OK
        }

        let hs = Homeserver {
            fail_delete_user,
            ..Default::default()
        };
        hs.users
            .lock()
            .unwrap()
            .insert(localpart.to_string(), Lifecycle::default());
        let app = Router::new()
            .route("/_synapse/mas/is_localpart_available", get(available))
            .route("/_synapse/mas/delete_user", post(delete_user))
            .route("/_synapse/mas/reactivate_user", post(reactivate_user))
            .with_state(hs.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (SynapseClient::new(&format!("http://{addr}"), "secret"), hs)
    }

    /// A fresh wallet DID in mixed case, and the modern localpart its account
    /// is held under.
    fn fresh_account() -> (String, String) {
        let hex = format!(
            "{}{}",
            Uuid::new_v4().simple(),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let did = format!("did:pkh:eip155:1:0xAb{}", &hex[2..]);
        let localpart = siwx_oidc::mxid::localpart_for(&did);
        (did, localpart)
    }

    #[tokio::test]
    async fn an_erased_account_cannot_be_reactivated_although_synapse_would_allow_it() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let (did, localpart) = fresh_account();
        let (client, hs) = spawn_homeserver(&localpart, false).await;
        let server = Some("matrix.test");

        let erased = execute_action(
            Action::AccountErase,
            None,
            &did,
            Some(&client),
            &redis,
            server,
        )
        .await
        .expect("erase must succeed");
        assert_eq!(erased, ActionOutcome::Erased);

        // The same wallet in another case is the same account.
        for spelling in [did.clone(), did.to_lowercase()] {
            let refused = execute_action(
                Action::Reactivate,
                None,
                &spelling,
                Some(&client),
                &redis,
                server,
            )
            .await;
            assert!(
                matches!(&refused, Err(CustomError::BadRequest(m)) if m == ERASED_NOT_REACTIVATABLE_MSG),
                "{spelling}: an erased account must not come back, got {refused:?}"
            );
        }
        assert!(
            !hs.calls().contains(&"reactivate_user".to_string()),
            "Synapse would reactivate an erased account, so it must never be asked: {:?}",
            hs.calls()
        );
        assert_eq!(
            hs.lifecycle(&localpart),
            Lifecycle {
                deactivated: true,
                erased: true
            }
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctErased,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    #[tokio::test]
    async fn a_deactivated_account_can_still_be_reactivated() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let (did, localpart) = fresh_account();
        let (client, hs) = spawn_homeserver(&localpart, false).await;
        let server = Some("matrix.test");

        let deactivated = execute_action(
            Action::AccountDeactivate,
            None,
            &did,
            Some(&client),
            &redis,
            server,
        )
        .await
        .expect("deactivate must succeed");
        assert_eq!(deactivated, ActionOutcome::Deactivated);
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctDeactivated,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
        let reactivated = execute_action(
            Action::Reactivate,
            None,
            &did,
            Some(&client),
            &redis,
            server,
        )
        .await
        .expect("an erase:false deactivation must be reversible");
        assert_eq!(reactivated, ActionOutcome::Reactivated);
        assert_eq!(hs.lifecycle(&localpart), Lifecycle::default());
    }

    /// The marker is written BEFORE Synapse is asked to erase, so an erasure
    /// whose outcome is unknown (here a 500, which may still have run) can only
    /// refuse a later reactivation, never allow one.
    #[tokio::test]
    async fn the_erasure_marker_is_written_before_synapse_is_asked() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let (did, localpart) = fresh_account();
        let (client, hs) = spawn_homeserver(&localpart, true).await;
        let server = Some("matrix.test");

        let failed = execute_action(
            Action::AccountErase,
            None,
            &did,
            Some(&client),
            &redis,
            server,
        )
        .await;
        assert!(failed.is_err(), "a failed erasure must not report success");
        assert_eq!(hs.calls(), vec!["delete_user".to_string()]);
        assert!(
            redis.is_account_erased(&localpart, &did).await.unwrap(),
            "the marker must already be in place when Synapse is asked"
        );
    }

    #[test]
    fn an_unreadable_erasure_marker_refuses_reactivation_with_503() {
        assert!(reactivation_gate("did:x", Ok(false)).is_ok());
        assert!(matches!(
            reactivation_gate("did:x", Ok(true)),
            Err(CustomError::BadRequest(m)) if m == ERASED_NOT_REACTIVATABLE_MSG
        ));
        assert!(matches!(
            reactivation_gate("did:x", Err(anyhow::anyhow!("Redis pool: timed out"))),
            Err(CustomError::ServiceUnavailable(m)) if m == ERASURE_CHECK_UNAVAILABLE_MSG
        ));
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedGrantRedisFault503,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    // -- Account session + session-backed action (Fix C) ----------------------

    #[tokio::test]
    async fn account_session_roundtrips_and_unknown_token_is_none() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let did = "did:pkh:eip155:1:0xSESSION";
        let (token, csrf) = create_account_session(&redis, did).await.unwrap();
        let s = lookup_account_session(&redis, &token)
            .await
            .expect("freshly created session must be found");
        assert_eq!(s.did, did);
        assert_eq!(s.csrf, csrf);
        assert!(
            lookup_account_session(&redis, "no-such-token")
                .await
                .is_none(),
            "an unknown token must not resolve to a session"
        );
        destroy_account_session(&redis, &token).await;
        assert!(
            lookup_account_session(&redis, &token).await.is_none(),
            "a destroyed session must not resolve"
        );
    }

    #[tokio::test]
    async fn account_action_requires_a_session() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let err = account_action(
            &redis,
            None, // no session cookie
            AccountActionRequest {
                action: "org.matrix.profile".to_string(),
                device_id: None,
                csrf: None,
            },
            None,
            Some("matrix.test"),
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::Unauthorized(_))),
            "no session must be Unauthorized, got {err:?}"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctReauthGate,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    #[tokio::test]
    async fn account_action_rejects_csrf_mismatch() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let (token, _csrf) = create_account_session(&redis, "did:pkh:eip155:1:0xCSRF")
            .await
            .unwrap();
        let err = account_action(
            &redis,
            Some(&token),
            AccountActionRequest {
                action: "org.matrix.profile".to_string(),
                device_id: None,
                csrf: Some("wrong-token".to_string()),
            },
            None,
            Some("matrix.test"),
        )
        .await;
        assert!(
            matches!(err, Err(CustomError::Unauthorized(_))),
            "csrf mismatch must be Unauthorized, got {err:?}"
        );
    }

    #[tokio::test]
    async fn account_action_with_valid_session_runs_without_signature() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let did = "did:pkh:eip155:1:0xRUN";
        let (token, csrf) = create_account_session(&redis, did).await.unwrap();
        // Profile needs only server_name (no Synapse), so it exercises the
        // session+csrf path end-to-end without a network dependency.
        let resp = account_action(
            &redis,
            Some(&token),
            AccountActionRequest {
                action: "org.matrix.profile".to_string(),
                device_id: None,
                csrf: Some(csrf),
            },
            None,
            Some("matrix.test"),
        )
        .await
        .expect("valid session + csrf must execute the action");
        assert!(matches!(resp.outcome, ActionOutcome::Profile { .. }));
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctSessionActive,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    // -- Cross-signing-reset truthful-success gating (honesty fix) ------------
    //
    // These prove the RED->GREEN of the honesty logic WITHOUT a live stack, via
    // the pure decision fn `reset_outcome`. It is the testable seam the
    // `Action::CrossSigningReset` arm now routes through: it calls
    // `allow_cross_signing_reset`, reads master-row presence back with
    // `has_cross_signing_keys`, then renders `reset_outcome(allow_ok, readback)`.
    //
    // PRE-FIX BEHAVIOR (the bug): the arm returned `Ok(ActionOutcome::Completed)`
    // unconditionally the moment `allow_cross_signing_reset` returned 2xx
    // (`account.rs` reset arm + `synapse_client.rs` only checked its own HTTP
    // status). So for EVERY 2xx allow — including the dangerous case where the
    // reset is not actually effective — the pre-fix code rendered the green
    // "Encryption keys reset" banner. The assertions below that demand a
    // non-`Completed` outcome are exactly the ones that FAIL on the pre-fix code
    // and PASS on the fixed code.

    #[test]
    fn reset_outcome_effective_master_present_is_completed() {
        // Master row exists + grant landed -> the UIA-bypass window was planted on
        // the master row -> the next device_signing/upload is honored. This is the
        // working round-trip and MUST remain `Completed` (no regression).
        assert_eq!(
            reset_outcome(true, ResetReadback::MasterPresent),
            ActionOutcome::Completed,
            "master present + allow ok must stay Completed (working round-trip preserved)"
        );
    }

    #[test]
    fn reset_outcome_no_master_is_completed() {
        // No master row -> Synapse skips the upload gate entirely
        // (`is_cross_signing_setup` is false), so the next upload is honored anyway.
        // Effective by a different branch of the contract -> `Completed`.
        assert_eq!(
            reset_outcome(true, ResetReadback::NoMaster),
            ActionOutcome::Completed,
            "no-master + allow ok is effective (gate skipped), must be Completed"
        );
    }

    #[test]
    fn reset_outcome_indeterminate_readback_is_truthful_non_success() {
        // RED->GREEN: allow returned 2xx, but the readback could not confirm the
        // reset is effective (the dangerous master-exists-but-not-effective /
        // inconsistent case surfaces here as an unverifiable post-state). The
        // PRE-FIX code returned `Completed` for this (the false success = the bug);
        // the fixed code must return the truthful non-success `ResetUnconfirmed`.
        let outcome = reset_outcome(true, ResetReadback::Indeterminate);
        assert_ne!(
            outcome,
            ActionOutcome::Completed,
            "indeterminate readback must NOT be Completed (this is the pre-fix false success / the bug)"
        );
        match outcome {
            ActionOutcome::ResetUnconfirmed { guidance } => {
                assert!(
                    guidance.to_lowercase().contains("could not confirm")
                        && guidance.to_lowercase().contains("not changed"),
                    "guidance must be truthful + actionable, got: {guidance}"
                );
            }
            other => panic!("expected ResetUnconfirmed, got {other:?}"),
        }
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctResetUnconfirmed,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    #[test]
    fn reset_outcome_failed_allow_is_never_completed() {
        // Invariant lock: a failed allow can never yield `Completed`, regardless of
        // readback. (At the call site a non-2xx allow short-circuits to the error
        // path before this fn; this pins the contract so a future refactor that
        // routes the error result through `reset_outcome` cannot regress it into a
        // false success.)
        for readback in [
            ResetReadback::MasterPresent,
            ResetReadback::NoMaster,
            ResetReadback::Indeterminate,
        ] {
            assert_ne!(
                reset_outcome(false, readback),
                ActionOutcome::Completed,
                "allow_ok=false must never be Completed (readback={readback:?})"
            );
        }
    }

    #[test]
    fn reset_unconfirmed_serializes_with_kind_tag_and_guidance() {
        // Wire contract: the truthful non-success outcome is tagged `reset_unconfirmed`
        // and carries the guidance string the page renders. It must be DISTINCT from
        // the `completed` success the banner keys on.
        let v = serde_json::to_value(ActionOutcome::ResetUnconfirmed {
            guidance: "x".to_string(),
        })
        .unwrap();
        assert_eq!(v["kind"], "reset_unconfirmed");
        assert_eq!(v["guidance"], "x");
        assert_ne!(
            v["kind"], "completed",
            "the unconfirmed outcome must not collide with the success kind"
        );
    }

    #[test]
    fn account_page_js_renders_reset_unconfirmed() {
        // The page JS must render the truthful non-success WITHOUT the success
        // banner: a `reset_unconfirmed` case that surfaces the guidance.
        let html = account_page(
            AccountPageQuery {
                action: Some("org.matrix.cross_signing_reset".to_string()),
                device_id: None,
                id_token_hint: None,
            },
            "https://siwx.example.com",
        )
        .0;
        assert!(
            html.contains("case 'reset_unconfirmed':"),
            "JS must handle the reset_unconfirmed outcome"
        );
        assert!(
            html.contains("data.guidance"),
            "JS must surface the server guidance for an unconfirmed reset"
        );
        // PR #133 opener-notified vs no-opener manual-retry UI phases
        assert!(
            html.contains("setAccountPhase('reset_opener_notified')")
                && html.contains("window.opener.postMessage('authDone', '*')"),
            "JS must notify live opener with authDone and set reset_opener_notified phase"
        );
        assert!(
            html.contains("setAccountPhase('reset_manual_retry')")
                && html.contains("Return to your app to finish resetting your encryption keys"),
            "JS must instruct manual Retry when opener is absent"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctResetOpenerNotified,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAcctResetManualRetry,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    /// Mixed-case-DID guard: the localpart used for BOTH `allow_cross_signing_reset`
    /// and the `has_cross_signing_keys` readback comes from ONE `resolve_identity`
    /// call at the top of `execute_action`, reused for every action arm — so a
    /// mixed-case wallet DID must resolve to the exact same localpart as its
    /// all-lowercase form, or the grant and the readback would key on different
    /// users (regression lock for the latent mixed-case hazard).
    ///
    /// Exercised with `synapse_client: None` (`resolve_identity` is then
    /// infallible and deterministic — no network needed), which lands on
    /// `legacy_localpart`. That is still "the new scheme": `resolve_identity` is
    /// the one and only entry point `execute_action` now goes through, and
    /// `legacy_localpart` is the permanent grandfathering branch of it, not a
    /// bypass of it.
    ///
    /// **Scope, stated honestly (corrected 2026-09-10, audit D9).** Because
    /// `synapse_client: None` takes the `legacy_localpart` branch
    /// unconditionally, this test covers the LEGACY derivation only — it says
    /// nothing about `localpart_for`. The modern branch's case-folding
    /// invariant is pinned separately by
    /// `siwx_oidc::mxid::tests::pkh_case_folding_is_canonical_lowercase`
    /// (`src/mxid.rs`), which asserts
    /// `localpart_for(PKH_LOWER) == localpart_for(PKH_MIXED)`, together with its
    /// deliberate counterpart `key_case_is_preserved_not_folded` — `did:key`
    /// case is key material, not an EIP-55 checksum, and folding it reproduces
    /// siwx-oidc#17. This comment previously cited
    /// `localpart::resolve_identity_tests` for that invariant; it does not pin
    /// it (those six tests are about grandfathering, not case), so a reader
    /// following the citation would have found nothing. Check the citation
    /// before trusting it, and re-check it if these tests move.
    #[tokio::test]
    async fn cross_signing_reset_localpart_is_canonical_lowercase() {
        let mixed = "did:pkh:eip155:1:0xAbCdEf0123456789ABCDEF0123456789aAbBcCdD";
        let lower = "did:pkh:eip155:1:0xabcdef0123456789abcdef0123456789aabbccdd";
        let lp_mixed = resolve_identity(mixed, None)
            .await
            .expect("no Synapse client is infallible")
            .localpart;
        let lp_lower = resolve_identity(lower, None)
            .await
            .expect("no Synapse client is infallible")
            .localpart;
        assert_eq!(
            lp_mixed, lp_lower,
            "mixed-case and lowercase DID must resolve to the same localpart"
        );
        assert_eq!(
            lp_mixed, "did-pkh-eip155-1-0xabcdef0123456789abcdef0123456789aabbccdd",
            "localpart must be the canonical lowercased, colon->dash form"
        );
        assert!(
            !lp_mixed.chars().any(|c| c.is_ascii_uppercase()),
            "the localpart used for the reset grant + readback must have no uppercase"
        );
    }

    #[test]
    fn account_page_two_rp_gating_and_grok_d2_guards() {
        let q = || AccountPageQuery {
            action: Some("org.matrix.profile".to_string()),
            device_id: None,
            id_token_hint: None,
        };
        let single = account_page_with_rp(q(), "https://siwx.example.com", None, "", false).0;
        assert!(single.contains(r#"data-two-rp="false""#));
        assert!(!single.contains(r#"id="btn-passkey-legacy""#));

        let two_rp = account_page_with_rp(q(), "https://siwx.example.com", None, "", true).0;
        assert!(two_rp.contains(r#"data-two-rp="true""#));
        assert!(two_rp.contains(r#"id="btn-passkey-legacy""#));
        assert!(two_rp.contains(r#"id="btn-passkey-continue""#));
        assert!(two_rp.contains("data.need_second_assertion === true"));
        assert!(two_rp.contains("options.publicKey.rpId === window.location.hostname"));
        assert!(two_rp.contains("authPasskey(true, !!useLegacy)"));
    }
}

#[cfg(test)]
pub(crate) mod gate_test_helpers {
    use super::*;
    use std::collections::{HashMap, HashSet};

    pub(crate) async fn spawn_gate_homeserver(
        existing: HashSet<String>,
        deactivated: HashSet<String>,
    ) -> (SynapseClient, tokio::task::JoinHandle<()>) {
        use axum::extract::{Query, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::{Json, Router};

        #[derive(Clone)]
        struct GateHs {
            existing: HashSet<String>,
            deactivated: HashSet<String>,
        }
        async fn avail(
            State(hs): State<GateHs>,
            Query(q): Query<HashMap<String, String>>,
        ) -> axum::response::Response {
            if hs.existing.contains(q["localpart"].as_str()) {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"errcode":"M_USER_IN_USE","error":"in use"})),
                )
                    .into_response()
            } else {
                (StatusCode::OK, Json(serde_json::json!({}))).into_response()
            }
        }
        async fn query_user(
            State(hs): State<GateHs>,
            Query(q): Query<HashMap<String, String>>,
        ) -> axum::response::Response {
            let lp = q["localpart"].as_str();
            if !hs.existing.contains(lp) {
                return StatusCode::NOT_FOUND.into_response();
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "user_id": format!("@{lp}:matrix.inblock.io"),
                    "display_name": null,
                    "avatar_url": null,
                    "is_suspended": false,
                    "is_deactivated": hs.deactivated.contains(lp),
                })),
            )
                .into_response()
        }
        async fn reactivate_user() -> StatusCode {
            StatusCode::OK
        }

        let hs = GateHs {
            existing,
            deactivated,
        };
        let app = Router::new()
            .route("/_synapse/mas/is_localpart_available", get(avail))
            .route("/_synapse/mas/query_user", get(query_user))
            .route("/_synapse/mas/reactivate_user", post(reactivate_user))
            .with_state(hs);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (
            SynapseClient::new(&format!("http://{addr}"), "secret"),
            handle,
        )
    }
}
