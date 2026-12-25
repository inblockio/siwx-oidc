//! HTTP client for Synapse's management endpoints, as the delegated auth
//! provider for a Synapse homeserver.
//!
//! # Two authentication schemes, and why
//!
//! Synapse **1.157 deleted** the `experimental_features.msc3861.admin_token`
//! shim that made the MAS shared secret usable as a server-admin credential.
//! From 1.157 on (verified live against **1.159.0**) the shared secret is
//! honoured on exactly one surface, and the calls here split accordingly:
//!
//! | Surface | Auth | Calls |
//! |---|---|---|
//! | `/_synapse/mas/*` | `Authorization: Bearer {shared_secret}`, compared for **exact string equality** against `matrix_authentication_service.secret` | `provision_user`, `upsert_device`, `update_device_display_name`, `allow_cross_signing_reset`, `localpart_status` (and its two-valued wrapper `is_localpart_available`), `query_user`, `delete_device`, `deactivate_user`, `reactivate_user` |
//! | `/_synapse/admin/*` and the authenticated C-S API | a **minted, admin-scoped access token** ([`crate::admin_token`]) | `list_devices`, `get_device`, `has_cross_signing_keys`, `publish_did_field` |
//!
//! Presenting the shared secret on the second surface answers **401
//! `M_UNKNOWN_TOKEN`** on 1.159 — it is not a token at all there, it is a
//! shared secret. That is why this client can mint itself a real access token;
//! see [`SynapseClient::with_admin_mint`].
//!
//! And in the other direction: a wrong or rotated shared secret on the FIRST
//! surface answers **403** ("This endpoint must only be called by MAS",
//! `assert_request_is_from_mas`), which is a *client* error. Any call here that
//! classifies 4xx responses must therefore separate 401/403 out BEFORE reading
//! the rest as an answer — see [`SynapseClient::localpart_status`], where
//! folding them together made every localpart on the homeserver read as taken.
//!
//! # The MAS wire format is localpart-scoped
//!
//! `/_synapse/mas/*` routes are **literal path segments** (Twisted `putChild`,
//! `synapse/rest/synapse/mas/__init__.py`) and every identifier travels in the
//! JSON body or a query param as a bare `localpart`. There are no `{mxid}` path
//! parameters and no percent-encoding to get right — unlike the admin API,
//! which does take a percent-encoded mxid path segment. Do not "unify" the two.

use crate::guest::meeting_judge::ErasableRoom;
use anyhow::{Context, Result};
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use siwx_oidc::db::RedisClient;

/// What a profile read found.
///
/// `row_present` is the self-heal discriminator (see [`SynapseClient::read_profile`]);
/// `displayname` is the tier-1 alias as it stands right now, `None` when the
/// row has none, when the user cleared it, or when the read could not see one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileState {
    /// Whether Synapse has a `profiles` row for this user. Fail-safe: any
    /// ambiguous answer reads as `true`, because healing is the destructive
    /// direction.
    pub row_present: bool,
    /// The current displayname, if the read actually returned a non-empty one.
    pub displayname: Option<String>,
}

use crate::admin_token::{admin_service_grant, ADMIN_DISPLAY_NAME};
use crate::did_assertion::DID_PROFILE_FIELD;

/// A user's account status as reported by the MAS query endpoint.
///
/// Mirrors `MasQueryUserResource.Response` in
/// `synapse/rest/synapse/mas/users.py` (verified against 1.159.0). Every field
/// past `user_id` is `#[serde(default)]` so a future Synapse that adds or drops
/// an optional field cannot turn this into a hard parse error on a security
/// gate path.
// Fields beyond `is_deactivated` are parsed for wire fidelity and future use
// (a suspension policy would key on `is_suspended`); they document the contract.
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct MasUserInfo {
    pub user_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub is_suspended: bool,
    #[serde(default)]
    pub is_deactivated: bool,
}

/// What `upsert_device` did, read from Synapse's status: 201 is
/// [`Created`](DeviceUpsert::Created), any other 2xx
/// [`AlreadyExisted`](DeviceUpsert::AlreadyExisted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceUpsert {
    /// This call inserted the device, so it has no name yet and is ours to name.
    Created,
    /// The device was already there; its name belongs to whoever set it.
    AlreadyExisted,
}

/// A user's device/session as reported by Synapse's admin API.
///
/// Used to render MSC4191 `devices_list` / `device_view`. All fields beyond
/// `device_id` are best-effort (Synapse returns `null` for never-seen devices).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DeviceInfo {
    pub device_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub last_seen_ip: Option<String>,
    /// Last-seen timestamp in milliseconds since the Unix epoch.
    #[serde(default)]
    pub last_seen_ts: Option<i64>,
}

/// Build a fully-qualified Matrix user id (`@localpart:server_name`).
///
/// `pub(crate)` so `oidc::provision_synapse_account` can build the `mxid` claim
/// of a DID assertion with the SAME function that builds the URL the assertion
/// is published to. A second `format!("@{localpart}:{server_name}")` elsewhere
/// would be a second definition of the binding this whole feature is about, and
/// the two could drift without any test noticing.
pub(crate) fn matrix_user_id(localpart: &str, server_name: &str) -> String {
    format!("@{}:{}", localpart, server_name)
}

/// A human hint appended to admin-scoped error messages so an auth failure is
/// never mistaken for a missing device / absent user. Empty for non-auth
/// failures.
///
/// The 1.154-era wording ("check that the MAS shared secret is also Synapse's
/// `admin_token`") is deliberately gone: on 1.157+ there IS no `admin_token`
/// setting to check, and pointing an operator at it sent them looking for a
/// config key that no longer exists.
/// One page of [`SynapseClient::admin_users_page`].
#[derive(Debug, Deserialize)]
pub struct AdminUsersPage {
    #[serde(default)]
    pub users: Vec<AdminUserRow>,
    /// Absent on the last page.
    #[serde(default)]
    pub next_token: Option<String>,
}

/// The fields of a user row the orphan scan, the guest hand-off and the DID re-mint tool read.
#[derive(Debug, Deserialize)]
pub struct AdminUserRow {
    /// The Matrix id, `@localpart:server`.
    pub name: String,
    #[serde(default)]
    pub user_type: Option<String>,
    /// Whether the account is deactivated. Synapse's `v2/users` list writes it as `0`/`1`
    /// and other routes as a bool; both are read, and a row without it reads as active.
    /// The plain [`SynapseClient::admin_users_page`] never lists a deactivated account, so
    /// this is `true` only on a page of [`SynapseClient::admin_all_users_page`].
    #[serde(default, deserialize_with = "flag_from_bool_or_int")]
    pub deactivated: bool,
    /// Whether the account is locked (Synapse 1.91 and later). The `v2/users` list leaves a
    /// locked account out unless the request says `locked=true`, which only
    /// [`SynapseClient::admin_all_users_page`] does. A row without the flag, or with one that
    /// is neither a bool nor a number, reads as unlocked: unlike `deactivated` it only feeds
    /// an informational count, so an odd value must never fail the page for the callers that
    /// share this row (the orphan scan, the device reaper).
    #[serde(default, deserialize_with = "informational_flag")]
    pub locked: bool,
    /// The display name, exactly as Synapse's `v2/users` list carries it (the profile's
    /// `displayname`). User-editable text: read by the DID re-mint tool for an account that has
    /// no `io.inblock.did` field, and only as a claim it then checks (see `remint.rs`). A row
    /// without one, with a null, or with a value that is not a string reads as none, and never
    /// fails the page for the callers that share this row.
    #[serde(default, deserialize_with = "informational_string")]
    pub displayname: Option<String>,
    /// Whether Synapse marks this account as a server administrator. Synapse's `v2/users`
    /// responses write it as a bool or `0`/`1`; absent or `null` reads as `false`, and any
    /// other type (string, float, object, array, out-of-range integer) fails deserialization
    /// so security checks fail closed rather than misreading a privileged account.
    #[serde(default, deserialize_with = "flag_from_bool_or_int")]
    pub admin: bool,
    /// The appservice that owns this account, if any (`null` or absent for ordinary users).
    /// Non-string values fail deserialization so security checks fail closed rather than
    /// misreading an appservice-owned account as ordinary.
    #[serde(default)]
    pub appservice_id: Option<String>,
}

/// A string that never fails the row: anything else is `None`.
fn informational_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    })
}

/// A bool or a `0`/`1` flag that never fails the row: anything else is `false`.
fn informational_flag<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Bool(b) => b,
        serde_json::Value::Number(n) => n.as_i64().is_some_and(|n| n != 0),
        _ => false,
    })
}

fn flag_from_bool_or_int<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Bool(b) => Ok(b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(serde::de::Error::custom(format!(
                "expected a bool or 0/1 for a user flag, got {n}"
            ))),
        },
        serde_json::Value::Null => Ok(false),
        other => Err(serde::de::Error::custom(format!(
            "expected a bool or 0/1 for a user flag, got {}",
            match other {
                serde_json::Value::String(_) => "a string",
                serde_json::Value::Array(_) => "an array",
                _ => "an object",
            }
        ))),
    }
}

/// A buffered admin-scoped response: status plus the body, already read.
///
/// Buffered rather than a live [`reqwest::Response`] because the retry decision
/// in [`SynapseClient::admin_request`] has to inspect the body — the one failure
/// a re-mint can repair arrives as a 500 whose body is the only thing setting it
/// apart from an unrelated server error.
struct AdminResponse {
    status: reqwest::StatusCode,
    body: String,
}

impl AdminResponse {
    async fn read(resp: reqwest::Response) -> Self {
        let status = resp.status();
        // An unreadable body is not itself a failure: the status still decides,
        // and an empty body simply never matches the retry marker.
        let body = resp.text().await.unwrap_or_default();
        Self { status, body }
    }
}

/// Synapse's error text when the introspected `username` resolves to no user row
/// (`AuthError(500, "User not found")` in `synapse/api/auth/mas.py`, 1.159).
///
/// Matching on prose is unlovely, but it is the discriminator actually available.
/// Verified live against 1.159.0: the response is
/// `500 {"errcode":"M_FORBIDDEN","error":"User not found"}` — an errcode that
/// normally accompanies a 403, carried here under a 500, and not one this crate
/// can assume is unique to this cause. The status alone certainly is not: the
/// sibling "Invalid device ID in introspection result" is also a 500. If a future
/// Synapse reworded the text the retry would silently stop firing, which is
/// exactly why [`admin_retry_warranted`] is unit-tested against this string AND
/// against the 500 that must not retry.
const MAS_USER_NOT_FOUND: &str = "User not found";

/// Whether an admin-scoped failure is worth exactly one re-mint.
///
/// `true` for 401/403 (a stale or flushed token), and for the narrow 500 above,
/// where the admin service user's row is gone and
/// [`SynapseClient::admin_bearer`] re-provisions it on the next mint.
///
/// Deliberately `false` for the sibling 500, "Invalid device ID in introspection
/// result": that one is OUR bug — an empty `device_id` serialised as `""`
/// instead of `null` (see `crate::introspect::render_device_id`) — and a second
/// attempt would reproduce it identically while doubling the load.
fn admin_retry_warranted(status: reqwest::StatusCode, body: &str) -> bool {
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return true;
    }
    status == reqwest::StatusCode::INTERNAL_SERVER_ERROR && body.contains(MAS_USER_NOT_FOUND)
}

/// The URL of one admin user-list page; see [`SynapseClient::admin_users_page`].
fn admin_users_url(endpoint: &str, from: Option<&str>, typed_only: bool) -> String {
    let mut url =
        format!("{endpoint}/_synapse/admin/v2/users?limit=100&guests=false&deactivated=false");
    if typed_only {
        url.push_str("&not_user_type=");
    }
    if let Some(from) = from {
        url.push_str("&from=");
        url.push_str(&urlencoding::encode(from));
    }
    url
}

/// The URL of one page of the user list that INCLUDES deactivated and locked accounts (guests
/// stay out). The DID re-mint tool counts the deactivated accounts it skips, so it must see
/// them, and it signs locked accounts like any other. Synapse's `UsersRestServletV2.on_GET`
/// reads `locked` with default false, so without `locked=true` a locked account is never
/// listed and its binding would stay stale for good. `guests=true` stays out: with MAS
/// delegation Synapse rejects it.
fn admin_all_users_url(endpoint: &str, from: Option<&str>) -> String {
    let mut url = format!(
        "{endpoint}/_synapse/admin/v2/users?limit=100&guests=false&deactivated=true&locked=true"
    );
    if let Some(from) = from {
        url.push_str("&from=");
        url.push_str(&urlencoding::encode(from));
    }
    url
}

fn admin_status_hint(status: reqwest::StatusCode) -> &'static str {
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        " — Synapse rejected the minted admin token (its scope must carry both \
         urn:matrix:client:api:* and urn:synapse:admin:*, and its `username` must \
         resolve to a real Synapse user)"
    } else {
        ""
    }
}

/// A cached minted admin token and the instant it stops being safe to reuse.
struct CachedAdminToken {
    token: String,
    /// Unix seconds. Deliberately EARLIER than the token's true `exp` — see
    /// [`ADMIN_TOKEN_REUSE_MARGIN_SECS`].
    reuse_until: i64,
}

/// Safety margin subtracted from a minted token's TTL before it is reused.
///
/// A token handed to Synapse must still be valid when Synapse introspects it,
/// not merely when we picked it off the cache. The margin covers that round
/// trip plus clock skew between the two containers. It is NOT about Synapse's
/// 2-minute introspection cache, which only ever makes a token live *longer*
/// than it should.
const ADMIN_TOKEN_REUSE_MARGIN_SECS: i64 = 15;

/// Everything the client needs to mint itself an admin-scoped access token.
///
/// Present only when siwx-oidc is running with both a Synapse endpoint and a
/// token store; absent in unit tests and in standalone deployments, where the
/// admin-scoped calls degrade to a clear error instead of a panic.
struct AdminMint {
    db: RedisClient,
    /// Localpart the minted token's `username` claim resolves to.
    localpart: String,
    /// Already clamped to the permitted window by the caller.
    ttl: u64,
    cached: Mutex<Option<CachedAdminToken>>,
}

/// Connect timeout for every Synapse call.
///
/// **`reqwest::Client::new()` has NO timeout of any kind** — that was the whole
/// of this client's configuration until 2026-09-10, which meant a black-holed
/// Synapse (SYNs dropped rather than refused) blocked each call until the
/// KERNEL gave up: Linux's `tcp_syn_retries` defaults to 6, i.e. ~127 seconds
/// per connect. "Best-effort, never fails sign-in" was true of Synapse *errors*
/// and false of Synapse *hangs*, and this branch made that much worse by
/// putting new awaits on the login path (`provision_synapse_account`'s profile
/// PUT, and `detected_mxid_for` — which turned
/// `POST /webauthn/authenticate/start`, a route with no Synapse dependency at
/// all before, into one with two `is_localpart_available` probes).
///
/// 2 seconds because every deployment reaches Synapse over loopback, a compose
/// network, or a LAN — `SIWEOIDC_SYNAPSE_ENDPOINT` is an internal address by
/// construction (it presents the MAS shared secret in the clear on the
/// `/_synapse/mas/*` surface, so it must never traverse the public internet).
/// A TCP handshake that has not completed in 2s on such a path is not slow, it
/// is gone.
const SYNAPSE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Total per-request timeout (connect + response + body) for every Synapse call.
///
/// 8 seconds, chosen from BOTH directions rather than picked round:
///
/// - **Upper bound.** Every one of these calls sits on an interactive path a
///   human is waiting on (sign-in, the passkey picker, an account action). The
///   slowest legitimate call is `provision_user` at a first sign-in, which is a
///   real registration + profile write on a possibly-loaded homeserver; 8s
///   leaves generous headroom over that while staying an order of magnitude
///   below the ~127s kernel default this replaces.
/// - **Lower bound.** A timeout SHORTER than a legitimately slow call would
///   manufacture failures rather than surface them. That is survivable here only
///   because every write this client issues is idempotent (`provision_user`,
///   `upsert_device`, `publish_did_field` are all re-run on the next sign-in),
///   but it would still spend a user-visible login on a retry. Do not tighten
///   this without checking that property still holds for every call site.
///
/// **Known residual — this bounds a CALL, not a LOGIN.** A single `/sign_in`
/// can make up to ~8 Synapse calls in sequence (two `is_localpart_available`
/// probes in `localpart::resolve_identity`, one more in
/// `oidc::provision_synapse_device`, `has_profile_row`, the profile PUT and its
/// D1 confirmation probe, `upsert_device`, `allow_cross_signing_reset`), plus
/// the admin mint's own two. Against a Synapse that accepts connections and
/// then never answers, the worst case is therefore ~8 × 8s, not 8s. What this
/// constant buys is that the worst case is BOUNDED and roughly a minute instead
/// of unbounded and roughly twenty; the real fix for the rest is a per-login
/// deadline, which is a larger change and deliberately not attempted here.
/// The black-hole case that actually motivated the finding is bounded by
/// [`SYNAPSE_CONNECT_TIMEOUT`] instead, at ~8 × 2s.
///
/// Deliberately a CONSTANT and not a config knob: a timeout nobody sets is a
/// timeout nobody tunes correctly under pressure, and there is no deployment
/// shape (see the connect-timeout note above) where a Synapse call legitimately
/// takes longer than this.
const SYNAPSE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// The one place a `reqwest::Client` is built for Synapse traffic.
///
/// Single-sourced so a future second constructor cannot reintroduce the
/// untimed `Client::new()` this replaced. See [`SYNAPSE_REQUEST_TIMEOUT`] for
/// why the values are what they are.
fn build_http_client() -> Client {
    Client::builder()
        .connect_timeout(SYNAPSE_CONNECT_TIMEOUT)
        .timeout(SYNAPSE_REQUEST_TIMEOUT)
        .build()
        // Building a client only fails if the TLS backend cannot initialise,
        // which is a broken process, not a runtime condition. Failing loudly at
        // construction beats silently falling back to an untimed client — the
        // exact defect this function exists to prevent.
        .expect("failed to build the Synapse HTTP client (TLS backend init)")
}

/// Client for Synapse's management endpoints.
///
/// Carries BOTH credentials described in the module docs: the MAS shared secret
/// (for `/_synapse/mas/*`) and, when configured, the ability to mint a
/// short-lived admin-scoped access token (for `/_synapse/admin/*` and the
/// authenticated client-server API).
pub struct SynapseClient {
    endpoint: String,
    shared_secret: String,
    http: Client,
    admin: Option<AdminMint>,
    /// SS4 flag 1 (`revoke_deletes_device`), read once at startup: every
    /// teardown that deletes a device runs strictly (see
    /// [`SynapseClient::strict_teardown`]).
    strict_teardown: bool,
    /// SS4 flag 2 (`refuse_deleted_device_ids`), read once at startup: the TTL
    /// of the deleted-id marker every delete path plants after a Synapse delete
    /// ([`SynapseClient::deleted_marker_ttl`]); `None` with the flag off.
    deleted_marker_ttl: Option<u64>,
}

/// What a room delete does (`DELETE /_synapse/admin/v2/rooms/{id}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteKind {
    /// Everybody local is made to leave; the room stays stored.
    Leave,
    /// Everybody local is made to leave and the room is erased.
    Purge,
}

/// Where one of Synapse's delete tasks stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteStatus {
    Scheduled,
    Active,
    Complete,
    Failed,
    Cancelled,
    /// A status this code does not know.
    Other,
}

/// One entry of `GET /_synapse/admin/v2/rooms/{id}/delete_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteTask {
    pub delete_id: String,
    pub status: DeleteStatus,
    /// How many local users Synapse could not make leave.
    pub failed_to_kick_users: usize,
}

/// What Synapse answered to `POST /_synapse/mas/delete_device` (8.23): the
/// strict teardown of flag 1 decides by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDelete {
    /// 2xx. Synapse also answers this for a device that is already gone.
    Deleted,
    /// 404 (`User not found`): there is nothing to delete.
    NotFound,
    /// 401, 403 or another 4xx: a permanent refusal, typically a wrong MAS
    /// shared secret. A configuration fault, not the client's.
    Forbidden,
    /// 5xx or no answer (network, timeout): retryable.
    Transient,
}

impl SynapseClient {
    /// Create a new client targeting the given Synapse base URL.
    ///
    /// `endpoint` is the scheme + host (+ optional port) of the Synapse instance,
    /// e.g. `http://localhost:8008`. Trailing slashes are stripped.
    ///
    /// The client created here can call `/_synapse/mas/*` only. Chain
    /// [`with_admin_mint`](Self::with_admin_mint) to enable the admin-scoped
    /// calls.
    pub fn new(endpoint: &str, shared_secret: &str) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            shared_secret: shared_secret.to_string(),
            http: build_http_client(),
            admin: None,
            strict_teardown: false,
            deleted_marker_ttl: None,
        }
    }

    /// Switch strict teardown (SS4 flag 1, `revoke_deletes_device`) on or off.
    pub fn with_strict_teardown(mut self, on: bool) -> Self {
        self.strict_teardown = on;
        self
    }

    /// Whether teardown is strict (flag 1): Synapse delete, then the deleted-id
    /// marker, then revoke, answered by [`DeviceDelete`]. Off: best-effort.
    pub fn strict_teardown(&self) -> bool {
        self.strict_teardown
    }

    /// Switch the deleted-id markers (SS4 flag 2, `refuse_deleted_device_ids`)
    /// on with their TTL (`deleted_device_marker_ttl_secs`), or off (`None`).
    pub fn with_deleted_markers(mut self, ttl_secs: Option<u64>) -> Self {
        self.deleted_marker_ttl = ttl_secs;
        self
    }

    /// The TTL of the deleted-id marker a delete plants (flag 2), `None` when
    /// no marker is planted (flag off).
    pub fn deleted_marker_ttl(&self) -> Option<u64> {
        self.deleted_marker_ttl
    }

    /// Enable the admin-scoped calls by giving the client a token store to mint
    /// into.
    ///
    /// `ttl` must already be clamped by
    /// [`crate::admin_token::clamp_admin_token_ttl`]; the clamp is the
    /// enforcement point for the "short TTL, minted on demand" invariant and
    /// belongs at the single configuration boundary, not here.
    pub fn with_admin_mint(mut self, db: RedisClient, localpart: String, ttl: u64) -> Self {
        self.admin = Some(AdminMint {
            db,
            localpart,
            ttl,
            cached: Mutex::new(None),
        });
        self
    }

    /// Return a usable admin-scoped bearer token, minting one if the cache is
    /// empty or too close to expiry.
    ///
    /// The mint is idempotent and cheap (one Redis `SET`), so the cache exists
    /// to avoid a Synapse round trip per call, not to avoid a Redis write.
    ///
    /// Fails **closed**: any error propagates and the caller's request is not
    /// attempted, rather than being sent unauthenticated and answering a
    /// confusing 401 from Synapse.
    async fn admin_bearer(&self) -> Result<String> {
        let admin = self.admin.as_ref().context(
            "admin-scoped Synapse call attempted without a token store; \
             siwx-oidc must be configured with SIWXOIDC_REDIS_URL, \
             SIWXOIDC_SYNAPSE_ENDPOINT and SIWXOIDC_MAS_SHARED_SECRET",
        )?;

        let mut cached = admin.cached.lock().await;
        let now = Utc::now().timestamp();
        if let Some(c) = cached.as_ref() {
            if now < c.reuse_until {
                return Ok(c.token.clone());
            }
        }

        // Requirement 3 of `crate::admin_token`: Synapse resolves the
        // introspected `username` against its own `users` table and raises
        // AuthError(500, "User not found") if the row is missing. The existence
        // probe comes first so the common path performs no write.
        if self
            .is_localpart_available(&admin.localpart)
            .await
            .context("admin mint: could not check whether the admin service user exists")?
        {
            info!(
                localpart = %admin.localpart,
                "synapse_client: provisioning the admin service user"
            );
            self.provision_user(&admin.localpart, ADMIN_DISPLAY_NAME)
                .await
                .context("admin mint: could not provision the admin service user")?;
        }

        let token = admin
            .db
            .issue_grant(&admin_service_grant(&admin.localpart, admin.ttl))
            .await
            .context("admin mint: could not store the minted token")?
            .access_token;

        debug!(
            localpart = %admin.localpart,
            ttl_secs = admin.ttl,
            "synapse_client: minted an admin-scoped token for its own use"
        );

        *cached = Some(CachedAdminToken {
            token: token.clone(),
            reuse_until: now + admin.ttl as i64 - ADMIN_TOKEN_REUSE_MARGIN_SECS,
        });
        Ok(token)
    }

    /// Drop the cached admin token so the next call mints a fresh one.
    async fn invalidate_admin_token(&self) {
        if let Some(admin) = self.admin.as_ref() {
            *admin.cached.lock().await = None;
        }
    }

    /// Send an admin-scoped request, re-minting **once** when the failure is one
    /// a fresh mint can actually repair.
    ///
    /// The retry is not defensive padding. A cached token can be rejected for
    /// reasons a fresh mint genuinely fixes — the token store was flushed out
    /// from under us (401), or the admin service user's row is gone, which
    /// [`admin_bearer`](Self::admin_bearer) heals by re-provisioning it before
    /// minting.
    ///
    /// That second case arrives as a **500**, not a 401: Synapse 1.159 resolves
    /// the introspected `username` against its own `users` table and raises
    /// `AuthError(500, "User not found")`. Retrying on 401/403 alone therefore
    /// never reached it, though this doc comment claimed it did — the self-heal
    /// was unreachable in production. [`admin_retry_warranted`] draws the line,
    /// and is unit-tested on both sides of it.
    ///
    /// The response is buffered because that decision has to read the body.
    ///
    /// Retrying is safe for every current caller: `list_devices` and
    /// `has_cross_signing_keys` are reads, and `publish_did_field` is an
    /// idempotent PUT of a fixed body, so a second attempt cannot duplicate a
    /// side effect. A future non-idempotent admin call would need its own
    /// opt-out. [`start_room_delete`](Self::start_room_delete) starts a task and
    /// still uses this: every refusal that is retried comes before Synapse does
    /// anything.
    ///
    /// `build` is called once per attempt because a `RequestBuilder` is consumed
    /// by `send()`.
    async fn admin_request<F>(&self, build: F) -> Result<AdminResponse>
    where
        F: Fn(&Client, &str) -> reqwest::RequestBuilder,
    {
        let token = self.admin_bearer().await?;
        let first = AdminResponse::read(build(&self.http, &token).send().await?).await;

        if !admin_retry_warranted(first.status, &first.body) {
            return Ok(first);
        }

        warn!(
            status = %first.status,
            "synapse_client: admin credential rejected; re-minting and retrying once"
        );
        self.invalidate_admin_token().await;
        let token = self.admin_bearer().await?;
        Ok(AdminResponse::read(build(&self.http, &token).send().await?).await)
    }

    /// Provision (register) a user in Synapse.
    ///
    /// If the user already exists Synapse returns 200 and updates the display name.
    pub async fn provision_user(&self, localpart: &str, display_name: &str) -> Result<()> {
        let url = format!("{}/_synapse/mas/provision_user", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&json!({
                "localpart": localpart,
                "set_displayname": display_name,
            }))
            .send()
            .await
            .context("provision_user: request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            warn!(%status, %body, "provision_user failed");
            anyhow::bail!("provision_user: HTTP {status}");
        }
        Ok(())
    }

    /// One admin write to a user: `PUT /_synapse/admin/v2/users/{mxid}` with `body`, a
    /// JSON object of the fields to change (Synapse merges them into the account). Used
    /// by the guest hand-off for the `user_type` marker and for the canonical display
    /// name, as two separate calls. Authenticated with the minted admin token.
    ///
    /// Fails on any non-2xx. Neither the body nor Synapse's reply is logged (the display
    /// name is personal data): the log carries the status and `what` only. Retried once on
    /// a rejected credential by [`admin_request`](Self::admin_request); the PUT is
    /// idempotent.
    pub async fn admin_put_user(
        &self,
        localpart: &str,
        server_name: &str,
        what: &'static str,
        body: &serde_json::Value,
    ) -> Result<()> {
        let user_id = matrix_user_id(localpart, server_name);
        let url = format!(
            "{}/_synapse/admin/v2/users/{}",
            self.endpoint,
            urlencoding::encode(&user_id)
        );
        let resp = self
            .admin_request(|http, token| http.put(&url).bearer_auth(token).json(body))
            .await
            .with_context(|| format!("admin_put_user({what}): request failed"))?;
        if !resp.status.is_success() {
            let status = resp.status;
            warn!(%status, what, "admin_put_user failed");
            anyhow::bail!(
                "admin_put_user({what}): HTTP {status}{}",
                admin_status_hint(status)
            );
        }
        Ok(())
    }

    /// One account through the admin API (`GET /_synapse/admin/v2/users/{mxid}`): its
    /// name and `user_type`, or `None` when Synapse answers 404 with errcode `M_NOT_FOUND`
    /// (no such account). Any other 404 (a proxy that hides the admin API) is an error, so
    /// the caller fails closed. A deactivated account is still an account. Read by the guest hand-off before it
    /// provisions a fresh guest, so it never stamps the guest marker on an account it did
    /// not make. The body is never logged (it carries personal data).
    pub async fn admin_get_user(
        &self,
        localpart: &str,
        server_name: &str,
    ) -> Result<Option<AdminUserRow>> {
        let user_id = matrix_user_id(localpart, server_name);
        let url = format!(
            "{}/_synapse/admin/v2/users/{}",
            self.endpoint,
            urlencoding::encode(&user_id)
        );
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .context("admin_get_user: request failed")?;
        if resp.status == reqwest::StatusCode::NOT_FOUND
            && serde_json::from_str::<serde_json::Value>(&resp.body)
                .is_ok_and(|v| v["errcode"] == "M_NOT_FOUND")
        {
            return Ok(None);
        }
        if !resp.status.is_success() {
            let status = resp.status;
            warn!(%status, "admin_get_user failed");
            anyhow::bail!("admin_get_user: HTTP {status}{}", admin_status_hint(status));
        }
        serde_json::from_str(&resp.body)
            .map(Some)
            .context("admin_get_user: invalid JSON")
    }

    /// Create a device for a user, or confirm that it exists, WITHOUT a
    /// display name (`POST /_synapse/mas/upsert_device`).
    ///
    /// Never sends a name, because Synapse OVERWRITES an existing device's name
    /// whenever one is sent (1.161.0: `DeviceHandler.upsert_device` calls
    /// `store.update_device(new_display_name=…)` when the device existed), and
    /// only the caller that created the device may name it. Synapse answers 201
    /// when it inserted the device and 200 when it already existed
    /// (`rest/synapse/mas/devices.py`); only a 201 reads as
    /// [`DeviceUpsert::Created`], so an unexpected 2xx names nothing. Name a
    /// created device with [`update_device_display_name`](Self::update_device_display_name).
    pub async fn upsert_device(&self, localpart: &str, device_id: &str) -> Result<DeviceUpsert> {
        let url = format!("{}/_synapse/mas/upsert_device", self.endpoint);
        let body = json!({
            "localpart": localpart,
            "device_id": device_id,
        });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&body)
            .send()
            .await
            .context("upsert_device: request failed")?;

        let status = resp.status();
        if !status.is_success() {
            let body_text = resp.text().await.unwrap_or_default();
            warn!(%status, body = %body_text, "upsert_device failed");
            anyhow::bail!("upsert_device: HTTP {status}");
        }
        Ok(if status == reqwest::StatusCode::CREATED {
            DeviceUpsert::Created
        } else {
            DeviceUpsert::AlreadyExisted
        })
    }

    /// Set a device's display name
    /// (`POST /_synapse/mas/update_device_display_name`). Overwrites the
    /// current name, so call it only for a device this caller just created.
    pub async fn update_device_display_name(
        &self,
        localpart: &str,
        device_id: &str,
        display_name: &str,
    ) -> Result<()> {
        let url = format!("{}/_synapse/mas/update_device_display_name", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&json!({
                "localpart": localpart,
                "device_id": device_id,
                "display_name": display_name,
            }))
            .send()
            .await
            .context("update_device_display_name: request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body_text = resp.text().await.unwrap_or_default();
            warn!(%status, body = %body_text, "update_device_display_name failed");
            anyhow::bail!(
                "update_device_display_name: HTTP {status}{}",
                mas_status_hint(status)
            );
        }
        Ok(())
    }

    /// Allow the user to reset their cross-signing keys on next login.
    pub async fn allow_cross_signing_reset(&self, localpart: &str) -> Result<()> {
        let url = format!("{}/_synapse/mas/allow_cross_signing_reset", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&json!({ "localpart": localpart }))
            .send()
            .await
            .context("allow_cross_signing_reset: request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            warn!(%status, %body, "allow_cross_signing_reset failed");
            anyhow::bail!("allow_cross_signing_reset: HTTP {status}");
        }
        Ok(())
    }

    /// Read back whether the user currently has a **published master cross-signing
    /// key** server-side (`POST /_matrix/client/v3/keys/query`, reading
    /// `master_keys[user_id]` presence).
    ///
    /// This is the empirically-faithful signal for the `e2e_cross_signing_keys`
    /// master row that gates `keys/device_signing/upload` under MSC3861: Synapse's
    /// upload gate (`rest/client/keys.py`) 401s ONLY when `is_cross_signing_setup`
    /// (a master row exists) AND the UIA-bypass window is not in the future. So the
    /// master-present bit is the load-bearing input to deciding whether a
    /// just-granted reset is effective for the next upload (see
    /// [`account::reset_outcome`]).
    ///
    /// History: removed 2026-06-18 (it had been mis-used as a racy approval-time
    /// pre-flight in `device_auth.rs` that produced a false "no Secure Backup"
    /// warning). Re-introduced 2026-06-24 for POST-grant readback in the
    /// cross-signing-reset reauth path, where it does NOT race the client's
    /// bootstrap (it runs only after the user-initiated reset grant) and is used to
    /// gate the truthful-success signal, never a pre-flight warning. It does NOT
    /// expose the window timestamp (Synapse never returns it on this query); it
    /// reports master-row presence only.
    ///
    /// # Auth (changed for Synapse 1.157+)
    ///
    /// `KeyQueryServlet.on_POST` calls `self.auth.get_user_by_req(...)`
    /// **unconditionally** — there is no config flag that makes `keys/query`
    /// anonymous. Before 1.157 the MAS shared secret satisfied that check via
    /// the `admin_token` shim; on 1.159 it answers
    /// `401 M_UNKNOWN_TOKEN {"error":"Token is not active"}` (verified live).
    ///
    /// That 401 was NOT a loud failure: it surfaced as a `ResetUnconfirmed`
    /// readback, i.e. every cross-signing reset telling the user "we could not
    /// confirm your reset took effect" while the reset had in fact been
    /// granted. The call therefore uses a minted admin token.
    pub async fn has_cross_signing_keys(&self, localpart: &str, server_name: &str) -> Result<bool> {
        let user_id = matrix_user_id(localpart, server_name);
        let url = format!("{}/_matrix/client/v3/keys/query", self.endpoint);
        let body = json!({ "device_keys": { &user_id: [] } });
        let resp = self
            .admin_request(|http, token| http.post(&url).bearer_auth(token).json(&body))
            .await
            .context("has_cross_signing_keys: request failed")?;

        if !resp.status.is_success() {
            let status = resp.status;
            warn!(%status, body = %resp.body, "has_cross_signing_keys: query failed");
            anyhow::bail!(
                "has_cross_signing_keys: HTTP {status}{}",
                admin_status_hint(status)
            );
        }

        let body: serde_json::Value =
            serde_json::from_str(&resp.body).context("has_cross_signing_keys: invalid JSON")?;

        let has_master = body
            .get("master_keys")
            .and_then(|mk| mk.get(&user_id))
            .is_some();

        Ok(has_master)
    }

    /// Ask Synapse what it would do with this localpart — the **primary**
    /// answer, three-valued on purpose.
    ///
    /// `GET /_synapse/mas/is_localpart_available?localpart=…` does no work of
    /// its own: `MasIsLocalpartAvailableResource` delegates entirely to
    /// `RegistrationHandler.check_username`, which refuses a localpart for
    /// several distinct reasons and tells them apart by `errcode`. Read
    /// against the 1.159.0 source in the running container:
    ///
    /// | Cause | HTTP | `errcode` | Answer |
    /// |---|---|---|---|
    /// | free to register | 200 | — | [`LocalpartStatus::Available`] |
    /// | already registered | 400 | `M_USER_IN_USE` | [`LocalpartStatus::InUse`] |
    /// | invalid characters | 400 | `M_INVALID_USERNAME` | [`LocalpartStatus::Unusable`] |
    /// | empty localpart | 400 | `M_INVALID_USERNAME` | [`LocalpartStatus::Unusable`] |
    /// | leading `_` (unless allowed) | 400 | `M_INVALID_USERNAME` | [`LocalpartStatus::Unusable`] |
    /// | user id longer than `MAX_USERID_LENGTH` (255) | 400 | `M_INVALID_USERNAME` | [`LocalpartStatus::Unusable`] |
    /// | all-numeric (reserved for guests) | 400 | `M_INVALID_USERNAME` | [`LocalpartStatus::Unusable`] |
    /// | appservice-exclusive namespace | 400 | `M_EXCLUSIVE` | [`LocalpartStatus::Unusable`] |
    /// | **bad MAS shared secret** | **403** | — | **`Err`** |
    /// | **anything else 4xx** (unknown or absent `errcode`, a non-JSON body, a proxy `404 M_NOT_FOUND`, `429 M_LIMIT_EXCEEDED`) | 4xx | any | **`Err`** |
    ///
    /// **401/403 is an `Err`, and must never be allowed to become a verdict.**
    /// `assert_request_is_from_mas` rejects a wrong or rotated shared secret
    /// with 403 ("This endpoint must only be called by MAS") before
    /// `check_username` is reached, so the response carries no information
    /// about the localpart at all. Folding it into the 4xx branch — which the
    /// pre-2026-09-12 implementation did — made **every localpart on the
    /// homeserver read as taken** the moment the secret drifted: a total,
    /// silent failure of new-account detection, presented as fact. This is the
    /// load-bearing branch of this function.
    ///
    /// **The `errcode` is an ALLOWLIST in both directions; every other 4xx is
    /// an `Err`.** `M_USER_IN_USE` is the only errcode that may produce
    /// [`LocalpartStatus::InUse`], and `M_INVALID_USERNAME` / `M_EXCLUSIVE`
    /// are the only two that may produce [`LocalpartStatus::Unusable`] — the
    /// only two answers in which Synapse has actually told us it will not
    /// allow an account under this name. Anything else (an unknown errcode, a
    /// body with no `errcode`, a body that is not JSON, a `404` from a proxy
    /// that does not serve this route, a `429 M_LIMIT_EXCEEDED`) is an `Err`
    /// saying the answer is **indeterminate**, because none of those responses
    /// carry information about the localpart at all.
    ///
    /// **What changed on 2026-09-13, and why the old rule was wrong.** This
    /// function used to return `Unusable` for every non-`M_USER_IN_USE` 4xx,
    /// arguing that "not an account" is the cheap mistake and "an account
    /// exists" the damaging one. That argument holds only for the errcodes
    /// that actually *prove* refusal. [`crate::localpart::resolve_identity`]
    /// reads `Unusable` as "no account can exist here, so fall through to the
    /// modern localpart" — so an indeterminate 4xx made a **grandfathered**
    /// user, whose legacy account genuinely exists, fall through to a
    /// brand-new empty modern account, under which
    /// `oidc::provision_synapse_account` then published a second,
    /// independently-verifying `io.inblock.did` assertion. Two provider-signed
    /// assertions for one DID, with no way for a consumer to tell which is
    /// canonical, and Synapse has no rename API to undo it: finding **D4** of
    /// the 2026-09-10 audit, *"a signed lie is strictly worse than no
    /// signature"*, reproduced end-to-end against a scriptable mock. The
    /// `degraded` guard written for D4 could not fire, because the
    /// fall-through returned `Ok { degraded: false }` rather than `Err`.
    ///
    /// An `Err` routes into that guard instead:
    /// [`crate::localpart::resolve_identity_or_legacy`] falls back to the
    /// LEGACY localpart with `degraded: true`, the user keeps their account,
    /// and nothing durable is published from a guess. The fail direction is
    /// therefore no longer "toward the cheap mistake" but "toward the honest
    /// one": a response that proves nothing yields no verdict at all. Note the
    /// old rule was *worse than its predecessor* for this class — the
    /// pre-2026-09-12 any-4xx-is-taken mapping at least kept the user on their
    /// own account.
    ///
    /// **Do not widen the `Unusable` allowlist** without re-reading
    /// [`crate::localpart::resolve_identity`]'s fall-through arm: every
    /// errcode added there becomes a new way for a transient upstream fault to
    /// masquerade as proof that a user's account cannot exist.
    pub async fn localpart_status(&self, localpart: &str) -> Result<LocalpartStatus> {
        let url = format!(
            "{}/_synapse/mas/is_localpart_available?localpart={}",
            self.endpoint,
            urlencoding::encode(localpart)
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.shared_secret)
            .send()
            .await
            .context("localpart_status: request failed")?;

        let status = resp.status();
        if status.is_success() {
            return Ok(LocalpartStatus::Available);
        }

        // The credential was rejected, so nothing downstream of it ran. Bail
        // BEFORE the 4xx branch: 403 is a client error, and letting it fall
        // through is the entire defect this ordering exists to prevent.
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let body = resp.text().await.unwrap_or_default();
            warn!(%status, %body, "localpart_status: Synapse rejected the MAS shared secret");
            anyhow::bail!(
                "localpart_status: HTTP {status} — authentication failed{}. This is a \
                 credential failure and says NOTHING about whether `{localpart}` is \
                 registered; it must never be read as a verdict about the localpart.",
                mas_status_hint(status)
            );
        }

        if status.is_client_error() {
            let body = resp.text().await.unwrap_or_default();
            match classify_localpart_refusal(&body) {
                Some(verdict) => {
                    if let LocalpartStatus::Unusable { errcode, message } = &verdict {
                        debug!(
                            %status, %errcode, %message, %localpart,
                            "localpart_status: Synapse refuses this localpart outright — NOT an existing account"
                        );
                    }
                    return Ok(verdict);
                }
                // Off both allowlists, so this response says nothing about the
                // localpart. An `Err` — never a verdict, and in particular
                // never `Unusable`, which `resolve_identity` reads as licence
                // to abandon a grandfathered account. See the doc above.
                None => {
                    let (errcode, message) = refusal_diagnosis(&body);
                    warn!(
                        %status, %errcode, %message, %localpart,
                        "localpart_status: 4xx this client cannot classify — INDETERMINATE, not a verdict"
                    );
                    anyhow::bail!(
                        "localpart_status: HTTP {status} with errcode `{errcode}` ({message}) \
                         — the status of `{localpart}` is INDETERMINATE. This is NOT a verdict: \
                         it says neither that an account exists there nor that Synapse refuses \
                         the name. Only `M_USER_IN_USE` (in use), `M_INVALID_USERNAME` and \
                         `M_EXCLUSIVE` (refused) are answers; everything else is this error."
                    );
                }
            }
        }

        // 5xx or other unexpected status is a real error.
        let body = resp.text().await.unwrap_or_default();
        warn!(%status, %body, "localpart_status: unexpected response");
        anyhow::bail!("localpart_status: HTTP {status}");
    }

    /// The deliberately TWO-VALUED view of [`Self::localpart_status`]:
    /// `Ok(true)` = free to register, `Ok(false)` = an account already holds
    /// it.
    ///
    /// [`LocalpartStatus::Unusable`] has **no** honest `bool` to map to, so it
    /// is an `Err` naming the errcode — not a silent `Ok(false)`, which is what
    /// this wrapper used to return and which is the bug the enum was introduced
    /// to make unrepresentable. An INDETERMINATE 4xx (an errcode off the
    /// allowlist, an unreadable body) never reaches this wrapper at all: it is
    /// already an `Err` from [`Self::localpart_status`]. Callers here mostly hand in a *derived*
    /// localpart ([`crate::mxid::localpart_for`] /
    /// [`crate::mxid::legacy_localpart`]) and so rarely see it; the ones that
    /// do (an over-long legacy localpart from a long DID, a caller-supplied
    /// mxid on `GET /resolve`) get a loud failure instead of a fabricated
    /// account.
    ///
    /// **This wrapper existing is not an invitation to collapse the enum back.**
    /// It is a convenience for the callers whose question genuinely is binary;
    /// anything that needs to tell "Synapse will not allow an account here"
    /// apart from "an account is already here" must call
    /// [`Self::localpart_status`] and match on it.
    pub async fn is_localpart_available(&self, localpart: &str) -> Result<bool> {
        match self.localpart_status(localpart).await? {
            LocalpartStatus::Available => Ok(true),
            LocalpartStatus::InUse => Ok(false),
            LocalpartStatus::Unusable { errcode, message } => anyhow::bail!(
                "is_localpart_available: Synapse refuses the localpart `{localpart}` outright \
                 ({errcode}: {message}). That is NOT an existing account — no account can exist \
                 under it — so there is no true/false answer to give. Call `localpart_status` if \
                 you need to tell 'unusable' apart from 'in use'."
            ),
        }
    }

    /// A user's account status from the MAS query endpoint
    /// (`GET /_synapse/mas/query_user?localpart=…`,
    /// `synapse/rest/synapse/mas/users.py::MasQueryUserResource`).
    ///
    /// `Ok(None)` means Synapse answered **404 "User not found"** — the account
    /// does not exist. That is the *new identity* case, which
    /// [`crate::webauthn::reject_if_new_identity`] owns; this method deliberately
    /// does not conflate it with a deactivated account.
    ///
    /// Note the response also carries `is_suspended`. Suspension is NOT a login
    /// gate in Synapse (a suspended user may authenticate but not act), so
    /// [`crate::webauthn::reject_if_deactivated`] keys on `is_deactivated` only.
    /// The field is parsed so a future suspension policy has it available.
    pub async fn query_user(&self, localpart: &str) -> Result<Option<MasUserInfo>> {
        let url = format!(
            "{}/_synapse/mas/query_user?localpart={}",
            self.endpoint,
            urlencoding::encode(localpart)
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.shared_secret)
            .send()
            .await
            .context("query_user: request failed")?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            warn!(%status, %body, "query_user: unexpected response");
            anyhow::bail!("query_user: HTTP {status}{}", mas_status_hint(status));
        }

        let info: MasUserInfo = resp
            .json()
            .await
            .context("query_user: could not parse response")?;
        Ok(Some(info))
    }

    /// Check whether a user's Synapse **profile row** exists
    /// (`GET /_matrix/client/v3/profile/{mxid}`, the client API, which Synapse
    /// serves unauthenticated by default — sent with a minted admin token when
    /// one is available, otherwise with no credential; see [`Self::read_profile`]).
    ///
    /// This is the half-provisioning discriminator behind the self-heal in
    /// [`crate::oidc::provision_synapse_account`]: the 2026-08-01 dev incident
    /// found an account with a Synapse `users` row but no `profiles` row (because
    /// `provision_user` failed transiently at first sign-in), which then silently
    /// failed every subsequent displayname write.
    ///
    /// **Discriminator corrected 2026-08-02 (live-falsified on Synapse 1.154.0):**
    /// the original "any 404 means the row is absent" premise was wrong — Synapse
    /// ALSO 404s a row that exists but is empty (displayname AND avatar_url both
    /// null), which made the first version of this heal clobber a
    /// deliberately-cleared displayname back to the DID (observed live). Both 404
    /// shapes were measured live and are discriminated by the JSON `errcode`
    /// field (the primary key — the human-readable `error` string is not part of
    /// any stability contract and may drift across Synapse versions):
    ///
    /// | HTTP | `errcode` | `error` (measured example) | Row state | Heal? |
    /// |------|-----------|------------------------------|-----------|-------|
    /// | 200 | — | — | present (any displayname/avatar, incl. both null) | no |
    /// | 404 | `M_UNKNOWN` | `"No row found"` | **truly absent** | **yes** |
    /// | 404 | `M_NOT_FOUND` | `"Profile was not found"` | present, empty (displayname+avatar both null) | no |
    /// | 404 | anything else / unparseable body | — | unknown — FAIL SAFE | no |
    ///
    /// The fail-safe row exists because healing (re-running `provision_user`) is
    /// the destructive direction: it can clobber a real, empty profile, whereas
    /// wrongly skipping a heal just leaves the account half-provisioned for one
    /// more login (already loud at `error!`). See `profile_404_means_row_absent`
    /// (below) for the pure decision function and its unit tests.
    ///
    /// **Erasure interplay:** a GDPR-erased account (`account::execute_action`'s
    /// `io.inblock.account_erase`, which purges the profile via the MAS
    /// `delete_user` call with `erase: true`) also 404s as "truly absent" by this
    /// same discriminator. If an erased account ever completed sign-in again this
    /// heal would resurrect a bare profile row (displayname = the generated
    /// alias) — accepted,
    /// since that reveals nothing beyond the mxid the caller already presented.
    ///
    /// Returns `Ok(true)` when the row is present (200, or a 404 the
    /// discriminator reads as present/unknown — the fail-safe default), `Ok(false)`
    /// only for a discriminator-confirmed absent row, `Err` for any non-404 error
    /// response or transport failure.
    pub async fn has_profile_row(&self, localpart: &str, server_name: &str) -> Result<bool> {
        Ok(self.read_profile(localpart, server_name).await?.row_present)
    }

    /// The same read as [`Self::has_profile_row`], returning the displayname it
    /// already fetched alongside the presence verdict.
    ///
    /// Split out for the alias-tier migration (`oidc::provision_synapse_account`):
    /// deciding whether a displayname was written by US or chosen by the USER
    /// requires seeing its value, and doing that with a second GET would double
    /// the login-path probe count for a value this request already has in hand.
    ///
    /// `displayname` is `Some` only when Synapse returned a 200 carrying a
    /// non-null `displayname`. A present-but-empty profile, a 404 of either
    /// shape, and a row whose displayname the user deliberately CLEARED all
    /// yield `None` — and `None` must never be treated as "safe to overwrite",
    /// because clearing is exactly what the 2026-08-02 live falsification was
    /// about.
    pub async fn read_profile(&self, localpart: &str, server_name: &str) -> Result<ProfileState> {
        let user_id = matrix_user_id(localpart, server_name);
        let url = format!(
            "{}/_matrix/client/v3/profile/{}",
            self.endpoint,
            urlencoding::encode(&user_id)
        );
        // AUTH (verified live on 1.159, both legs): `ProfileRestServlet.on_GET`
        // authenticates only `if self.hs.config.server.require_auth_for_profile_requests`,
        // which defaults to FALSE. So this endpoint answers 200 with no
        // Authorization header at all, and the shared secret this used to send
        // was simply ignored rather than honoured — it did not break in the
        // 1.157 admin_token removal, and it was never doing anything.
        //
        // A minted admin token is attached when one is available so the call
        // keeps working on a deployment that DOES set
        // `require_auth_for_profile_requests: true`. Best-effort by design: this
        // sits on the login-time provisioning self-heal path, so a mint failure
        // must degrade to the unauthenticated request that works today, never
        // fail the login.
        let mut req = self.http.get(&url);
        if self.admin.is_some() {
            match self.admin_bearer().await {
                Ok(token) => req = req.bearer_auth(token),
                Err(e) => debug!(
                    error = %e,
                    "has_profile_row: no admin token available; sending unauthenticated \
                     (fine unless require_auth_for_profile_requests is set)"
                ),
            }
        }
        let resp = req
            .send()
            .await
            .context("has_profile_row: request failed")?;

        if resp.status().is_success() {
            // A malformed or unreadable 200 body still proves the row exists —
            // degrade to "present, displayname unknown" rather than turning a
            // successful probe into an error that would skip the heal.
            let displayname = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v.get("displayname")?.as_str().map(str::to_string))
                .filter(|d| !d.is_empty());
            return Ok(ProfileState {
                row_present: true,
                displayname,
            });
        }
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let body = resp.text().await.unwrap_or_default();
            let row_absent = profile_404_means_row_absent(&body);
            if !row_absent {
                debug!(
                    %body,
                    "read_profile: 404 read as a present-but-empty (or unrecognized) profile shape — treating as present, skipping heal"
                );
            }
            return Ok(ProfileState {
                row_present: !row_absent,
                displayname: None,
            });
        }

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        warn!(%status, %body, "read_profile: unexpected response");
        anyhow::bail!("read_profile: HTTP {status}");
    }

    /// List a user's devices via the Synapse admin API
    /// (`GET /_synapse/admin/v2/users/{user_id}/devices`).
    ///
    /// **There is no MAS equivalent.** `synapse/rest/synapse/mas/devices.py` on
    /// 1.159 exposes only `upsert_device`, `delete_device`,
    /// `update_device_display_name` and `sync_devices` — all POST, all
    /// write-only. `sync_devices` looks list-shaped but is a reconciliation
    /// call: it takes the desired device list and returns `{}`, never the
    /// server's list. So reading devices REQUIRES the admin API, which since
    /// 1.157 requires a real admin-scoped access token.
    ///
    /// Authenticated with a minted admin token ([`crate::admin_token`]), NOT the
    /// shared secret — the shared secret answers 401 on `/_synapse/admin/*`.
    pub async fn list_devices(
        &self,
        localpart: &str,
        server_name: &str,
    ) -> Result<Vec<DeviceInfo>> {
        let user_id = matrix_user_id(localpart, server_name);
        let url = format!(
            "{}/_synapse/admin/v2/users/{}/devices",
            self.endpoint,
            urlencoding::encode(&user_id)
        );
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .context("list_devices: request failed")?;

        if !resp.status.is_success() {
            let status = resp.status;
            warn!(%status, body = %resp.body, "list_devices failed");
            anyhow::bail!("list_devices: HTTP {status}{}", admin_status_hint(status));
        }

        #[derive(Deserialize)]
        struct DevicesResponse {
            #[serde(default)]
            devices: Vec<DeviceInfo>,
        }
        let body: DevicesResponse =
            serde_json::from_str(&resp.body).context("list_devices: invalid JSON")?;
        Ok(body.devices)
    }

    /// One page of the Synapse admin user list (`GET /_synapse/admin/v2/users`), active
    /// non-guest accounts, 100 per page, from the opaque `from` token. Read-only. The body is
    /// never logged (it carries every user's name).
    ///
    /// `typed_only` adds `not_user_type=` (empty), which Synapse reads as "exclude accounts
    /// without a user type": the page then holds only typed accounts (our guests, and any
    /// bot or support account), which is all the orphan scan looks at. `false` is the plain
    /// list, URL unchanged.
    pub async fn admin_users_page(
        &self,
        from: Option<&str>,
        typed_only: bool,
    ) -> Result<AdminUsersPage> {
        self.admin_users_page_at(admin_users_url(&self.endpoint, from, typed_only))
            .await
    }

    /// One page of the same list as [`admin_users_page`](Self::admin_users_page) but with the
    /// deactivated accounts in it (each row says so in [`AdminUserRow::deactivated`]); guests
    /// stay out. Read-only, 100 per page, from the opaque `from` token. The body is never
    /// logged.
    pub async fn admin_all_users_page(&self, from: Option<&str>) -> Result<AdminUsersPage> {
        self.admin_users_page_at(admin_all_users_url(&self.endpoint, from))
            .await
    }

    async fn admin_users_page_at(&self, url: String) -> Result<AdminUsersPage> {
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .context("admin_users_page: request failed")?;
        if !resp.status.is_success() {
            let status = resp.status;
            warn!(%status, "admin_users_page failed");
            anyhow::bail!(
                "admin_users_page: HTTP {status}{}",
                admin_status_hint(status)
            );
        }
        serde_json::from_str(&resp.body).context("admin_users_page: invalid JSON")
    }

    /// Fetch a single device belonging to the user, or `None` if no device with
    /// that id is owned by the user.
    ///
    /// Implemented by listing the user's devices and filtering, so it inherently
    /// scopes the lookup to the authenticated user (a foreign `device_id` yields
    /// `None` rather than leaking another user's device).
    pub async fn get_device(
        &self,
        localpart: &str,
        device_id: &str,
        server_name: &str,
    ) -> Result<Option<DeviceInfo>> {
        Ok(self
            .list_devices(localpart, server_name)
            .await?
            .into_iter()
            .find(|d| d.device_id == device_id))
    }

    /// Delete a user's device via the MAS API
    /// (`POST /_synapse/mas/delete_device`, body `{localpart, device_id}`).
    ///
    /// Ported from `DELETE /_synapse/admin/v2/users/{mxid}/devices/{device_id}`,
    /// which answers 401 on 1.157+. The MAS resource resolves the localpart
    /// itself and calls the same `device_handler.delete_devices`, so the
    /// behaviour is unchanged; only the wire format and the credential differ.
    ///
    /// Scoped to the user's own localpart, so a foreign `device_id` cannot
    /// affect another user. Deleting the device invalidates Synapse's cached
    /// access token for it. Answers **204 No Content** on success.
    ///
    /// `server_name` is no longer sent — the MAS API is localpart-scoped — and
    /// is kept only to log the mxid an operator would actually grep for, and so
    /// that every account-management call site keeps one uniform precondition.
    pub async fn delete_device(
        &self,
        localpart: &str,
        device_id: &str,
        server_name: &str,
    ) -> Result<()> {
        let status = self
            .send_delete_device(localpart, device_id, server_name)
            .await?;
        if !status.is_success() {
            anyhow::bail!("delete_device: HTTP {status}{}", mas_status_hint(status));
        }
        Ok(())
    }

    /// [`delete_device`](Self::delete_device), answered by what Synapse said
    /// instead of an error (8.23, SS4 flag 1).
    pub async fn delete_device_status(
        &self,
        localpart: &str,
        device_id: &str,
        server_name: &str,
    ) -> DeviceDelete {
        match self
            .send_delete_device(localpart, device_id, server_name)
            .await
        {
            Ok(s) if s.is_success() => DeviceDelete::Deleted,
            Ok(reqwest::StatusCode::NOT_FOUND) => DeviceDelete::NotFound,
            Ok(s) if s.is_client_error() => DeviceDelete::Forbidden,
            Ok(_) => DeviceDelete::Transient,
            Err(e) => {
                warn!(error = %e, "delete_device: no answer from Synapse");
                DeviceDelete::Transient
            }
        }
    }

    /// The request of both, logging a non-2xx answer.
    async fn send_delete_device(
        &self,
        localpart: &str,
        device_id: &str,
        server_name: &str,
    ) -> Result<reqwest::StatusCode> {
        let url = format!("{}/_synapse/mas/delete_device", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&json!({ "localpart": localpart, "device_id": device_id }))
            .send()
            .await
            .context("delete_device: request failed")?;

        let status = resp.status();
        if !status.is_success() {
            // Fingerprints and Synapse's `errcode` only: the answer's `error` text can
            // name the account or the device (SS4 audit #4).
            let errcode = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v["errcode"].as_str().map(str::to_owned))
                .unwrap_or_default();
            let user_fp = siwx_oidc::redact::fingerprint(&matrix_user_id(localpart, server_name));
            let device_fp = siwx_oidc::redact::fingerprint(device_id);
            warn!(%status, %errcode, %user_fp, %device_fp, "delete_device failed");
        }
        Ok(status)
    }

    /// Deactivate a user's account via the MAS API
    /// (`POST /_synapse/mas/delete_user`, body `{localpart, erase}`).
    ///
    /// Ported from `POST /_synapse/admin/v1/deactivate/{mxid}`, which answers
    /// 401 on 1.157+.
    ///
    /// # The `erase` flag means exactly what it meant before
    ///
    /// This was the one semantic risk in the port, because the endpoint is named
    /// `delete_user` rather than `deactivate`. It is not a deletion: the
    /// resource is a thin pass-through to the SAME handler the old admin route
    /// used —
    /// `deactivate_account_handler.deactivate_account(user_id, erase_data=erase)`
    /// — with no branching of its own. So the reversible/irreversible
    /// distinction this codebase depends on is preserved:
    ///
    /// * `erase = false` → deactivation only; profile and media are kept, and
    ///   the account is restorable via [`reactivate_user`](Self::reactivate_user).
    ///   This backs `/account?action=org.matrix.account_deactivate`.
    /// * `erase = true` → the same deactivation **plus** GDPR erasure of the
    ///   user's data. This backs `/account?action=io.inblock.account_erase`.
    ///   The deleted data does not come back, but Synapse does not make the
    ///   erasure final: [`reactivate_user`](Self::reactivate_user) would
    ///   reactivate the account. siwx-oidc refuses that itself, from a marker
    ///   written before this call (`account::reactivation_gate`).
    ///
    /// `erase` is a **required** `StrictBool` in the MAS request model (no
    /// default, and no coercion from `"true"` or `1`), so it must be sent as a
    /// real JSON boolean or the request fails validation. Omitting it would NOT
    /// quietly default to the safe value.
    pub async fn deactivate_user(
        &self,
        localpart: &str,
        server_name: &str,
        erase: bool,
    ) -> Result<()> {
        let url = format!("{}/_synapse/mas/delete_user", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&deactivate_body(localpart, erase))
            .send()
            .await
            .context("deactivate_user: request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let user_id = matrix_user_id(localpart, server_name);
            warn!(%status, %body, %user_id, erase, "deactivate_user failed");
            anyhow::bail!("deactivate_user: HTTP {status}{}", mas_status_hint(status));
        }
        Ok(())
    }

    /// Reactivate a deactivated account via the MAS API
    /// (`POST /_synapse/mas/reactivate_user`, body `{localpart}`).
    ///
    /// Ported from `PUT /_synapse/admin/v2/users/{mxid}` with
    /// `{"deactivated": false}`, which answers 401 on 1.157+. The MAS resource
    /// calls `deactivate_account_handler.activate_account(user_id)` — the same
    /// handler the admin PUT reached — so the semantics carry over. That
    /// handler reactivates ANY deactivated account, an erased one included: it
    /// clears the erased flag and recreates the profile row (1.161.0). Callers
    /// must refuse an erased account BEFORE calling this; the account action
    /// does, in `account::reactivation_gate`.
    ///
    /// The historical worry that reactivation demands a local password does not
    /// apply here at all: the MAS body carries only the localpart, so there is
    /// no `password` key that could be missing. (It did not apply to the old
    /// admin PUT either — live probe, 2026-06-10, section 3 of
    /// `scripts/verify-lifecycle-live.sh`.) This method still surfaces a clear
    /// error on any non-success response.
    pub async fn reactivate_user(&self, localpart: &str, server_name: &str) -> Result<()> {
        let url = format!("{}/_synapse/mas/reactivate_user", self.endpoint);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.shared_secret)
            .json(&reactivate_body(localpart))
            .send()
            .await
            .context("reactivate_user: request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let user_id = matrix_user_id(localpart, server_name);
            warn!(%status, %body, %user_id, "reactivate_user failed");
            anyhow::bail!("reactivate_user: HTTP {status}{}", mas_status_hint(status));
        }
        Ok(())
    }

    /// Publish the provider-attested DID object into the user's Matrix profile:
    /// `PUT /_matrix/client/v3/profile/{mxid}/io.inblock.did`, body
    /// `{"io.inblock.did": <value>}`.
    ///
    /// # Why this uses a MINTED ADMIN TOKEN and not the shared secret
    ///
    /// This is a `/_matrix/client/*` route, not `/_synapse/mas/*`. The shared
    /// secret is honoured on exactly one surface (see the module docs) and
    /// answers **401 `M_UNKNOWN_TOKEN`** here on 1.157+ — it is not a token at
    /// all on the client API. It also has to be an *admin* token specifically:
    /// `handlers/profile.py:700-704` on v1.159.0 reads
    /// `if not by_admin and target_user != requester.user: raise AuthError(403)`,
    /// and under MAS `by_admin` is literally
    /// `"urn:synapse:admin:*" in requester.scope` (`api/auth/mas.py:274-275`) —
    /// which is the scope [`crate::admin_token`] mints. Writing another user's
    /// profile is only possible through that exemption.
    ///
    /// The same `by_admin` exemption is what lets the provider keep writing a
    /// field the *user* is forbidden to touch. That was verified live, not
    /// inferred: `docs/audits/2026-09-10-msc4133-acl-probe.md` leg 1 (admin PUT
    /// → 200) against legs 2 and 3 (user PUT / DELETE → 403) on one image, with
    /// the `msc4133_key_denylist` config as the only variable.
    ///
    /// # A 500 is only a HYPOTHESIS of "row-less account" — it must be CONFIRMED
    ///
    /// [element-hq/synapse#19702](https://github.com/element-hq/synapse/issues/19702)
    /// is still present in **1.159.0**, on reads *and* writes: both
    /// `_check_profile_size` and `get_profile_field` subscript an unguarded
    /// `txn.fetchone()`, so an account with a `users` row but **no `profiles`
    /// row** raises an uncaught `TypeError` and Synapse answers a bare 500 —
    /// where a healthy account answers 404. A few accounts on the dev
    /// homeserver are in that state (erasure artifacts). That is a KNOWN
    /// CONDITION of a known-buggy dependency, reported as
    /// [`PublishOutcome::RowLessAccount`] and logged at `warn!`, not `error!`:
    /// nothing of ours is broken, the write simply could not be attempted and
    /// the field's state is **unknown** (not "absent" — the route cannot tell
    /// us).
    ///
    /// **But the status code alone does not establish it, and until 2026-09-10
    /// this code assumed it did.** #19702's 500 carries Twisted's *generic*
    /// body — `{"errcode":"M_UNKNOWN","error":"Internal server error"}` —
    /// byte-identical to the 500 from an exhausted database connection pool or
    /// any other uncaught exception. So the failure mode of the old code was:
    /// Synapse's database degrades, EVERY sign-in's publication 500s, and the
    /// log asserts a known, bounded, self-resolving condition affecting a
    /// handful of accounts while the publication path is 100% down. A `warn!`
    /// that says "known upstream bug, resolves on the next image bump" is worse
    /// than silence when it is wrong, because it actively spends an operator's
    /// attention budget on not looking.
    ///
    /// This is the SAME MISTAKE CLASS the team already fixed on 2026-08-02 for
    /// the 404 case, and the fix is the same one, in this same file: a status
    /// code is not a diagnosis. So a 500 now triggers a confirmation probe —
    /// [`has_profile_row`](Self::has_profile_row), which carries the JSON
    /// `errcode` discriminator (`M_UNKNOWN` + a whole-profile `GET` 404 =
    /// "truly absent"; re-verified live during the 2026-09-10 audit, where a
    /// row-less account answered
    /// `404 {"errcode":"M_UNKNOWN","error":"No row found (profiles)"}`) — and
    /// only a CONFIRMED-absent row is reported as
    /// [`PublishOutcome::RowLessAccount`]. Anything else is a genuine `Err`.
    ///
    /// **The confirmation fails LOUD, which is the opposite of
    /// `has_profile_row`'s own internal fail-safe — deliberately, and the two
    /// are not in conflict.** Inside `has_profile_row` the risky action is
    /// HEALING (re-running `provision_user`, a write that can clobber a real
    /// profile), so an undecidable answer resolves to "present, do not heal".
    /// Here the risky action is SILENCING, so an undecidable answer resolves to
    /// "genuine error, surface it". Both rules point away from the destructive
    /// outcome; they only look opposite because the destructive outcome is
    /// opposite. Do not "unify" them.
    ///
    /// **Cost:** the probe is on the FAILURE path only. A healthy publication
    /// (2xx, which is the steady state — one idempotent PUT per login) makes
    /// exactly one request and never touches `has_profile_row`. Keep it that
    /// way: pre-probing to "know in advance" would double the login-path
    /// Synapse traffic to buy nothing.
    ///
    /// Do not "simplify" the `RowLessAccount` outcome back into a plain `Err`
    /// either. Sign-in calls this best-effort, so an `Err` is swallowed by the
    /// caller either way — the distinction exists so an operator reading logs
    /// (and the live test) can tell a systemic breakage apart from three
    /// known-bad accounts, and so this stops being special automatically once
    /// the pinned Synapse image is bumped past the upstream fix.
    ///
    /// Every other non-2xx **is** a genuine `Err`, including 404: unlike the
    /// GET twin, a 404 on this PUT does not mean "no such field". The stable v3
    /// profile route is registered unconditionally on 1.159.0
    /// (`rest/client/profile.py:100-103`), so a 404 means the mxid is unknown
    /// to this homeserver or the homeserver predates MSC4133 — both of which an
    /// operator needs to see.
    ///
    /// # Everything written here is world-readable
    ///
    /// The GET twin authenticates only when `require_auth_for_profile_requests`
    /// is set, which defaults to **False** (`config/server.py:561`), and custom
    /// fields federate via `on_profile_query`. See
    /// [`crate::did_assertion::did_profile_value`] — nothing private may ever
    /// enter this value.
    pub async fn publish_did_field(
        &self,
        localpart: &str,
        server_name: &str,
        value: &serde_json::Value,
    ) -> Result<PublishOutcome> {
        let user_id = matrix_user_id(localpart, server_name);
        // The mxid is a PATH SEGMENT here (unlike the localpart-scoped MAS
        // bodies), so it must be percent-encoded: `@` and `:` are both
        // sub-delims that a bare interpolation would leave raw.
        let url = format!(
            "{}/_matrix/client/v3/profile/{}/{}",
            self.endpoint,
            urlencoding::encode(&user_id),
            DID_PROFILE_FIELD
        );

        // MSC4133's PUT body echoes the field name as its single key. Built as
        // a Map rather than with `json!` so the key is unambiguously the
        // shared constant and can never drift into a hard-coded literal that
        // still compiles.
        let mut body = serde_json::Map::new();
        body.insert(DID_PROFILE_FIELD.to_string(), value.clone());
        let body = serde_json::Value::Object(body);

        let resp = self
            .admin_request(|http, token| http.put(&url).bearer_auth(token).json(&body))
            .await
            .context("publish_did_field: request failed")?;

        let status = resp.status;
        match classify_publish_status(status) {
            PublishStatusClass::Written => {
                debug!(%user_id, "publish_did_field: wrote the attested DID object");
                Ok(PublishOutcome::Written)
            }
            // CONFIRM BEFORE EXCUSING. A 500 is only *consistent* with #19702;
            // it does not establish it. See the "A 500 is only a HYPOTHESIS"
            // section on this method for why this probe is mandatory and why it
            // fails LOUD rather than fail-safe.
            PublishStatusClass::MaybeRowLess => {
                let body = &resp.body;
                match self.has_profile_row(localpart, server_name).await {
                    // Confirmed: the profile row really is absent. This is
                    // #19702 and nothing else.
                    Ok(false) => {
                        warn!(
                            %user_id, %body,
                            "publish_did_field: Synapse answered 500 and the profile-row probe \
                             CONFIRMED the row is absent — this account has a `users` row but no \
                             `profiles` row (element-hq/synapse#19702, unfixed in 1.159.0). The \
                             DID field's state is UNKNOWN for this account; it will be \
                             re-attempted at the user's next sign-in and resolves once the pinned \
                             Synapse image is bumped"
                        );
                        Ok(PublishOutcome::RowLessAccount)
                    }
                    // The row is there (or the probe's own fail-safe says
                    // "assume present"). Whatever made the PUT 500, it was not
                    // the missing row — surface it.
                    Ok(true) => {
                        warn!(
                            %status, %body, %user_id,
                            "publish_did_field failed with 500, but the profile row EXISTS — this \
                             is NOT element-hq/synapse#19702. Treating it as a genuine error"
                        );
                        anyhow::bail!(
                            "publish_did_field: HTTP {status} with a present profile row (not \
                             element-hq/synapse#19702 — a real Synapse-side failure){}",
                            publish_status_hint(status)
                        );
                    }
                    // The confirmation probe itself failed. That is MORE
                    // evidence of a degraded homeserver, not less, so it must
                    // never be resolved in the reassuring direction.
                    Err(e) => {
                        warn!(
                            %status, %body, %user_id, error = %e,
                            "publish_did_field failed with 500 and the profile-row probe could \
                             not confirm the cause — refusing to report it as the known \
                             element-hq/synapse#19702 condition"
                        );
                        anyhow::bail!(
                            "publish_did_field: HTTP {status}, and the profile-row probe that \
                             would distinguish element-hq/synapse#19702 from a real failure also \
                             failed ({e}){}",
                            publish_status_hint(status)
                        );
                    }
                }
            }
            PublishStatusClass::Failed => {
                let body = &resp.body;
                warn!(%status, %body, %user_id, "publish_did_field failed");
                anyhow::bail!(
                    "publish_did_field: HTTP {status}{}",
                    publish_status_hint(status)
                );
            }
        }
    }

    /// Read the DID currently published at [`DID_PROFILE_FIELD`] for one
    /// account, exact case.
    ///
    /// The read twin of [`publish_did_field`](Self::publish_did_field), and the
    /// only reader inside this crate. It backs [`crate::resolve`]'s `attested`
    /// verdict.
    ///
    /// # Return shape
    ///
    /// - `Ok(Some(did))` — the field holds a DID. Returned **verbatim**: a
    ///   `did:key` multibase payload carries meaning in its case and is not
    ///   recoverable from the (lowercased) localpart, so normalising here would
    ///   destroy the one thing this read exists to fetch ("MXID to DID is not
    ///   invertible", siwx-oidc#17).
    /// - `Ok(None)` — nothing usable is published: the field is unset (404), or
    ///   it holds JSON with no readable `did` member. Those two collapse on
    ///   purpose — every caller's next move is identical ("this account has no
    ///   published DID"), and a caller that could act on the difference would be
    ///   acting on a value a homeserver operator could have written by hand.
    /// - `Err` — the state is UNKNOWN. Never conflated with `Ok(None)`: an
    ///   unreachable or broken homeserver must not be reported as "this user has
    ///   no DID", which is a claim about the user.
    ///
    /// # A 500 is a known upstream condition, and still an error here
    ///
    /// element-hq/synapse#19702 (unfixed in 1.159.0) makes an account with a
    /// `users` row but no `profiles` row answer **500** on this route where a
    /// healthy account answers 404 — `get_profile_field` subscripts an unguarded
    /// `txn.fetchone()`. The message says so, so an operator is not left
    /// guessing, but the outcome stays `Err`: the field's state genuinely is
    /// unknown, and the reassuring reading ("absent") is the one that would put
    /// a wrong answer in front of a caller. This is the same discipline
    /// `publish_did_field` applies from the other side — there, a 500 is only
    /// *excused* after a confirming probe.
    ///
    /// # Parsing mirrors the shipped consumer, and verifies nothing
    ///
    /// The object shape (`{did, proof}`) and the pre-object bare-string shape
    /// are both accepted, exactly as `siwx-oidc-auth`'s `fetch_and_verify_did`
    /// accepts them. The `proof` is deliberately **not** checked: verification
    /// lives in `siwx-oidc-auth`, which is a **dev-dependency only** so the
    /// shipped binary links none of it (see `docs/identity-model.md`, "Verifying a
    /// published DID"). A caller that needs cryptographic assurance runs that verifier;
    /// what this returns is a discovery hint.
    ///
    /// # It reads ANONYMOUSLY, and mints a credential only if refused
    ///
    /// The request goes out with no `Authorization` header. A minted admin
    /// token is attached only on a **retry**, and only when the homeserver
    /// answered 401/403 — i.e. only on a deployment that sets
    /// `require_auth_for_profile_requests: true`.
    ///
    /// That ordering is a security property of `GET /resolve`, not a
    /// performance tweak: minting is not free, it **provisions the admin
    /// service user** when that row is missing and writes a token to Redis, so
    /// an eager mint made one anonymous public GET create a Matrix account (F4
    /// of `docs/audits/2026-09-13-post-resolve-slice-adversarial-audit.md`). Do
    /// not "simplify" this back into a single authenticated request.
    pub async fn read_did_field(
        &self,
        localpart: &str,
        server_name: &str,
    ) -> Result<Option<String>> {
        let published = self.read_did_value(localpart, server_name).await?;
        Ok(did_from_profile_field(published.as_ref()))
    }

    /// The raw value published at [`DID_PROFILE_FIELD`] for one account, unparsed and
    /// unverified: `Ok(None)` when the field is unset (404) or the response carries no such
    /// member, `Err` when its state is unknown. [`read_did_field`](Self::read_did_field) is
    /// the DID-only view of it and holds the full account of the read (anonymous first, a
    /// minted token only when the homeserver demands one, a 500 as an error, never as
    /// "absent"). The DID re-mint tool reads the whole object through this, to judge the
    /// `proof` in it.
    pub async fn read_did_value(
        &self,
        localpart: &str,
        server_name: &str,
    ) -> Result<Option<serde_json::Value>> {
        self.fetch_did_value(localpart, server_name, UnsetField::AnyNotFound)
            .await
    }

    /// [`read_did_value`](Self::read_did_value) for a caller that WRITES on "unset": a 404 is
    /// "the field is unset" only when it is Synapse's own, a JSON body whose `errcode` is
    /// `M_NOT_FOUND`. Any other 404 (a proxy's page with no JSON, `M_UNRECOGNIZED` from a
    /// homeserver that does not know the route, any other `errcode`) says nothing about the
    /// field and is an `Err`, like a 500: its state is unknown.
    ///
    /// The DID re-mint tool reads through this, because it creates a binding on `Ok(None)`.
    /// Reading a 404 of a proxy as "unset" would make it rewrite an account that has a field,
    /// on every run. `GET /resolve` (through `read_did_field`) keeps the lenient read: it only
    /// reports, and "unattested" is the safe answer to a read that found nothing.
    pub async fn read_did_value_strict(
        &self,
        localpart: &str,
        server_name: &str,
    ) -> Result<Option<serde_json::Value>> {
        self.fetch_did_value(localpart, server_name, UnsetField::SynapseNotFoundOnly)
            .await
    }

    /// The one read behind [`read_did_value`](Self::read_did_value) and
    /// [`read_did_value_strict`](Self::read_did_value_strict); `unset` is the only difference.
    async fn fetch_did_value(
        &self,
        localpart: &str,
        server_name: &str,
        unset: UnsetField,
    ) -> Result<Option<serde_json::Value>> {
        let user_id = matrix_user_id(localpart, server_name);
        // Percent-encoded path segment, for the same reason as the PUT twin:
        // `@` and `:` are sub-delims a bare interpolation would leave raw.
        let url = format!(
            "{}/_matrix/client/v3/profile/{}/{}",
            self.endpoint,
            urlencoding::encode(&user_id),
            DID_PROFILE_FIELD
        );

        // ANONYMOUS FIRST. A credential is minted only if the homeserver
        // actually asks for one.
        //
        // This route authenticates only when `require_auth_for_profile_requests`
        // is set (Synapse 1.159.0 `config/server.py:561` defaults it to False),
        // so on a stock homeserver the anonymous GET is the request that works,
        // and it is the only request this read needs.
        //
        // The order is load-bearing, not a micro-optimisation, because this is
        // the read `crate::resolve` performs and `GET /resolve` is PUBLIC and
        // UNAUTHENTICATED. `admin_bearer` is not a credential lookup: on a cold
        // cache it probes `is_localpart_available`, **provisions the admin
        // service user when that row is missing**, and writes a token into
        // Redis. Minting up front therefore made one anonymous `GET /resolve`
        // create a Matrix account and mint an admin credential — measured, and
        // filed as F4 of `docs/audits/2026-09-13-post-resolve-slice-adversarial-audit.md`
        // — on a route whose entire contract is that it reads.
        //
        // The admin path is RETRIED, not deleted: a deployment that does set
        // `require_auth_for_profile_requests: true` answers 401 here, and for
        // that deployment the minted token is the only way to read the field at
        // all. Lazy keeps both deployments working and gives the side effect to
        // only the one that cannot avoid it.
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .context("read_did_field: request failed")?;

        // 401/403 is the homeserver saying this route needs a credential, and
        // it is the ONLY condition a mint can repair. Every other status is
        // answered as it stands: a 404 is an unset field and a 500 is
        // element-hq/synapse#19702 — a token changes neither, and asking for one
        // would buy the provisioning side effect above for nothing.
        let resp = match (resp.status(), self.admin.is_some()) {
            (reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN, true) => {
                match self.admin_bearer().await {
                    Ok(token) => {
                        debug!(
                            %user_id,
                            "read_did_field: the homeserver requires authentication on the \
                             profile route; retrying once with a minted admin token"
                        );
                        self.http
                            .get(&url)
                            .bearer_auth(token)
                            .send()
                            .await
                            .context("read_did_field: authenticated retry failed")?
                    }
                    // No degradation is available here: the anonymous attempt
                    // has ALREADY been refused, so the 401/403 is carried
                    // forward and reported as the error it is. Reporting it as
                    // `Ok(None)` would turn "we could not look" into "this user
                    // has no DID", which is the one conflation this function's
                    // return shape exists to prevent.
                    Err(e) => {
                        warn!(
                            error = %e,
                            %user_id,
                            "read_did_field: the profile route demands authentication and no \
                             admin token could be minted"
                        );
                        resp
                    }
                }
            }
            _ => resp,
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            match unset {
                UnsetField::AnyNotFound => return Ok(None),
                UnsetField::SynapseNotFoundOnly => {
                    let body = resp.text().await.unwrap_or_default();
                    if is_synapse_not_found(&body) {
                        return Ok(None);
                    }
                    // The status and the errcode only: the body of a stranger's 404 is not
                    // ours to log, and no account is named.
                    let errcode = errcode_of(&body).unwrap_or_default();
                    warn!(
                        errcode = errcode.chars().take(64).collect::<String>(),
                        "read_did_field: a 404 that is not Synapse's M_NOT_FOUND; the field \
                         state is UNKNOWN, not unset"
                    );
                    anyhow::bail!(
                        "read_did_field: HTTP 404 that is not Synapse's own M_NOT_FOUND, so the \
                         field state is UNKNOWN, not unset."
                    );
                }
            }
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let header_hint = retry_after_from_header(resp.headers());
            let body = resp.text().await.unwrap_or_default();
            warn!(%status, %body, %user_id, "read_did_field: unexpected response");
            let message = format!(
                "read_did_field: HTTP {status}. (A 500 on this route can mean the account has a \
                 `users` row but no `profiles` row — element-hq/synapse#19702, unfixed in \
                 1.159.0 — so the field state is UNKNOWN, not absent.)"
            );
            // A 429 is `rc_profile` (Synapse's per-IP limit on this route when anonymous). It
            // is still an `Err` with the same text, so every caller behaves as before; the
            // typed error inside it is for the one caller that waits and retries.
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                return Err(anyhow::Error::new(ProfileRateLimited {
                    retry_after: header_hint.max(retry_after_from_body(&body)),
                })
                .context(message));
            }
            anyhow::bail!(message);
        }

        // MSC4133 echoes the field name back as the single key of the object.
        // Built from the shared constant, never a literal, so the read and the
        // write cannot drift onto different names.
        let body: serde_json::Value = resp
            .json()
            .await
            .context("read_did_field: response was not JSON")?;
        Ok(body.get(DID_PROFILE_FIELD).cloned())
    }

    /// The current state of a room: the `state` array of
    /// `GET /_synapse/admin/v1/rooms/{room_id}/state`, or `None` when Synapse does not
    /// know the room (404).
    ///
    /// Backs the guest room audit at mint (design 01 §4.3,
    /// `siwx_oidc::guest_room_audit`). The state carries the `m.room.member` events too,
    /// so "the host is joined with invite power" needs no second read. The caller checks
    /// `room_id` against the room id grammar first (04 GP-SEC-07); here it is sent as one
    /// percent-encoded path segment.
    ///
    /// A normal user steers this admin read, and room state names people, so the log
    /// carries the status and the duration only, never a body, and neither does the
    /// error.
    pub async fn room_state(&self, room_id: &str) -> Result<Option<Vec<serde_json::Value>>> {
        let url = format!(
            "{}/_synapse/admin/v1/rooms/{}/state",
            self.endpoint,
            urlencoding::encode(room_id)
        );
        let started = std::time::Instant::now();
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .context("room_state: request failed")?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let status = resp.status;
        if status == reqwest::StatusCode::NOT_FOUND {
            debug!(%status, elapsed_ms, "room_state: room unknown");
            return Ok(None);
        }
        if !status.is_success() {
            warn!(%status, elapsed_ms, "room_state failed");
            anyhow::bail!("room_state: HTTP {status}{}", admin_status_hint(status));
        }
        debug!(%status, elapsed_ms, "room_state read");

        #[derive(Deserialize)]
        struct StateResponse {
            state: Vec<serde_json::Value>,
        }
        // `serde_json`'s error names a position, never the content.
        let body: StateResponse =
            serde_json::from_str(&resp.body).context("room_state: invalid JSON")?;
        Ok(Some(body.state))
    }

    /// What Synapse says about one room (`GET /_synapse/admin/v1/rooms/{id}`), or `None`
    /// for Synapse's own 404. Any other 404 (a proxy, a wrong path) says nothing about
    /// the room and is an error. Logs as [`room_state`](Self::room_state) does.
    ///
    /// Its member counts are statistics that Synapse fills in the background; who is in
    /// the room now says [`room_joined_count`](Self::room_joined_count).
    pub async fn room_details(&self, room_id: &str) -> Result<Option<serde_json::Value>> {
        let Some(body) = self.room_read(room_id, "", "room_details").await? else {
            return Ok(None);
        };
        serde_json::from_str(&body)
            .map(Some)
            .context("room_details: invalid JSON")
    }

    /// How many are joined to a room now (`GET /_synapse/admin/v1/rooms/{id}/members`),
    /// or `None` for Synapse's own 404.
    pub async fn room_joined_count(&self, room_id: &str) -> Result<Option<u64>> {
        #[derive(Deserialize)]
        struct Members {
            members: Vec<serde::de::IgnoredAny>,
            total: u64,
        }
        let Some(body) = self
            .room_read(room_id, "/members", "room_joined_count")
            .await?
        else {
            return Ok(None);
        };
        // `serde_json`'s error names a position, never the content.
        let m: Members = serde_json::from_str(&body).context("room_joined_count: invalid JSON")?;
        if m.members.len() as u64 != m.total {
            anyhow::bail!("room_joined_count: the list and its total differ");
        }
        Ok(Some(m.total))
    }

    /// One admin read of a room: the body, or `None` for Synapse's own 404.
    async fn room_read(
        &self,
        room_id: &str,
        path: &str,
        what: &'static str,
    ) -> Result<Option<String>> {
        let url = format!(
            "{}/_synapse/admin/v1/rooms/{}{path}",
            self.endpoint,
            urlencoding::encode(room_id)
        );
        let started = std::time::Instant::now();
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .map_err(without_url)
            .with_context(|| format!("{what}: request failed"))?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let status = resp.status;
        if status == reqwest::StatusCode::NOT_FOUND && is_synapse_not_found(&resp.body) {
            debug!(%status, elapsed_ms, "{what}: room unknown");
            return Ok(None);
        }
        if !status.is_success() {
            warn!(%status, elapsed_ms, "{what} failed");
            anyhow::bail!("{what}: HTTP {status}{}", admin_status_hint(status));
        }
        debug!(%status, elapsed_ms, "{what} read");
        Ok(Some(resp.body))
    }

    /// Ask Synapse to start a delete task for a room
    /// (`DELETE /_synapse/admin/v2/rooms/{id}`), and return its `delete_id`. The room is
    /// never blocked and `force_purge` is never sent. It takes an [`ErasableRoom`], so
    /// only a judged room or a job whose leave was asked for can get here.
    ///
    /// It never starts two tasks: [`admin_request`](Self::admin_request) sends a second
    /// request only where the token was refused (401, 403, and the 500 of an unknown
    /// administrator), all before Synapse starts a task. A timeout, another 500, a 502
    /// or a 429 is one request and an error.
    pub async fn start_room_delete(&self, room: &ErasableRoom, kind: DeleteKind) -> Result<String> {
        let url = format!(
            "{}/_synapse/admin/v2/rooms/{}",
            self.endpoint,
            urlencoding::encode(room.room_id())
        );
        let body = json!({"block": false, "purge": kind == DeleteKind::Purge});
        let started = std::time::Instant::now();
        let resp = self
            .admin_request(|http, token| http.delete(&url).bearer_auth(token).json(&body))
            .await
            .map_err(without_url)
            .context("start_room_delete: request failed")?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let status = resp.status;
        if !status.is_success() {
            warn!(%status, elapsed_ms, "start_room_delete failed");
            anyhow::bail!(
                "start_room_delete: HTTP {status}{}",
                admin_status_hint(status)
            );
        }
        debug!(%status, elapsed_ms, "start_room_delete accepted");

        #[derive(Deserialize)]
        struct Accepted {
            delete_id: String,
        }
        let accepted: Accepted =
            serde_json::from_str(&resp.body).context("start_room_delete: invalid JSON")?;
        Ok(accepted.delete_id)
    }

    /// The delete tasks Synapse still knows for a room
    /// (`GET /_synapse/admin/v2/rooms/{id}/delete_status`). Synapse's own 404 means there
    /// is none; any other 404 is an error.
    pub async fn room_delete_tasks(&self, room_id: &str) -> Result<Vec<DeleteTask>> {
        let url = format!(
            "{}/_synapse/admin/v2/rooms/{}/delete_status",
            self.endpoint,
            urlencoding::encode(room_id)
        );
        let started = std::time::Instant::now();
        let resp = self
            .admin_request(|http, token| http.get(&url).bearer_auth(token))
            .await
            .map_err(without_url)
            .context("room_delete_tasks: request failed")?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let status = resp.status;
        if status == reqwest::StatusCode::NOT_FOUND && is_synapse_not_found(&resp.body) {
            debug!(%status, elapsed_ms, "room_delete_tasks: no task");
            return Ok(Vec::new());
        }
        if !status.is_success() {
            warn!(%status, elapsed_ms, "room_delete_tasks failed");
            anyhow::bail!(
                "room_delete_tasks: HTTP {status}{}",
                admin_status_hint(status)
            );
        }
        debug!(%status, elapsed_ms, "room_delete_tasks read");

        #[derive(Deserialize)]
        struct Tasks {
            results: Vec<Entry>,
        }
        #[derive(Deserialize)]
        struct Entry {
            delete_id: String,
            status: String,
            shutdown_room: Option<Shutdown>,
        }
        #[derive(Deserialize)]
        struct Shutdown {
            #[serde(default)]
            failed_to_kick_users: Vec<serde::de::IgnoredAny>,
        }
        // `serde_json`'s error names a position, never the content.
        let tasks: Tasks =
            serde_json::from_str(&resp.body).context("room_delete_tasks: invalid JSON")?;
        Ok(tasks
            .results
            .into_iter()
            .map(|e| DeleteTask {
                delete_id: e.delete_id,
                status: match e.status.as_str() {
                    "scheduled" => DeleteStatus::Scheduled,
                    "active" => DeleteStatus::Active,
                    "complete" => DeleteStatus::Complete,
                    "failed" => DeleteStatus::Failed,
                    "cancelled" => DeleteStatus::Cancelled,
                    _ => DeleteStatus::Other,
                },
                failed_to_kick_users: e.shutdown_room.map_or(0, |s| s.failed_to_kick_users.len()),
            })
            .collect())
    }
}

/// A transport error without its URL: the URL of a room call names the room.
fn without_url(e: anyhow::Error) -> anyhow::Error {
    match e.downcast::<reqwest::Error>() {
        Ok(e) => e.without_url().into(),
        Err(e) => e,
    }
}

/// What a 404 on the profile-field read means to the caller (see
/// [`SynapseClient::read_did_value_strict`]).
#[derive(Clone, Copy)]
enum UnsetField {
    /// Any 404 is "the field is unset": the read `GET /resolve` has always made.
    AnyNotFound,
    /// Only Synapse's own `M_NOT_FOUND` is "unset"; any other 404 is an unknown state.
    SynapseNotFoundOnly,
}

/// The `errcode` of a JSON error body, when it has one as a string.
fn errcode_of(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("errcode")?
        .as_str()
        .map(str::to_string)
}

/// Whether a 404 body is Synapse's own "not found": JSON with `errcode` exactly
/// `M_NOT_FOUND`. A body that is not JSON, has no string `errcode`, or has another one
/// (`M_UNRECOGNIZED` for a route the homeserver does not know) is not.
fn is_synapse_not_found(body: &str) -> bool {
    errcode_of(body).as_deref() == Some("M_NOT_FOUND")
}

/// Extract the published DID from the value of the [`DID_PROFILE_FIELD`] member
/// of a profile-field response, if it carries one.
///
/// Split out from [`SynapseClient::read_did_field`] so the shape-handling can be
/// exercised against literal JSON — the interesting cases (a hand-written bare
/// string, an object with no `did`, an explicit `null`) are all cheap to write
/// down and expensive to provoke through a mock homeserver.
///
/// Accepts exactly what the shipped consumer accepts:
///
/// - an **object** with a `did` string member — the shape
///   [`crate::did_assertion::did_profile_value`] writes;
/// - a bare **string** — the pre-object legacy shape, which is also what a user
///   could write by hand on a homeserver where the MSC4133 denylist is not
///   deployed. It carries no proof by construction, and it is returned here for
///   the same reason the consumer accepts it: this function reports what is
///   published, and the caller decides what that is worth.
///
/// Everything else — absent, `null`, a number, an object without a readable
/// `did` — is `None`: nothing usable is published.
fn did_from_profile_field(value: Option<&serde_json::Value>) -> Option<String> {
    match value? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => map
            .get("did")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
    // Exact case throughout: no `to_lowercase`, deliberately. See
    // `read_did_field`.
    .filter(|did| !did.is_empty())
}

/// What [`SynapseClient::localpart_status`] learned about one localpart.
///
/// Three variants because `RegistrationHandler.check_username` gives three
/// answers, and the middle one is not the interesting distinction: "an account
/// already holds this" and "Synapse will not allow an account here" are
/// opposite facts that both arrive as `400`. The pre-2026-09-12 client mapped
/// every 4xx to `Ok(false)` = taken, so a localpart Synapse had *refused* was
/// reported to callers as an account that exists. Live on dev, a 287-char
/// `did:peer:2` produced the legacy localpart `did-peer-2.ez6lsp…`, whose mxid
/// exceeds Synapse's 255-char `MAX_USERID_LENGTH`; `M_INVALID_USERNAME` came
/// back and the identity read as pre-existing.
///
/// There is a FOURTH outcome, and it is deliberately not a variant here:
/// *indeterminate*. A 4xx carrying an errcode this client cannot act on is an
/// `Err` from [`SynapseClient::localpart_status`], not a `LocalpartStatus`,
/// because every variant of this enum is a claim about the localpart and such a
/// response supports none of them (2026-09-13; see that method's doc).
///
/// Not `Copy` (unlike [`PublishOutcome`]) only because the diagnosis
/// `Unusable` carries is a pair of owned strings; the intent is the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalpartStatus {
    /// `200` — free to register.
    Available,
    /// `400 M_USER_IN_USE` — an account already holds it.
    InUse,
    /// Synapse refuses this localpart outright: `M_INVALID_USERNAME` or
    /// `M_EXCLUSIVE`, and **nothing else**. This is NOT "taken": no account we
    /// could provision can exist under it, so a caller deciding whether an
    /// identity is pre-existing must NOT read this as evidence that it is —
    /// and [`crate::localpart::resolve_identity`] relies on exactly that when
    /// it falls through to the modern localpart.
    ///
    /// **The two-errcode allowlist is what makes that fall-through safe.** A
    /// 4xx that merely *failed* — a proxy `404`, a `429`, an unparseable body,
    /// an errcode this client has never heard of — is an `Err` from
    /// [`SynapseClient::localpart_status`], never this variant. Widening the
    /// allowlist re-opens the 2026-09-13 severing bug; see that method's doc.
    Unusable {
        /// The `errcode` Synapse returned. Always one of the two allowlisted
        /// refusals — never [`NO_ERRCODE`], which since 2026-09-13 only ever
        /// reaches an error message.
        errcode: String,
        /// Synapse's human-readable `error`, or the raw body when there was no
        /// `error` member. Diagnostic only: Synapse's message strings are under
        /// no stability contract, so never branch on this — branch on
        /// `errcode`, as [`profile_404_means_row_absent`] does.
        message: String,
    },
}

/// Stand-in `errcode` for a 4xx whose body carried none, or was not JSON.
///
/// A sentinel rather than an empty string so an error message reads
/// `` errcode `<no errcode>` `` instead of `` errcode `` `` , and so a grep for
/// the literal finds every place this case is handled.
///
/// It reaches only the INDETERMINATE error of [`SynapseClient::localpart_status`]
/// — never a [`LocalpartStatus`], because a body we cannot read is not a verdict
/// (2026-09-13; it used to become an `Unusable`).
pub const NO_ERRCODE: &str = "<no errcode>";

/// Longest raw body kept as the `message` of an [`LocalpartStatus::Unusable`]
/// whose response had no `error` member. Enough to recognise an HTML error page
/// from a misrouted proxy, short enough not to paste one into a log line.
const MAX_RAW_REFUSAL_MESSAGE: usize = 200;

/// Read the `errcode` and human-readable diagnosis out of a 4xx body, whatever
/// shape it is in.
///
/// Split out from [`classify_localpart_refusal`] because the INDETERMINATE path
/// needs the same two strings the classifier does: an error that cannot name
/// the errcode it refused to act on is an error nobody can diagnose.
/// [`NO_ERRCODE`] stands in when the body has no `errcode` member, or is not
/// JSON at all; the raw body (truncated) stands in for a missing `error`.
fn refusal_diagnosis(body: &str) -> (String, String) {
    let parsed = serde_json::from_str::<serde_json::Value>(body).unwrap_or(serde_json::Value::Null);
    let errcode = parsed
        .get("errcode")
        .and_then(|v| v.as_str())
        .unwrap_or(NO_ERRCODE)
        .to_string();

    let message = match parsed.get("error").and_then(|v| v.as_str()) {
        Some(error) => error.to_string(),
        None => {
            let raw = body.trim();
            match raw.char_indices().nth(MAX_RAW_REFUSAL_MESSAGE) {
                Some((cut, _)) => format!("{}…", &raw[..cut]),
                None => raw.to_string(),
            }
        }
    };

    (errcode, message)
}

/// Decide which refusal a non-auth 4xx from
/// `GET /_synapse/mas/is_localpart_available` actually is — or `None` when it
/// is not a refusal this client can act on.
///
/// Pure and separate from the request for the same reason
/// [`profile_404_means_row_absent`] and [`classify_publish_status`] are: the
/// interesting decision is a classification of a response body, and it must be
/// testable without a live homeserver.
///
/// `errcode` is the only signal, exactly as in
/// [`profile_404_means_row_absent`], and it is an **allowlist in both
/// directions**:
///
/// | `errcode` | Answer | What Synapse actually told us |
/// |---|---|---|
/// | `M_USER_IN_USE` | `Some(`[`LocalpartStatus::InUse`]`)` | an account already holds this name |
/// | `M_INVALID_USERNAME` | `Some(`[`LocalpartStatus::Unusable`]`)` | it will not allow this name (charset, length, guest-numeric, …) |
/// | `M_EXCLUSIVE` | `Some(`[`LocalpartStatus::Unusable`]`)` | the name is in an appservice-reserved namespace |
/// | anything else, absent, or unparseable | `None` | **nothing** |
///
/// `None` means *indeterminate*, and the caller turns it into an `Err` —
/// deliberately NOT into `Unusable`. Before 2026-09-13 everything but
/// `M_USER_IN_USE` fell to `Unusable` on the argument that "not an account" is
/// the cheap mistake; but [`crate::localpart::resolve_identity`] treats
/// `Unusable` as proof that no account can exist and abandons the legacy
/// localpart on it, so a proxy `404`, a `429` or a truncated body was enough to
/// sever a grandfathered user onto a brand-new account and publish a second
/// signed DID assertion under it (2026-09-10 audit, **D4**). A body we cannot
/// read is not evidence of anything, and this function now says so.
fn classify_localpart_refusal(body: &str) -> Option<LocalpartStatus> {
    let (errcode, message) = refusal_diagnosis(body);

    match errcode.as_str() {
        "M_USER_IN_USE" => Some(LocalpartStatus::InUse),
        // The ONLY two errcodes that prove Synapse will not allow an account
        // under this name. Adding a third is a change to the safety of
        // `resolve_identity`'s fall-through, not a widening of a lookup table.
        "M_INVALID_USERNAME" | "M_EXCLUSIVE" => {
            Some(LocalpartStatus::Unusable { errcode, message })
        }
        _ => None,
    }
}

/// What a [`SynapseClient::publish_did_field`] call actually achieved.
///
/// A bare `Ok(())` would collapse "the DID is now published" into the same
/// answer as "Synapse crashed on a row-less account and we have no idea what
/// the field holds". Both are non-failures the caller must not abort on, and
/// they are not the same fact — the live test asserts a readback after the
/// first and cannot after the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Synapse accepted the write (2xx). The field now holds the value sent.
    Written,
    /// Synapse answered 500 **and a follow-up profile-row probe confirmed** the
    /// target account has a `users` row but no `profiles` row —
    /// element-hq/synapse#19702, still unfixed in 1.159.0. **The field's state
    /// is unknown**, not absent: the request never reached the storage layer,
    /// and the same bug makes the field-scoped GET twin 500 as well (the
    /// whole-profile GET that [`SynapseClient::has_profile_row`] uses is the
    /// one route that still answers usefully — a 404 with `errcode:
    /// M_UNKNOWN`).
    ///
    /// A bare 500 is NOT enough to produce this variant, and must never again
    /// be: Twisted's generic 500 body is identical for an exhausted DB pool.
    /// See the "A 500 is only a HYPOTHESIS" section on
    /// [`SynapseClient::publish_did_field`].
    RowLessAccount,
}

/// Synapse answered the profile-field read with 429 (`rc_profile`), and how long it asked the
/// caller to wait.
///
/// [`SynapseClient::read_did_value`] (and so `read_did_field`) returns it INSIDE the `Err` it
/// always returned for a 429: the error text is unchanged, and a caller that wants to wait and
/// retry finds this with `err.downcast_ref::<ProfileRateLimited>()`. A caller that does not
/// look sees the error it saw before. The live service never retries (a request must not
/// sleep); the `remint-did-assertions` tool does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileRateLimited {
    /// The server's hint: the body's `retry_after_ms` or the `Retry-After` header (seconds),
    /// the larger when both are there. `None` when it gave neither, or neither was readable.
    pub retry_after: Option<std::time::Duration>,
}

impl std::fmt::Display for ProfileRateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the profile read was rate limited (HTTP 429)")
    }
}

impl std::error::Error for ProfileRateLimited {}

/// The `Retry-After` header of a 429, when it is a whole number of seconds. The HTTP-date form
/// is not read (Synapse sends seconds).
fn retry_after_from_header(headers: &reqwest::header::HeaderMap) -> Option<std::time::Duration> {
    let seconds: u64 = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(std::time::Duration::from_secs(seconds))
}

/// The `retry_after_ms` of a 429's JSON body (`M_LIMIT_EXCEEDED`), when it is a whole number.
fn retry_after_from_body(body: &str) -> Option<std::time::Duration> {
    let millis = serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("retry_after_ms")?
        .as_u64()?;
    Some(std::time::Duration::from_millis(millis))
}

/// What a `PUT …/profile/{mxid}/{field}` status can be concluded from the
/// STATUS CODE ALONE.
///
/// Note the middle variant is `MaybeRowLess`, not `RowLessAccount`: a status
/// code cannot decide that question, and pretending it can was the defect this
/// type exists to make unrepresentable. See
/// [`SynapseClient::publish_did_field`]'s "confirm before excusing a 500"
/// section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublishStatusClass {
    /// 2xx — the field now holds the value sent.
    Written,
    /// Exactly 500 — CONSISTENT with element-hq/synapse#19702 and with nothing
    /// else observable at this layer. Requires confirmation before it may be
    /// reported as [`PublishOutcome::RowLessAccount`].
    MaybeRowLess,
    /// Any other non-2xx — an unambiguous, genuine error.
    Failed,
}

/// Map a `PUT …/profile/{mxid}/{field}` status to what the status alone proves.
///
/// Pure and separate from the request for the same reason
/// [`profile_404_means_row_absent`] is: the interesting decision here is a
/// three-way classification of a status code, and it must be testable without
/// a live homeserver, a Redis instance to mint a token into, or an HTTP mock.
/// The full-path tests below exercise it through a real request as well; this
/// function is what keeps that coverage non-vacuous when they skip.
fn classify_publish_status(status: reqwest::StatusCode) -> PublishStatusClass {
    if status.is_success() {
        return PublishStatusClass::Written;
    }
    // Deliberately exactly 500, not `is_server_error()`. #19702 surfaces as an
    // uncaught `TypeError` → Twisted's generic 500. A 502/503/504 is a proxy or
    // a homeserver that is down, which is a genuine failure an operator must
    // see, and swallowing those as "known condition" would hide a total outage
    // of the publication path behind a `warn!`.
    //
    // KEEP THIS HALF. The 2026-09-10 audit finding (D1) was about what happens
    // AFTER this returns `MaybeRowLess`, not about which statuses reach it; the
    // "exactly 500, never `is_server_error()`" property is correct and was
    // re-affirmed, not relaxed.
    if status == reqwest::StatusCode::INTERNAL_SERVER_ERROR {
        return PublishStatusClass::MaybeRowLess;
    }
    PublishStatusClass::Failed
}

/// A human hint appended to a failed profile-field write.
///
/// Split from [`admin_status_hint`] because this route has a second confusable
/// failure the admin API does not: a 404 that an operator will read as "the
/// field does not exist yet" when it actually means the *user* does not exist,
/// or that this homeserver has no MSC4133 profile route at all.
fn publish_status_hint(status: reqwest::StatusCode) -> &'static str {
    match status {
        reqwest::StatusCode::NOT_FOUND => {
            " — the stable v3 profile route is registered unconditionally on Synapse 1.159.0, so \
             a 404 means this homeserver has never heard of that user (or predates MSC4133), NOT \
             that the field is merely unset"
        }
        _ => admin_status_hint(status),
    }
}

/// A human hint for a failed `/_synapse/mas/*` call.
///
/// The MAS surface rejects a bad credential with **403** ("This endpoint must
/// only be called by MAS"), not 401, and a 404 there means Synapse has never
/// heard of the localpart — two failures that look nothing alike but are easy
/// to confuse in a log.
fn mas_status_hint(status: reqwest::StatusCode) -> &'static str {
    match status {
        reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::UNAUTHORIZED => {
            " — Synapse rejected the MAS shared secret (it must equal \
             matrix_authentication_service.secret in homeserver.yaml)"
        }
        reqwest::StatusCode::NOT_FOUND => " — no such user on this homeserver",
        _ => "",
    }
}

/// Build the JSON body for `POST /_synapse/mas/delete_user`.
///
/// `erase` is the GDPR selector (see [`SynapseClient::deactivate_user`]).
/// Factored out so the parameter mapping can be unit-tested without a live
/// homeserver — this is the seam that pins "deactivate" and "erase" to the one
/// endpoint that now serves both.
fn deactivate_body(localpart: &str, erase: bool) -> serde_json::Value {
    json!({ "localpart": localpart, "erase": erase })
}

/// Build the JSON body for `POST /_synapse/mas/reactivate_user`. Factored out
/// so the body shape can be unit-tested.
fn reactivate_body(localpart: &str) -> serde_json::Value {
    json!({ "localpart": localpart })
}

/// Discriminate a 404 response body from `GET /_matrix/client/v3/profile/{mxid}`,
/// distinguishing a truly ABSENT profile row from a row that exists but is
/// empty (both `displayname` and `avatar_url` null — Synapse 1.154.0 also 404s
/// that case). See the table on [`SynapseClient::has_profile_row`] for the
/// live-measured shapes this decodes.
///
/// `errcode` is the primary (and only) signal: `"M_UNKNOWN"` means absent,
/// anything else (including `"M_NOT_FOUND"`, a missing `errcode`, or a body
/// that isn't valid JSON) means "not confirmed absent". The `error` message
/// text is deliberately NOT part of the gate — it is an informal, measured
/// signal only, since Synapse's human-readable strings are not covered by any
/// stability contract and may drift across versions; an `M_UNKNOWN` body with
/// unexpected `error` text still returns `true` here (errcode is primary).
///
/// FAIL-SAFE: any unrecognized shape returns `false` (present — do not heal).
/// Healing (re-running `provision_user`) is the destructive direction: it can
/// clobber a real, empty profile if this is wrong, whereas wrongly skipping a
/// heal only leaves an already-loud (`error!`-logged) half-provisioned account
/// unhealed for one more login.
fn profile_404_means_row_absent(body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    value.get("errcode").and_then(|v| v.as_str()) == Some("M_UNKNOWN")
}

#[cfg(test)]
mod tests {
    use super::*;
    use siwx_oidc::db::tokens::ADMIN_TOKEN_PREFIX;

    /// SS4 audit #4: a refused `delete_device` is logged with fingerprints and Synapse's
    /// `errcode` only: never the MXID, the device id or the answer's text.
    #[tokio::test]
    async fn a_failed_delete_device_logs_no_mxid_device_id_or_body() {
        use axum::{http::StatusCode, routing::post, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/_synapse/mas/delete_device",
            post(|| async {
                (
                    StatusCode::NOT_FOUND,
                    r#"{"errcode":"M_NOT_FOUND","error":"Device DEVICE_A of @alice:example.org not found"}"#,
                )
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        let client = SynapseClient::new(&format!("http://{addr}"), "shared-secret");

        let logs = siwx_oidc::test_support::LogCapture::start();
        let outcome = client
            .delete_device_status("alice", "DEVICE_A", "example.org")
            .await;
        let out = logs.output();
        server.abort();

        assert!(matches!(outcome, DeviceDelete::NotFound), "{outcome:?}");
        assert!(out.contains("delete_device failed"), "{out}");
        assert!(out.contains("M_NOT_FOUND"), "the errcode is kept: {out}");
        assert!(
            out.contains(&siwx_oidc::redact::fingerprint("DEVICE_A")),
            "the device fingerprint is logged: {out}"
        );
        for clear in ["alice", "DEVICE_A", "not found"] {
            assert!(!out.contains(clear), "{clear:?} logged in clear: {out}");
        }
    }

    #[test]
    fn new_strips_trailing_slash() {
        let client = SynapseClient::new("http://localhost:8008/", "secret");
        assert_eq!(client.endpoint, "http://localhost:8008");
    }

    #[test]
    fn new_preserves_clean_url() {
        let client = SynapseClient::new("https://synapse.example.com", "s3cr3t");
        assert_eq!(client.endpoint, "https://synapse.example.com");
        assert_eq!(client.shared_secret, "s3cr3t");
    }

    #[test]
    fn matrix_user_id_builds_mxid() {
        assert_eq!(
            matrix_user_id("did-pkh-eip155-1-0xabc", "matrix.inblock.io"),
            "@did-pkh-eip155-1-0xabc:matrix.inblock.io"
        );
    }

    #[test]
    fn mxid_url_encoding_escapes_at_and_colon() {
        // The mxid must be percent-encoded for the admin-API path segment.
        let encoded = urlencoding::encode(&matrix_user_id("alice", "example.com")).into_owned();
        assert_eq!(encoded, "%40alice%3Aexample.com");
        assert!(!encoded.contains('@'));
        assert!(!encoded.contains(':'));
    }

    // -- admin_retry_warranted ------------------------------------------------
    //
    // This predicate decides whether siwx-oidc re-mints its admin credential and
    // tries again. It exists because the failure that a re-mint actually repairs
    // -- the admin service user's row having vanished -- is reported by Synapse
    // 1.159 as `AuthError(500, "User not found")`, NOT as a 401. The previous
    // guard tested `status != 401 && status != 403`, so the self-heal its own
    // doc comment advertised could never fire in production.
    //
    // Both directions matter, so both are pinned: the narrow 500 must retry, and
    // the sibling 500 must not.

    fn code(n: u16) -> reqwest::StatusCode {
        reqwest::StatusCode::from_u16(n).unwrap()
    }

    #[test]
    fn stale_token_statuses_warrant_a_remint() {
        assert!(admin_retry_warranted(code(401), ""));
        assert!(admin_retry_warranted(code(403), ""));
    }

    #[test]
    fn missing_service_user_500_warrants_a_remint() {
        // The whole point of the fix: `admin_bearer` re-provisions the service
        // user before minting, so this IS self-healable -- but only if a 500
        // carrying this text is allowed to reach the retry.
        let body = r#"{"errcode":"M_UNKNOWN","error":"User not found"}"#;
        assert!(admin_retry_warranted(code(500), body));
    }

    #[test]
    fn invalid_device_id_500_must_not_retry() {
        // Our own bug (an empty `device_id` rendered as "" instead of null).
        // Retrying reproduces it exactly and doubles the load, so this 500 is
        // deliberately excluded even though it shares the status code above.
        let body = r#"{"errcode":"M_UNKNOWN","error":"Invalid device ID in introspection result"}"#;
        assert!(!admin_retry_warranted(code(500), body));
    }

    #[test]
    fn unrelated_500_must_not_retry() {
        assert!(!admin_retry_warranted(code(500), "database is on fire"));
        assert!(!admin_retry_warranted(code(500), ""));
    }

    #[test]
    fn success_and_other_failures_do_not_retry() {
        // A 404 body could mention "User not found" without being the auth case;
        // the status is what confines the text match to the 500 branch.
        assert!(!admin_retry_warranted(code(200), "User not found"));
        assert!(!admin_retry_warranted(code(404), "User not found"));
        assert!(!admin_retry_warranted(code(502), "User not found"));
    }

    #[test]
    fn deactivate_body_reflects_erase_flag() {
        // `POST /_synapse/mas/delete_user` takes `{localpart, erase}`. The body
        // builder is the testable seam for the erase parameter, and this is the
        // ONE place the reversible/irreversible distinction is expressed:
        // erase=false is a plain deactivation (restorable by reactivate_user),
        // erase=true additionally GDPR-erases. Synapse routes both through the
        // same `deactivate_account(user_id, erase_data=erase)` handler, so the
        // flag is the whole difference.
        assert_eq!(
            deactivate_body("alice", false),
            json!({ "localpart": "alice", "erase": false })
        );
        assert_eq!(
            deactivate_body("alice", true),
            json!({ "localpart": "alice", "erase": true })
        );
    }

    #[test]
    fn deactivate_body_erase_is_a_real_json_bool() {
        // The MAS request model declares `erase: StrictBool` — pydantic strict,
        // so it accepts neither "true" nor 1, and it has NO default, meaning an
        // absent field is a validation error rather than a silent `false`.
        // Serialising it as a string or number would break account_deactivate
        // and account_erase together.
        for erase in [false, true] {
            let body = deactivate_body("alice", erase);
            assert!(
                body["erase"].is_boolean(),
                "erase must serialise as a JSON boolean, got {}",
                body["erase"]
            );
            assert!(body.get("erase").is_some(), "erase must always be present");
        }
    }

    #[test]
    fn mas_bodies_carry_a_bare_localpart_not_an_mxid() {
        // The MAS API is localpart-scoped: routes are literal path segments and
        // identifiers travel in the body. Sending an mxid here would 404 with
        // "no such user". This is the specific mistake the port had to avoid,
        // because the admin API it replaced took a percent-encoded mxid.
        for body in [deactivate_body("alice", false), reactivate_body("alice")] {
            let lp = body["localpart"].as_str().unwrap();
            assert_eq!(lp, "alice");
            assert!(!lp.contains('@'), "must not be an mxid: {lp}");
            assert!(!lp.contains(':'), "must not be an mxid: {lp}");
            assert!(!lp.contains('%'), "must not be percent-encoded: {lp}");
        }
    }

    #[test]
    fn reactivate_body_carries_only_the_localpart() {
        // `POST /_synapse/mas/reactivate_user` takes `{localpart}` and nothing
        // else. In particular there is no `password` key to omit — the old
        // concern that self-service reactivation demands a local password
        // cannot arise on this wire format at all.
        let body = reactivate_body("alice");
        assert_eq!(body, json!({ "localpart": "alice" }));
        assert!(body.get("password").is_none());
    }

    // -- profile_404_means_row_absent (2026-08-02 discriminator fix) --------
    //
    // Live-measured on Synapse 1.154.0. errcode is the primary (only) gate;
    // the error text is documented but not load-bearing.

    #[test]
    fn profile_404_m_unknown_no_row_found_is_absent() {
        // Truly missing row (never provisioned, or purged by account_erase).
        let body = r#"{"errcode":"M_UNKNOWN","error":"No row found"}"#;
        assert!(profile_404_means_row_absent(body));
    }

    #[test]
    fn profile_404_m_not_found_profile_was_not_found_is_present() {
        // Row exists but is empty (displayname AND avatar_url both null) —
        // Synapse 1.154.0 also 404s this shape. Must NOT be read as absent,
        // or the heal clobbers a deliberately-cleared displayname (observed
        // live before this fix).
        let body = r#"{"errcode":"M_NOT_FOUND","error":"Profile was not found"}"#;
        assert!(!profile_404_means_row_absent(body));
    }

    #[test]
    fn profile_404_empty_body_is_present_fail_safe() {
        assert!(!profile_404_means_row_absent(""));
    }

    #[test]
    fn profile_404_garbage_json_is_present_fail_safe() {
        assert!(!profile_404_means_row_absent("not json at all {{{"));
    }

    #[test]
    fn profile_404_m_unknown_unexpected_error_text_is_still_absent() {
        // errcode is the primary (and only) signal — the human-readable
        // `error` string is not part of any stability contract and may
        // drift across Synapse versions, so it must not gate the decision.
        let body = r#"{"errcode":"M_UNKNOWN","error":"some future wording Synapse might use"}"#;
        assert!(profile_404_means_row_absent(body));
    }

    #[test]
    fn profile_404_missing_errcode_is_present_fail_safe() {
        let body = r#"{"error":"something went wrong"}"#;
        assert!(!profile_404_means_row_absent(body));
    }

    #[test]
    fn admin_mint_is_opt_in() {
        // A bare client can call /_synapse/mas/* but must NOT silently pretend
        // it can reach the admin API. Unit tests and standalone deployments
        // build clients this way.
        let client = SynapseClient::new("http://localhost:8008", "secret");
        assert!(client.admin.is_none());
    }

    #[tokio::test]
    async fn admin_scoped_call_without_a_mint_fails_closed_with_a_clear_error() {
        // The failure mode that matters: with no token store configured, an
        // admin-scoped call must refuse locally with an actionable message,
        // NOT fall back to presenting the shared secret (which Synapse 1.157+
        // answers with a bare 401 that reads like a broken deployment).
        let client = SynapseClient::new("http://127.0.0.1:1", "secret");
        let err = client.admin_bearer().await.unwrap_err().to_string();
        assert!(
            err.contains("without a token store"),
            "error must name the missing precondition, got: {err}"
        );
    }

    /// The DID re-mint tool counts the deactivated accounts it skips, so its list includes
    /// them, and it signs locked accounts like any other, so the list asks for those too
    /// (Synapse's `UsersRestServletV2.on_GET` reads `locked` with default false, which leaves
    /// them out). Guests stay out (`guests=true` is rejected with MAS delegation), and the
    /// token is encoded.
    #[test]
    fn the_all_users_list_includes_deactivated_and_locked_accounts_and_no_guests() {
        assert_eq!(
            admin_all_users_url("https://hs.example.org", None),
            "https://hs.example.org/_synapse/admin/v2/users?limit=100&guests=false&deactivated=true&locked=true"
        );
        assert_eq!(
            admin_all_users_url("https://hs.example.org", Some("a b")),
            "https://hs.example.org/_synapse/admin/v2/users?limit=100&guests=false&deactivated=true&locked=true&from=a%20b"
        );
    }

    /// Synapse's user list writes the flag as `0`/`1`; a bool is read too, and a row without
    /// it is active.
    #[test]
    fn a_user_row_reads_the_deactivated_flag_as_zero_one_or_bool_and_defaults_to_active() {
        let flag = |row: serde_json::Value| {
            serde_json::from_value::<AdminUserRow>(row)
                .map(|r| r.deactivated)
                .ok()
        };
        assert_eq!(flag(json!({"name": "@a:hs", "deactivated": 1})), Some(true));
        assert_eq!(
            flag(json!({"name": "@a:hs", "deactivated": 0})),
            Some(false)
        );
        assert_eq!(
            flag(json!({"name": "@a:hs", "deactivated": true})),
            Some(true)
        );
        assert_eq!(
            flag(json!({"name": "@a:hs", "deactivated": null})),
            Some(false)
        );
        assert_eq!(flag(json!({"name": "@a:hs"})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "deactivated": "yes"})), None);
    }

    /// The `locked` flag feeds a count only: `0`/`1` and a bool are read, and a missing,
    /// null or odd value is unlocked and never fails the row.
    #[test]
    fn a_user_row_reads_the_locked_flag_and_never_fails_on_it() {
        let flag = |row: serde_json::Value| {
            serde_json::from_value::<AdminUserRow>(row)
                .map(|r| r.locked)
                .ok()
        };
        assert_eq!(flag(json!({"name": "@a:hs", "locked": 1})), Some(true));
        assert_eq!(flag(json!({"name": "@a:hs", "locked": 0})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "locked": true})), Some(true));
        assert_eq!(flag(json!({"name": "@a:hs", "locked": null})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs"})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "locked": "yes"})), Some(false));
    }

    /// The display name feeds one tool as a claim: a string is kept as stored (no trim, no case
    /// change), and a missing, null or odd value is none and never fails the row.
    #[test]
    fn a_user_row_reads_the_display_name_as_stored_and_never_fails_on_it() {
        let name = |row: serde_json::Value| {
            serde_json::from_value::<AdminUserRow>(row)
                .map(|r| r.displayname)
                .ok()
        };
        assert_eq!(
            name(json!({"name": "@a:hs", "displayname": " Did:Key:zAb "})),
            Some(Some(" Did:Key:zAb ".to_string()))
        );
        assert_eq!(
            name(json!({"name": "@a:hs", "displayname": ""})),
            Some(Some(String::new()))
        );
        assert_eq!(
            name(json!({"name": "@a:hs", "displayname": null})),
            Some(None)
        );
        assert_eq!(name(json!({"name": "@a:hs"})), Some(None));
        assert_eq!(name(json!({"name": "@a:hs", "displayname": 7})), Some(None));
    }

    /// `admin` is parsed fail-closed from bool or `0`/`1`, defaulting to `false` for null or
    /// absent and failing deserialization on malformed types (strings, floats, objects, arrays).
    #[test]
    fn a_user_row_reads_the_admin_flag_and_fails_closed_on_invalid_types() {
        let flag = |row: serde_json::Value| {
            serde_json::from_value::<AdminUserRow>(row)
                .map(|r| r.admin)
                .ok()
        };
        assert_eq!(flag(json!({"name": "@a:hs", "admin": 1})), Some(true));
        assert_eq!(flag(json!({"name": "@a:hs", "admin": 0})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "admin": true})), Some(true));
        assert_eq!(flag(json!({"name": "@a:hs", "admin": false})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "admin": null})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs"})), Some(false));
        assert_eq!(flag(json!({"name": "@a:hs", "admin": "true"})), None);
        assert_eq!(flag(json!({"name": "@a:hs", "admin": "yes"})), None);
        assert_eq!(flag(json!({"name": "@a:hs", "admin": 1.0})), None);
        assert_eq!(flag(json!({"name": "@a:hs", "admin": 2})), None);
        assert_eq!(flag(json!({"name": "@a:hs", "admin": {}})), None);
        assert_eq!(flag(json!({"name": "@a:hs", "admin": []})), None);
    }

    /// `appservice_id` is `Some(id)` for a string, `None` for null or absent, and fails
    /// deserialization on non-string values so security checks fail closed.
    #[test]
    fn a_user_row_reads_appservice_id_and_fails_closed_on_invalid_types() {
        let appservice = |row: serde_json::Value| {
            serde_json::from_value::<AdminUserRow>(row)
                .map(|r| r.appservice_id)
                .ok()
        };
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": "bridge-1"})),
            Some(Some("bridge-1".to_string()))
        );
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": null})),
            Some(None)
        );
        assert_eq!(appservice(json!({"name": "@a:hs"})), Some(None));
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": 42})),
            None
        );
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": true})),
            None
        );
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": {}})),
            None
        );
        assert_eq!(
            appservice(json!({"name": "@a:hs", "appservice_id": []})),
            None
        );
    }

    /// The orphan scan asks only for typed accounts (`not_user_type=`); the plain list keeps
    /// its URL exactly.
    #[test]
    fn the_typed_user_list_carries_not_user_type_and_the_plain_list_does_not() {
        let base = "https://hs.example.org/_synapse/admin/v2/users?limit=100&guests=false&deactivated=false";
        assert_eq!(admin_users_url("https://hs.example.org", None, false), base);
        assert_eq!(
            admin_users_url("https://hs.example.org", Some("a b"), false),
            format!("{base}&from=a%20b")
        );
        assert_eq!(
            admin_users_url("https://hs.example.org", None, true),
            format!("{base}&not_user_type=")
        );
        assert_eq!(
            admin_users_url("https://hs.example.org", Some("100"), true),
            format!("{base}&not_user_type=&from=100")
        );
    }

    #[test]
    fn admin_status_hint_no_longer_mentions_the_removed_admin_token_setting() {
        // Regression guard on operator-facing wording. `admin_token` was
        // DELETED in Synapse 1.157; telling an operator to go check it sends
        // them looking for a config key that does not exist.
        let hint = admin_status_hint(reqwest::StatusCode::UNAUTHORIZED);
        assert!(!hint.is_empty(), "a 401 must still be explained");
        assert!(
            !hint.contains("admin_token"),
            "must not point at the removed setting: {hint}"
        );
        assert!(hint.contains("urn:synapse:admin:*"));
        assert!(
            admin_status_hint(reqwest::StatusCode::NOT_FOUND).is_empty(),
            "a 404 is not an auth failure and must not carry the auth hint"
        );
    }

    #[test]
    fn mas_status_hint_distinguishes_a_bad_secret_from_an_unknown_user() {
        // The MAS surface rejects a bad credential with 403 ("This endpoint
        // must only be called by MAS"), NOT 401 — so both must be explained,
        // and a 404 there means the localpart is unknown, not unauthorised.
        for s in [
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::UNAUTHORIZED,
        ] {
            assert!(mas_status_hint(s).contains("matrix_authentication_service.secret"));
        }
        assert!(mas_status_hint(reqwest::StatusCode::NOT_FOUND).contains("no such user"));
        assert!(mas_status_hint(reqwest::StatusCode::INTERNAL_SERVER_ERROR).is_empty());
    }

    #[test]
    fn device_info_deserializes_full_record() {
        let json = r#"{
            "device_id": "ABCDEFGHIJ",
            "display_name": "Element Web",
            "last_seen_ip": "1.2.3.4",
            "last_seen_ts": 1700000000000,
            "last_seen_user_agent": "Mozilla/5.0",
            "user_id": "@alice:example.com"
        }"#;
        let d: DeviceInfo = serde_json::from_str(json).unwrap();
        assert_eq!(d.device_id, "ABCDEFGHIJ");
        assert_eq!(d.display_name.as_deref(), Some("Element Web"));
        assert_eq!(d.last_seen_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(d.last_seen_ts, Some(1700000000000));
    }

    #[test]
    fn device_info_tolerates_nulls_and_missing_fields() {
        // Never-seen devices report null/absent optional fields.
        let d: DeviceInfo =
            serde_json::from_str(r#"{"device_id":"X","display_name":null,"last_seen_ts":null}"#)
                .unwrap();
        assert_eq!(d.device_id, "X");
        assert_eq!(d.display_name, None);
        assert_eq!(d.last_seen_ip, None);
        assert_eq!(d.last_seen_ts, None);
    }

    #[test]
    fn devices_response_extracts_device_array() {
        // Mirrors the wrapper shape Synapse returns from the list endpoint.
        #[derive(serde::Deserialize)]
        struct DevicesResponse {
            #[serde(default)]
            devices: Vec<DeviceInfo>,
        }
        let body: DevicesResponse =
            serde_json::from_str(r#"{"devices":[{"device_id":"A"},{"device_id":"B"}],"total":2}"#)
                .unwrap();
        let ids: Vec<&str> = body.devices.iter().map(|d| d.device_id.as_str()).collect();
        assert_eq!(ids, vec!["A", "B"]);
    }

    // -- publish_did_field: the status classifier (pure) --------------------
    //
    // Same discipline as `profile_404_means_row_absent` above: the interesting
    // decision is a three-way classification of a status code, so it is a pure
    // function with its own tests. These run with no Redis, no mock and no
    // network, which is what keeps H2 covered even when the full-path tests
    // below skip.

    /// H1 (classifier half): a 2xx is a real write.
    #[test]
    fn publish_status_2xx_is_written() {
        for code in [200u16, 201, 204] {
            assert_eq!(
                classify_publish_status(reqwest::StatusCode::from_u16(code).unwrap()),
                PublishStatusClass::Written,
                "HTTP {code} must count as a completed write"
            );
        }
    }

    /// H2 (classifier half): a 500 is the *candidate* row-less-account
    /// condition (element-hq/synapse#19702) — `MaybeRowLess`, never
    /// `RowLessAccount`.
    ///
    /// The variant name is the assertion. Since the 2026-09-10 audit (D1) the
    /// classifier is explicitly forbidden from concluding "#19702" from a
    /// status code, because Twisted's generic 500 body is byte-identical for an
    /// exhausted DB pool; only `publish_did_field`'s confirmation probe may
    /// promote this to `PublishOutcome::RowLessAccount`. If a refactor ever
    /// makes this return a settled outcome again, this test is what fails.
    #[test]
    fn publish_status_500_is_only_a_candidate_rowless_account() {
        assert_eq!(
            classify_publish_status(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
            PublishStatusClass::MaybeRowLess,
            "a 500 is a hypothesis, not a diagnosis"
        );
    }

    /// The other 5xx codes must NOT be swallowed as "known condition".
    ///
    /// #19702 surfaces as an uncaught `TypeError` -> Twisted's generic 500. A
    /// 502/503/504 is a dead homeserver or a proxy in front of it, and
    /// classifying those as benign would hide a total outage of the
    /// publication path behind a `warn!` on every single login. This is the
    /// exact reason the classifier compares to 500 rather than calling
    /// `is_server_error()`.
    #[test]
    fn publish_status_other_5xx_is_a_genuine_error() {
        for code in [502u16, 503, 504] {
            assert_eq!(
                classify_publish_status(reqwest::StatusCode::from_u16(code).unwrap()),
                PublishStatusClass::Failed,
                "HTTP {code} is a dead upstream, not a row-less account"
            );
        }
    }

    /// A 404 on the PUT is a genuine error, and its hint must say why.
    ///
    /// This is the one status an operator is most likely to misread: on the GET
    /// twin a 404 means "the field is unset", which is normal. On the PUT it
    /// means the *user* is unknown (or the homeserver has no MSC4133 route at
    /// all), because the stable v3 profile route is registered unconditionally
    /// on 1.159.0.
    #[test]
    fn publish_status_404_is_an_error_with_a_disambiguating_hint() {
        assert_eq!(
            classify_publish_status(reqwest::StatusCode::NOT_FOUND),
            PublishStatusClass::Failed
        );
        let hint = publish_status_hint(reqwest::StatusCode::NOT_FOUND);
        assert!(
            hint.contains("never heard of that user"),
            "a 404 hint must rule out the 'field merely unset' reading: {hint}"
        );
    }

    /// 401/403 keep the shared admin hint, so an auth failure on this route is
    /// diagnosed identically to one on `/_synapse/admin/*`.
    #[test]
    fn publish_status_hint_falls_through_to_the_admin_hint_for_auth_failures() {
        assert_eq!(
            publish_status_hint(reqwest::StatusCode::UNAUTHORIZED),
            admin_status_hint(reqwest::StatusCode::UNAUTHORIZED)
        );
        assert!(!publish_status_hint(reqwest::StatusCode::UNAUTHORIZED).is_empty());
    }

    // -- publish_did_field: the full admin path, against a mock Synapse ------
    //
    // Extends the in-process mock pattern from `localpart.rs`'s
    // `spawn_mock_synapse` (axum on an ephemeral port, built only from crates
    // already in `[dependencies]`).
    //
    // Unlike that one, these need a REAL `RedisClient`: `publish_did_field`
    // goes through `admin_request` -> `admin_bearer`, which mints a token by
    // writing it to the token store, and `AdminMint.db` is the concrete
    // `RedisClient` type rather than a `dyn DBClient`. So these take their
    // Redis from `siwx_oidc::test_support`, like every Redis-backed test: a
    // loud skip without one, a failure under `SIWX_TEST_REQUIRE_REDIS=1` (as
    // in CI). The pure classifier tests above keep the classification itself
    // covered when they skip.

    /// What the mock actually received. One PUT is expected, but the whole log
    /// is captured so an unexpected extra request shows up as a failed length
    /// assertion rather than being silently ignored.
    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        /// The RAW path, still percent-encoded — asserted verbatim, because
        /// getting the encoding of `@` and `:` wrong is precisely the bug an
        /// axum `Path` extractor would hide by decoding it for us.
        path: String,
        authorization: Option<String>,
        body: serde_json::Value,
    }

    /// The `(status, body)` a mock answers the WHOLE-PROFILE
    /// `GET /_matrix/client/v3/profile/{mxid}` with — i.e. what
    /// [`SynapseClient::has_profile_row`] sees when `publish_did_field`
    /// confirms a 500.
    ///
    /// `404 {"errcode":"M_UNKNOWN", …}` is the ONLY shape that reads as "row
    /// truly absent" (see `has_profile_row`'s discriminator table), so it is
    /// the only shape that may promote a 500 to
    /// [`PublishOutcome::RowLessAccount`].
    fn profile_row_absent() -> (axum::http::StatusCode, serde_json::Value) {
        (
            axum::http::StatusCode::NOT_FOUND,
            json!({"errcode": "M_UNKNOWN", "error": "No row found (profiles)"}),
        )
    }

    /// A present profile row: a plain 200.
    fn profile_row_present() -> (axum::http::StatusCode, serde_json::Value) {
        (
            axum::http::StatusCode::OK,
            json!({"displayname": "someone"}),
        )
    }

    /// Everything the one in-file mock Synapse can be told to answer.
    ///
    /// A config struct rather than a growing positional argument list, and
    /// rather than a SECOND mock: `localpart_status` and `publish_did_field`
    /// exercise the same server (the admin mint calls
    /// `is_localpart_available` on its way to minting a token for the PUT), so
    /// two mocks would be two places for the wire shape to drift.
    #[derive(Clone)]
    struct MockReplies {
        /// Status for every request that is not one of the two specially
        /// handled routes below — in practice the profile PUT and the MAS
        /// endpoints other than `is_localpart_available`.
        reply_status: axum::http::StatusCode,
        /// Body served with `reply_status`. `"{}"` is the historical default
        /// and is all `publish_did_field` ever needed; `query_user` needs a
        /// real payload.
        reply_body: String,
        /// What the WHOLE-profile `GET …/profile/{mxid}` answers — the D1
        /// confirmation probe.
        profile_reply: (axum::http::StatusCode, serde_json::Value),
        /// What `GET /_synapse/mas/is_localpart_available` answers.
        ///
        /// A raw `String` body, not a `serde_json::Value`, because one of the
        /// cases under test is a body that is **not JSON at all** — which is
        /// exactly the shape a `Json` reply could not produce.
        localpart_reply: (axum::http::StatusCode, String),
        /// Model a homeserver configured with
        /// `require_auth_for_profile_requests: true`: a FIELD-scoped profile
        /// GET carrying no `Authorization` header is answered
        /// `401 M_MISSING_TOKEN`, exactly as Synapse's `ProfileRestServlet`
        /// does, and the same request with one is answered normally.
        ///
        /// Default `false`, which is stock Synapse (`config/server.py:561`) and
        /// what every other test in this module assumes.
        require_auth_on_profile_field: bool,
        /// Headers sent with `reply_status` (a `Retry-After` on a 429).
        reply_headers: Vec<(&'static str, String)>,
    }

    impl MockReplies {
        /// The historical defaults: everything unhandled answers
        /// `reply_status` with `{}`, the profile row reads as absent, and
        /// `is_localpart_available` says "taken" so `admin_bearer` skips
        /// `provision_user` and goes straight to minting.
        fn new(reply_status: axum::http::StatusCode) -> Self {
            Self {
                reply_status,
                reply_body: "{}".to_string(),
                profile_reply: profile_row_absent(),
                localpart_reply: (
                    axum::http::StatusCode::BAD_REQUEST,
                    json!({"errcode": "M_USER_IN_USE", "error": "User ID already taken."})
                        .to_string(),
                ),
                require_auth_on_profile_field: false,
                reply_headers: Vec::new(),
            }
        }

        /// Send this header with the status/body reply.
        fn header(mut self, name: &'static str, value: &str) -> Self {
            self.reply_headers.push((name, value.to_string()));
            self
        }

        fn profile(mut self, reply: (axum::http::StatusCode, serde_json::Value)) -> Self {
            self.profile_reply = reply;
            self
        }

        fn body(mut self, body: serde_json::Value) -> Self {
            self.reply_body = body.to_string();
            self
        }

        /// Answer `is_localpart_available` with this status and RAW body.
        fn localpart(mut self, status: axum::http::StatusCode, body: &str) -> Self {
            self.localpart_reply = (status, body.to_string());
            self
        }

        /// Demand an `Authorization` header on the field-scoped profile GET —
        /// see [`MockReplies::require_auth_on_profile_field`].
        fn require_auth_on_profile_field(mut self) -> Self {
            self.require_auth_on_profile_field = true;
            self
        }
    }

    /// Spin up a mock Synapse that answers `is_localpart_available` with
    /// "taken" (so the admin mint performs no `provision_user`) and records
    /// every other request, answering it with `reply_status`.
    ///
    /// Defaults the whole-profile GET to "row absent", which is the shape the
    /// pre-2026-09-10 tests implicitly assumed when a 500 needed no
    /// confirmation at all. Use [`spawn_publish_mock_with_profile`] to vary it.
    async fn spawn_publish_mock(
        reply_status: axum::http::StatusCode,
    ) -> (
        SynapseClient,
        std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_mock_synapse(MockReplies::new(reply_status)).await
    }

    /// [`spawn_publish_mock`], with control over what the whole-profile GET
    /// answers.
    ///
    /// That GET is `publish_did_field`'s D1 confirmation probe. Passing
    /// `reply_status` for it too (rather than a separate shape) is what the
    /// mock did before this split, and it is exactly the case that must NOT be
    /// classified as a row-less account: a homeserver 500ing on everything.
    async fn spawn_publish_mock_with_profile(
        reply_status: axum::http::StatusCode,
        profile_reply: (axum::http::StatusCode, serde_json::Value),
    ) -> (
        SynapseClient,
        std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_mock_synapse(MockReplies::new(reply_status).profile(profile_reply)).await
    }

    /// The mock itself: an axum server on an ephemeral port, answering
    /// according to [`MockReplies`].
    ///
    /// `is_localpart_available` is served by its own route and is deliberately
    /// **not** recorded, so the `recorded.len() == 1` assertions in the
    /// `publish_did_field` tests keep meaning "exactly one request reached the
    /// profile route" and do not silently absorb the admin mint's existence
    /// probe.
    async fn spawn_mock_synapse(
        replies: MockReplies,
    ) -> (
        SynapseClient,
        std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::body::Bytes;
        use axum::extract::{Request, State};
        use axum::response::IntoResponse;
        use axum::routing::get;
        use axum::Router;
        use std::sync::{Arc, Mutex};

        let log: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));

        #[derive(Clone)]
        struct MockState {
            log: std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
            replies: MockReplies,
        }

        /// True for the WHOLE-profile GET (`…/profile/{mxid}`) and false for
        /// the field-scoped PUT (`…/profile/{mxid}/io.inblock.did`).
        ///
        /// Matched on the path suffix rather than by a router route so the
        /// request still lands in the same recording fallback — an assertion
        /// on the recorded log is how the tests below prove the confirmation
        /// probe was (or was not) made at all.
        fn is_whole_profile_get(method: &str, path: &str) -> bool {
            method == "GET"
                && path.starts_with("/_matrix/client/v3/profile/")
                && !path.ends_with(DID_PROFILE_FIELD)
        }

        /// True for the FIELD-scoped profile GET
        /// (`…/profile/{mxid}/io.inblock.did`) — the read
        /// [`SynapseClient::read_did_field`] performs, and the exact complement
        /// of [`is_whole_profile_get`].
        fn is_profile_field_get(method: &str, path: &str) -> bool {
            method == "GET"
                && path.starts_with("/_matrix/client/v3/profile/")
                && path.ends_with(DID_PROFILE_FIELD)
        }

        async fn record(State(state): State<MockState>, req: Request) -> axum::response::Response {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let authorization = req
                .headers()
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let bytes: Bytes = axum::body::to_bytes(req.into_body(), 64 * 1024)
                .await
                .unwrap_or_default();
            let body: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            let whole_profile_get = is_whole_profile_get(&method, &path);
            let unauthenticated_field_get = state.replies.require_auth_on_profile_field
                && is_profile_field_get(&method, &path)
                && authorization.is_none();
            state.log.lock().unwrap().push(RecordedRequest {
                method,
                path,
                authorization,
                body,
            });
            // Refuse AFTER recording: a mock that drops the requests it rejects
            // cannot prove the anonymous attempt was made at all, and "was the
            // anonymous attempt made first" is the whole assertion of the
            // lazy-mint tests.
            if unauthenticated_field_get {
                return (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(json!({
                        "errcode": "M_MISSING_TOKEN",
                        "error": "Missing access token",
                    })),
                )
                    .into_response();
            }
            if whole_profile_get {
                let (status, body) = state.replies.profile_reply.clone();
                return (status, axum::Json(body)).into_response();
            }
            let mut reply =
                (state.replies.reply_status, state.replies.reply_body.clone()).into_response();
            for (name, value) in &state.replies.reply_headers {
                reply.headers_mut().insert(
                    axum::http::HeaderName::from_static(name),
                    axum::http::HeaderValue::from_str(value).expect("a header value"),
                );
            }
            reply
        }

        async fn localpart_available(State(state): State<MockState>) -> axum::response::Response {
            let (status, body) = state.replies.localpart_reply.clone();
            (status, body).into_response()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral mock-synapse port");
        let addr = listener.local_addr().expect("mock-synapse local_addr");
        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(localpart_available),
            )
            .fallback(record)
            .with_state(MockState {
                log: log.clone(),
                replies,
            });
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock-synapse");
        });
        let client = SynapseClient::new(&format!("http://{addr}"), "shared-secret");
        (client, log, handle)
    }

    /// Attach a real token store, or return `None` after a loud skip when Redis
    /// is unavailable (`siwx_oidc::test_support`).
    async fn with_redis_mint(client: SynapseClient) -> Option<SynapseClient> {
        let redis = siwx_oidc::test_support::redis().await?;
        Some(client.with_admin_mint(redis, "siwx-admin".to_string(), 300))
    }

    // -- read_did_value: a 429 carries the server's retry hint ---------------
    //
    // Synapse applies `rc_profile` (burst 500, then 1 per second per client IP when
    // anonymous) to this route. The tool that reads every account waits on the hint;
    // the live service does not (a request must not sleep). So the client exposes the 429
    // and its hint distinctly, and changes nothing else about the error.

    /// What a 429 on the profile-field read comes back as: the error, for a mock answering
    /// with this body and these headers.
    async fn rate_limited_read(body: &str, headers: &[(&'static str, &str)]) -> anyhow::Error {
        let mut replies = MockReplies::new(axum::http::StatusCode::TOO_MANY_REQUESTS);
        replies.reply_body = body.to_string();
        for (name, value) in headers {
            replies = replies.header(name, value);
        }
        let (client, _log, handle) = spawn_mock_synapse(replies).await;
        let err = client
            .read_did_value("someone", "matrix.test")
            .await
            .expect_err("a 429 is an error for the read, as it always was");
        handle.abort();
        err
    }

    fn hint_of(err: &anyhow::Error) -> Option<std::time::Duration> {
        err.downcast_ref::<ProfileRateLimited>()
            .expect("a 429 is a ProfileRateLimited inside the error")
            .retry_after
    }

    #[tokio::test]
    async fn a_429_carries_the_body_hint_in_a_typed_error() {
        let err = rate_limited_read(
            r#"{"errcode":"M_LIMIT_EXCEEDED","error":"Too Many Requests","retry_after_ms":2500}"#,
            &[],
        )
        .await;
        assert_eq!(hint_of(&err), Some(std::time::Duration::from_millis(2500)));
    }

    #[tokio::test]
    async fn a_429_carries_the_retry_after_header_in_seconds() {
        let err = rate_limited_read("{}", &[("retry-after", "3")]).await;
        assert_eq!(hint_of(&err), Some(std::time::Duration::from_secs(3)));
    }

    #[tokio::test]
    async fn with_both_hints_the_longer_one_wins() {
        // Synapse sends both, the header rounded up to whole seconds.
        let err = rate_limited_read(r#"{"retry_after_ms":2100}"#, &[("retry-after", "3")]).await;
        assert_eq!(hint_of(&err), Some(std::time::Duration::from_secs(3)));
        let err = rate_limited_read(r#"{"retry_after_ms":9000}"#, &[("retry-after", "3")]).await;
        assert_eq!(hint_of(&err), Some(std::time::Duration::from_millis(9000)));
    }

    #[tokio::test]
    async fn a_429_with_no_readable_hint_is_still_typed_with_none() {
        let err = rate_limited_read("not json", &[]).await;
        assert_eq!(hint_of(&err), None);
        // An HTTP-date Retry-After is not read; neither is a negative or fractional number.
        let err = rate_limited_read(
            r#"{"retry_after_ms":-5}"#,
            &[("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT")],
        )
        .await;
        assert_eq!(hint_of(&err), None);
    }

    /// Every caller sees the same error text it saw before the typed variant existed
    /// (`resolve` puts it in its 502 body), and a 500 stays untyped.
    #[tokio::test]
    async fn the_error_text_is_unchanged_and_only_a_429_is_typed() {
        let err = rate_limited_read("{}", &[]).await;
        assert_eq!(
            err.to_string(),
            "read_did_field: HTTP 429 Too Many Requests. (A 500 on this route can mean the \
             account has a `users` row but no `profiles` row \u{2014} element-hq/synapse#19702, \
             unfixed in 1.159.0 \u{2014} so the field state is UNKNOWN, not absent.)"
        );

        let (client, _log, handle) = spawn_mock_synapse(MockReplies::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))
        .await;
        let err = client
            .read_did_value("someone", "matrix.test")
            .await
            .expect_err("a 500 is an error");
        assert!(err.downcast_ref::<ProfileRateLimited>().is_none());
        handle.abort();
    }

    // -- read_did_value_strict: which 404 is "the field is unset" --------------
    //
    // The re-mint tool creates a binding on `Ok(None)`, so for it only Synapse's own
    // `M_NOT_FOUND` may read as unset. `GET /resolve` (`read_did_field`) only reports and keeps
    // reading every 404 as unset; the second test pins that it did not move.

    /// Bodies a 404 on the field route can carry, with whether each is Synapse's own
    /// "field not set".
    const NOT_FOUND_BODIES: &[(&str, bool)] = &[
        (
            r#"{"errcode":"M_NOT_FOUND","error":"Profile was not found"}"#,
            true,
        ),
        ("", false),
        ("<html><body><h1>404 Not Found</h1></body></html>", false),
        (
            r#"{"errcode":"M_UNRECOGNIZED","error":"Unrecognized request"}"#,
            false,
        ),
        (r#"{"errcode":"M_UNKNOWN","error":"x"}"#, false),
        (r#"{"errcode":"m_not_found"}"#, false),
        (r#"{"errcode":7}"#, false),
        ("{}", false),
        ("[]", false),
    ];

    async fn client_answering_404(body: &str) -> (SynapseClient, tokio::task::JoinHandle<()>) {
        let mut replies = MockReplies::new(axum::http::StatusCode::NOT_FOUND);
        replies.reply_body = body.to_string();
        let (client, _log, handle) = spawn_mock_synapse(replies).await;
        (client, handle)
    }

    #[tokio::test]
    async fn the_strict_read_takes_only_synapses_own_404_as_an_unset_field() {
        for (body, is_unset) in NOT_FOUND_BODIES {
            let (client, handle) = client_answering_404(body).await;
            let read = client.read_did_value_strict("someone", "matrix.test").await;
            handle.abort();
            if *is_unset {
                assert_eq!(read.unwrap(), None, "{body:?} is Synapse's own 404");
            } else {
                let err = read.expect_err(&format!("{body:?} says nothing about the field"));
                assert!(err.downcast_ref::<ProfileRateLimited>().is_none());
                assert!(
                    err.to_string().contains("UNKNOWN, not unset"),
                    "{body:?}: {err}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_lenient_reads_still_take_every_404_as_an_unset_field() {
        for (body, _) in NOT_FOUND_BODIES {
            let (client, handle) = client_answering_404(body).await;
            let value = client.read_did_value("someone", "matrix.test").await;
            let did = client.read_did_field("someone", "matrix.test").await;
            handle.abort();
            assert_eq!(value.unwrap(), None, "read_did_value, {body:?}");
            assert_eq!(did.unwrap(), None, "read_did_field, {body:?}");
        }
    }

    /// Only a 404 is judged by its body: the other answers are as for the lenient read.
    #[tokio::test]
    async fn the_strict_read_answers_a_500_and_a_429_as_the_lenient_read_does() {
        let (client, _log, handle) = spawn_mock_synapse(MockReplies::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))
        .await;
        let err = client
            .read_did_value_strict("someone", "matrix.test")
            .await
            .expect_err("a 500 is an error");
        assert!(
            err.to_string().starts_with("read_did_field: HTTP 500"),
            "{err}"
        );
        handle.abort();

        let (client, _log, handle) =
            spawn_mock_synapse(MockReplies::new(axum::http::StatusCode::TOO_MANY_REQUESTS)).await;
        let err = client
            .read_did_value_strict("someone", "matrix.test")
            .await
            .expect_err("a 429 is an error");
        assert!(err.downcast_ref::<ProfileRateLimited>().is_some(), "typed");
        handle.abort();
    }

    fn sample_value() -> serde_json::Value {
        json!({"did": "did:key:zDnaeUKTWUXc1mxSoRrEfV6wPWmQyHrKuTHLZgAkyUKfSbeMB", "proof": "eyJ0ZXN0Ijoi"})
    }

    /// **H1** — the wire shape, asserted field by field.
    ///
    /// Method, raw (percent-encoded) path, `Authorization: Bearer <minted
    /// token>` and the exact `{field: value}` body envelope. Each of these has
    /// its own way of failing silently: a POST would 404, an unencoded `@`/`:`
    /// would address a different (or no) user, the shared secret instead of a
    /// minted token would 401, and a body keyed by anything but the field name
    /// is rejected by Synapse's MSC4133 servlet.
    ///
    /// The expected path is the one that round-tripped live —
    /// `docs/audits/2026-09-10-msc4133-acl-probe.md` leg 1.
    #[tokio::test]
    async fn h1_publish_did_field_wire_shape() {
        let (client, log, handle) = spawn_publish_mock(axum::http::StatusCode::OK).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let value = sample_value();
        let outcome = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &value)
            .await
            .expect("a 200 from Synapse must be Ok");
        assert_eq!(outcome, PublishOutcome::Written);

        let recorded = log.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            1,
            "exactly one request must reach the profile route, got {recorded:?}"
        );
        let req = &recorded[0];

        assert_eq!(req.method, "PUT", "MSC4133 sets a profile field with PUT");
        assert_eq!(
            req.path, "/_matrix/client/v3/profile/%40k3f9x2q7ab4d8m1p%3Ainblock.io/io.inblock.did",
            "the mxid is a path segment and MUST be percent-encoded (@ -> %40, : -> %3A)"
        );

        let auth = req
            .authorization
            .as_deref()
            .expect("the request must carry an Authorization header");
        let token = auth
            .strip_prefix("Bearer ")
            .expect("admin-scoped calls use a bearer token");
        assert!(
            token.starts_with(ADMIN_TOKEN_PREFIX),
            "must present a MINTED admin token ({ADMIN_TOKEN_PREFIX}…), not the shared secret: \
             the shared secret answers 401 M_UNKNOWN_TOKEN on /_matrix/client/* since 1.157"
        );
        assert_ne!(
            token, "shared-secret",
            "the shared secret must never be presented on the client API"
        );

        assert_eq!(
            req.body,
            json!({ "io.inblock.did": value }),
            "the body is the field name mapped to the value, nothing else"
        );

        handle.abort();
    }

    /// **H2** — a 500 is `Ok(RowLessAccount)`, never `Err`.
    ///
    /// element-hq/synapse#19702 is unfixed in 1.159.0 and makes a `users`-row-
    /// without-`profiles`-row account 500 on this route. A few dev accounts
    /// are in that state. Returning `Err` here would be *technically* harmless
    /// (the caller is best-effort) but it would report a known dependency bug
    /// as a failure of ours, on every login of those accounts, forever.
    #[tokio::test]
    async fn h2_publish_did_field_500_is_a_rowless_account_not_an_error() {
        let (client, _log, handle) =
            spawn_publish_mock(axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let outcome = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect("a CONFIRMED row-less 500 is a KNOWN condition, not an Err");
        assert_eq!(outcome, PublishOutcome::RowLessAccount);
        handle.abort();
    }

    // -- D1 (2026-09-10 audit): a 500 must be CONFIRMED, not assumed ---------
    //
    // The old code classified ANY 500 on the profile PUT as #19702. Synapse's
    // #19702 500 carries Twisted's generic body
    // (`{"errcode":"M_UNKNOWN","error":"Internal server error"}`), which is
    // byte-identical to the 500 from an exhausted DB pool — so a degraded
    // database made every login log a reassuring "known bounded upstream bug,
    // resolves on the next image bump" while the publication path was 100%
    // down. These three tests pin the confirmation probe and BOTH of its
    // non-confirming answers.

    /// D1, the positive half: a 500 whose profile-row probe confirms the row is
    /// absent is still `RowLessAccount` — the fix must not regress the real
    /// #19702 case into a hard error.
    ///
    /// Also asserts the probe actually happened, so a refactor that "optimises"
    /// the confirmation away and reverts to assuming fails here rather than
    /// silently passing on the outcome alone.
    #[tokio::test]
    async fn d1_500_with_a_confirmed_absent_row_is_still_a_rowless_account() {
        let (client, log, handle) = spawn_publish_mock_with_profile(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            profile_row_absent(),
        )
        .await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let outcome = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect("a CONFIRMED row-less 500 must stay a known condition, not become an Err");
        assert_eq!(outcome, PublishOutcome::RowLessAccount);

        let requests = log.lock().unwrap();
        assert!(
            requests
                .iter()
                .any(|r| r.method == "GET" && !r.path.ends_with(DID_PROFILE_FIELD)),
            "the whole-profile confirmation probe must have been made: {requests:?}"
        );
        handle.abort();
    }

    /// D1, the finding itself: a 500 on an account whose profile row EXISTS is
    /// not #19702 and must surface as a genuine error.
    ///
    /// This is the shape of the outage the old code hid — a homeserver failing
    /// for some other reason on accounts that are perfectly well-formed.
    #[tokio::test]
    async fn d1_500_with_a_present_profile_row_is_a_genuine_error() {
        let (client, _log, handle) = spawn_publish_mock_with_profile(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            profile_row_present(),
        )
        .await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let err = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect_err(
                "a 500 on an account that HAS a profile row is not element-hq/synapse#19702 and \
                 must not be excused as one",
            )
            .to_string();
        assert!(
            err.contains("500"),
            "the status must be in the message: {err}"
        );
        assert!(
            err.contains("present profile row"),
            "the message must say WHY this 500 is not the known bug: {err}"
        );
        handle.abort();
    }

    /// D1, the fail-LOUD direction: when the confirmation probe itself fails,
    /// the 500 must NOT be resolved in the reassuring direction.
    ///
    /// This is the literal database-degradation scenario: the homeserver 500s
    /// on everything, including the probe. A probe failure is MORE evidence of
    /// an outage, not less — so it becomes an `Err`, and the message says the
    /// cause could not be distinguished rather than asserting a diagnosis.
    ///
    /// Note this mock (one `reply_status` for every route) is exactly what the
    /// pre-fix `spawn_publish_mock` was, i.e. the old H2 test was passing
    /// against a homeserver that was 500ing on everything and calling it a
    /// known bounded upstream bug.
    #[tokio::test]
    async fn d1_500_with_an_unconfirmable_row_is_a_genuine_error() {
        let (client, _log, handle) = spawn_publish_mock_with_profile(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                json!({"errcode": "M_UNKNOWN", "error": "Internal server error"}),
            ),
        )
        .await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let err = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect_err("an unconfirmable 500 must never be reported as the known condition")
            .to_string();
        assert!(
            err.contains("500"),
            "the status must be in the message: {err}"
        );
        assert!(
            err.contains("also failed"),
            "the message must say the confirmation probe also failed, not assert a diagnosis: {err}"
        );
        handle.abort();
    }

    // -- D1, against a LIVE Synapse -----------------------------------------
    //
    // The mock tests above are only as good as the mock. These two run the real
    // `has_profile_row` — the discriminator the D1 fix rests on — against a
    // real homeserver, on two accounts deliberately put into the two states
    // that produce an INDISTINGUISHABLE 500 from the profile PUT.
    //
    // # What was measured live (2026-09-10, Synapse 1.159.0, e2e stack)
    //
    // | account state | `PUT …/profile/{mxid}/io.inblock.did` | `GET …/profile/{mxid}` |
    // |---|---|---|
    // | `users` row, NO `profiles` row | `500 {"errcode":"M_UNKNOWN","error":"Internal server error"}` | `404 {"errcode":"M_UNKNOWN","error":"No row found (profiles)"}` |
    // | `profiles` row present, writes to it failing | `500 {"errcode":"M_UNKNOWN","error":"Internal server error"}` | `200 {"displayname":…}` |
    //
    // The two PUT bodies are **byte-identical** — that is the finding. The
    // second state was produced by a scoped, reversible SQLite trigger raising
    // `ABORT` on `UPDATE profiles` for one throwaway user, which is a genuine
    // Synapse-side write failure of exactly the class ("the database degraded")
    // that the pre-fix code reported as a reassuring known upstream bug.
    //
    // # Scope, stated honestly
    //
    // These cover the GET leg with the real server. The PUT leg is NOT driven
    // from here: `publish_did_field` needs a minted admin token, whose
    // introspection has to be served by the same siwx-oidc instance Synapse is
    // configured against, and that instance's Redis is not reachable from a
    // `cargo test` on the host. The PUT statuses in the table above were
    // measured with `curl` instead, and `classify_publish_status` is pinned by
    // its own pure unit tests, so the composition is covered — but do not read
    // these two tests as end-to-end.
    //
    // Set up (both accounts, provisioned via `/_synapse/mas/provision_user`):
    //
    // ```sh
    // SIWX_LIVE_SYNAPSE=http://localhost:18448 \
    // SIWX_LIVE_SERVER_NAME=localhost \
    // SIWX_LIVE_ROWLESS_LOCALPART=… SIWX_LIVE_PRESENT_LOCALPART=… \
    //   cargo test --bin siwx-oidc d1_live -- --ignored --nocapture
    // ```

    /// The live environment for the `d1_live_*` probes, or `None` when it is
    /// not configured (so the tests skip in the repo's established style rather
    /// than failing on a developer machine with no stack up).
    fn live_probe_env(localpart_var: &str) -> Option<(SynapseClient, String, String)> {
        let endpoint = std::env::var("SIWX_LIVE_SYNAPSE").ok()?;
        let server_name = std::env::var("SIWX_LIVE_SERVER_NAME").ok()?;
        let localpart = std::env::var(localpart_var).ok()?;
        // No admin mint: `has_profile_row` is unauthenticated on a default
        // Synapse (`require_auth_for_profile_requests` defaults to false — see
        // its own doc), which is exactly why this leg can be driven from here.
        Some((
            SynapseClient::new(&endpoint, "unused-no-admin-mint"),
            server_name,
            localpart,
        ))
    }

    /// D1 live, the CONFIRMING answer: a real row-less account's whole-profile
    /// GET must resolve to "truly absent", which is the only thing that may
    /// promote a 500 to `PublishOutcome::RowLessAccount`.
    #[tokio::test]
    #[ignore = "requires a live Synapse; see the SIWX_LIVE_* setup above"]
    async fn d1_live_rowless_account_is_confirmed_absent() {
        let Some((client, server_name, localpart)) = live_probe_env("SIWX_LIVE_ROWLESS_LOCALPART")
        else {
            eprintln!("SKIP d1_live_rowless_account_is_confirmed_absent: SIWX_LIVE_* not set");
            return;
        };
        let present = client
            .has_profile_row(&localpart, &server_name)
            .await
            .expect("the live probe must answer, not error");
        assert!(
            !present,
            "a row-less account must be CONFIRMED absent, or the real              element-hq/synapse#19702 case regresses into a hard error"
        );
    }

    /// D1 live, the REFUSING answer — this is the finding itself.
    ///
    /// An account whose `profiles` row exists but whose writes fail produces a
    /// PUT 500 byte-identical to #19702's. The discriminator must say "row
    /// present", so `publish_did_field` surfaces it as a genuine error instead
    /// of logging the reassuring "known bounded upstream bug" line while the
    /// publication path is down for everyone.
    #[tokio::test]
    #[ignore = "requires a live Synapse; see the SIWX_LIVE_* setup above"]
    async fn d1_live_account_with_a_row_is_not_confirmed_absent() {
        let Some((client, server_name, localpart)) = live_probe_env("SIWX_LIVE_PRESENT_LOCALPART")
        else {
            eprintln!(
                "SKIP d1_live_account_with_a_row_is_not_confirmed_absent: SIWX_LIVE_* not set"
            );
            return;
        };
        let present = client
            .has_profile_row(&localpart, &server_name)
            .await
            .expect("the live probe must answer, not error");
        assert!(
            present,
            "an account that HAS a profile row must never be read as absent — that reading is              what excuses a real outage as element-hq/synapse#19702"
        );
    }

    /// Mock fidelity: the mock's 500 body must be the LIVE one, verbatim.
    ///
    /// The D1 mock tests are only evidence if the mock reproduces what Synapse
    /// actually sends. The whole finding is that #19702's 500 body and a
    /// degraded-database 500 body are the same bytes, so if this ever stops
    /// being the body Synapse emits, the mock tests are testing a fiction and
    /// the classifier's premise needs re-measuring. Measured live 2026-09-10 on
    /// Synapse 1.159.0, from BOTH account states.
    #[test]
    fn the_generic_500_body_is_indistinguishable_between_both_causes() {
        let live_rowless_500 = json!({"errcode": "M_UNKNOWN", "error": "Internal server error"});
        let live_degraded_db_500 =
            json!({"errcode": "M_UNKNOWN", "error": "Internal server error"});
        assert_eq!(
            live_rowless_500, live_degraded_db_500,
            "if these ever differ, a 500 could be classified from its body alone and the              confirmation probe could be reconsidered — re-measure before assuming so"
        );
        // And the discriminator that DOES separate them, on the GET leg.
        assert!(
            profile_404_means_row_absent(
                &json!({"errcode": "M_UNKNOWN", "error": "No row found (profiles)"}).to_string()
            ),
            "the live row-less 404 body must read as truly absent"
        );
    }

    /// D5 (2026-09-10 audit): a black-holed Synapse must fail fast.
    #[tokio::test]
    #[ignore = "timing probe: takes ~2s by design"]
    async fn d5_a_blackholed_synapse_gives_up_in_about_the_connect_timeout() {
        // 192.0.2.0/24 is TEST-NET-1 (RFC 5737): guaranteed non-routable, so
        // SYNs are dropped rather than refused — the black-hole case, not the
        // connection-refused case. Before the timeouts landed this blocked
        // until the kernel gave up (~127s on Linux defaults).
        let client = SynapseClient::new("http://192.0.2.1:1", "secret");
        let started = std::time::Instant::now();
        let err = client.is_localpart_available("whoever").await;
        let elapsed = started.elapsed();
        assert!(err.is_err(), "a black hole must error, not hang forever");
        assert!(
            elapsed < SYNAPSE_CONNECT_TIMEOUT + std::time::Duration::from_secs(2),
            "must give up near the connect timeout, not at the OS TCP timeout: {elapsed:?}"
        );
        eprintln!("gave up after {elapsed:?} (connect timeout {SYNAPSE_CONNECT_TIMEOUT:?})");
    }

    /// A 404 is a genuine `Err`, carrying the hint that disambiguates it from
    /// the GET twin's benign "field is unset" 404.
    #[tokio::test]
    async fn publish_did_field_404_is_an_error() {
        let (client, _log, handle) = spawn_publish_mock(axum::http::StatusCode::NOT_FOUND).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let err = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect_err("a 404 on the PUT is not a success")
            .to_string();
        assert!(
            err.contains("404"),
            "the status must be in the message: {err}"
        );
        assert!(
            err.contains("never heard of that user"),
            "the 404 hint must be attached: {err}"
        );
        handle.abort();
    }

    /// A real upstream failure (503) is a genuine `Err`.
    #[tokio::test]
    async fn publish_did_field_503_is_an_error() {
        let (client, _log, handle) =
            spawn_publish_mock(axum::http::StatusCode::SERVICE_UNAVAILABLE).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let err = client
            .publish_did_field("k3f9x2q7ab4d8m1p", "inblock.io", &sample_value())
            .await
            .expect_err("a dead homeserver must not be reported as a benign known condition")
            .to_string();
        assert!(
            err.contains("503"),
            "the status must be in the message: {err}"
        );
        handle.abort();
    }

    /// The field name is the SHARED constant, not a local literal.
    ///
    /// Guards the three-sided wire contract documented on
    /// [`crate::did_assertion::DID_PROFILE_FIELD`]: the URL segment and the
    /// body key must both move if the constant ever moves, and the client
    /// crate's constant of the same name must move with them.
    #[test]
    fn publish_uses_the_shared_field_constant() {
        assert_eq!(DID_PROFILE_FIELD, "io.inblock.did");
        assert_eq!(
            DID_PROFILE_FIELD,
            siwx_oidc_auth::did_assertion::DID_PROFILE_FIELD,
            "the provider and the shipped consumer must name the SAME profile field; \
             a divergence here means every consumer reads 'no published DID'"
        );
    }

    // -- did_from_profile_field ----------------------------------------------
    //
    // The shape-handling half of `read_did_field`, exercised against literal
    // JSON. Each case here is a shape a real homeserver can serve: the object we
    // write, the bare string a user could have written by hand where the MSC4133
    // denylist is not deployed, and the several ways a field can carry nothing
    // usable. All of the latter collapse to `None` on purpose — see the
    // function's doc.

    #[test]
    fn the_object_shape_yields_the_did_in_exact_case() {
        let did = "did:key:zDnaeUKTWUXc1mxSoRrEfV6wPWmQyHrKuTHLZgAkyUKfSbeMB";
        let value = serde_json::json!({ "did": did, "proof": "eyJ…" });
        assert_eq!(
            did_from_profile_field(Some(&value)).as_deref(),
            Some(did),
            "mixed case must survive: a did:key payload's case is key material"
        );
    }

    #[test]
    fn a_bare_string_is_the_legacy_shape_and_is_still_read() {
        let did = "did:pkh:eip155:1:0x7a760ea15d76f935c8646b449af488c2b0021734";
        let value = serde_json::Value::String(did.to_string());
        assert_eq!(did_from_profile_field(Some(&value)).as_deref(), Some(did));
    }

    #[test]
    fn nothing_usable_reads_as_absent() {
        assert_eq!(did_from_profile_field(None), None, "field not present");
        assert_eq!(
            did_from_profile_field(Some(&serde_json::Value::Null)),
            None,
            "an explicit null publishes nothing"
        );
        assert_eq!(
            did_from_profile_field(Some(&serde_json::json!({ "proof": "eyJ…" }))),
            None,
            "an object with no `did` member publishes nothing"
        );
        assert_eq!(
            did_from_profile_field(Some(&serde_json::json!({ "did": "" }))),
            None,
            "an empty string is not a DID"
        );
        assert_eq!(
            did_from_profile_field(Some(&serde_json::json!(42))),
            None,
            "a field of the wrong JSON type publishes nothing — and must not panic"
        );
    }

    // -- read_did_field: the lazy mint (audit finding F4) --------------------
    //
    // `read_did_field` is the one Synapse call `GET /resolve` makes on behalf
    // of an ANONYMOUS caller, and `admin_bearer` is not a credential lookup: on
    // a cold cache it probes `is_localpart_available`, provisions the admin
    // service user when that row is missing, and writes a token into Redis. So
    // "does this read mint" is a question about what an unauthenticated public
    // GET is allowed to do to the homeserver, not about latency.
    //
    // Both tests need a real `RedisClient` for the same reason the
    // `publish_did_field` tests do (`AdminMint.db` is the concrete type), and
    // follow the same skip-when-Redis-is-absent pattern. A client with NO mint
    // configured could not fail these at all — the mint is exactly what is
    // under test — so the mint is attached deliberately and the tests assert it
    // stays unused.

    /// The DID these two publish. Mixed case on purpose: `did:key` case is key
    /// material (siwx-oidc#17), so a lowercase vector could not tell "returned
    /// verbatim" apart from "lowercased and happened to match".
    const LAZY_MINT_DID: &str = "did:key:zDnaeUKTWUXc1mxSoRrEfV6wPWmQyHrKuTHLZgAkyUKfSbeMB";

    /// A mock that serves the published field as a stock, unauthenticated
    /// Synapse does, and answers `is_localpart_available` with **available** —
    /// so that an eager mint is forced to reveal itself by provisioning the
    /// admin service user.
    fn unauthenticated_profile_mock() -> MockReplies {
        MockReplies::new(axum::http::StatusCode::OK)
            .body(json!({ DID_PROFILE_FIELD: { "did": LAZY_MINT_DID } }))
            .localpart(
                axum::http::StatusCode::OK,
                &json!({"available": true}).to_string(),
            )
    }

    /// Reading a published DID from a homeserver that does not ask for
    /// authentication provisions nobody and mints nothing.
    ///
    /// This is audit finding F4 in one assertion. Before the lazy mint, one
    /// anonymous `GET /resolve` ran `is_localpart_available(siwx-admin)` ->
    /// `provision_user(siwx-admin)` -> `set_token`, i.e. an unauthenticated
    /// public read CREATED a Matrix account, on a route documented as
    /// read-only.
    ///
    /// The mock answers `is_localpart_available` with **available** precisely so
    /// that an eager mint cannot pass quietly: it would have to provision, and
    /// the provisioning POST lands in the recorded log.
    #[tokio::test]
    async fn an_unauthenticated_profile_read_provisions_nobody_and_mints_nothing() {
        let (client, log, handle) = spawn_mock_synapse(unauthenticated_profile_mock()).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let published = client
            .read_did_field("someone", "matrix.test")
            .await
            .expect("a reachable homeserver serving the field must answer");
        assert_eq!(
            published.as_deref(),
            Some(LAZY_MINT_DID),
            "the read itself must still work, verbatim"
        );

        let recorded = log.lock().unwrap().clone();
        assert!(
            !recorded
                .iter()
                .any(|r| r.path.ends_with("/_synapse/mas/provision_user")),
            "an anonymous read must not create a Matrix account: {recorded:?}"
        );
        assert_eq!(
            recorded.len(),
            1,
            "exactly one request — the profile GET — belongs on this path: {recorded:?}"
        );
        assert_eq!(
            recorded[0].authorization, None,
            "the read must go out with no credential at all, so nothing is minted to \
             build one: {recorded:?}"
        );
        handle.abort();
    }

    /// A homeserver that DOES demand authentication on the profile route gets a
    /// minted admin token on the retry, and the read still succeeds.
    ///
    /// The other half of the F4 fix: lazy must not mean "gone". A deployment
    /// with `require_auth_for_profile_requests: true` is the one case where the
    /// mint is the only way to read the field, and deleting the admin path
    /// instead of deferring it would have broken exactly that deployment.
    #[tokio::test]
    async fn a_homeserver_demanding_auth_gets_a_minted_token_on_the_retry() {
        let (client, log, handle) =
            spawn_mock_synapse(unauthenticated_profile_mock().require_auth_on_profile_field())
                .await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let published = client
            .read_did_field("someone", "matrix.test")
            .await
            .expect("the authenticated retry must succeed");
        assert_eq!(
            published.as_deref(),
            Some(LAZY_MINT_DID),
            "the retry must return the field, not swallow it"
        );

        let recorded = log.lock().unwrap().clone();
        let field_gets: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.method == "GET" && r.path.ends_with(DID_PROFILE_FIELD))
            .collect();
        assert_eq!(
            field_gets.len(),
            2,
            "anonymous first, then exactly one authenticated retry: {recorded:?}"
        );
        assert_eq!(
            field_gets[0].authorization, None,
            "the FIRST attempt must be anonymous, or the lazy mint is not lazy"
        );
        let retry = field_gets[1]
            .authorization
            .as_deref()
            .expect("the retry must carry a credential");
        assert!(
            retry.starts_with(&format!("Bearer {ADMIN_TOKEN_PREFIX}")),
            "the retry must present a MINTED admin token, not the MAS shared secret \
             (which answers 401 on this route since Synapse 1.157): {retry}"
        );
        handle.abort();
    }

    // -- localpart_status: the three answers, against the mock Synapse -------
    //
    // `localpart_status` presents the shared secret directly on
    // `/_synapse/mas/*` and mints nothing, so unlike the `publish_did_field`
    // tests above these need NO Redis and never skip.
    //
    // Until 2026-09-12 this function had no test at all and mapped every 4xx
    // to `Ok(false)` = taken. These pin the two things that mapping got wrong:
    // a localpart Synapse REFUSES is not an account, and a rejected credential
    // is not a verdict.

    /// A 200 body from `is_localpart_available`, for readability at call sites.
    fn localpart_free() -> (axum::http::StatusCode, String) {
        (
            axum::http::StatusCode::OK,
            json!({"available": true}).to_string(),
        )
    }

    /// A 400 refusal, as Synapse renders one
    /// (`SynapseError` → `{"errcode": …, "error": …}`).
    fn localpart_refused(errcode: &str, error: &str) -> (axum::http::StatusCode, String) {
        (
            axum::http::StatusCode::BAD_REQUEST,
            json!({"errcode": errcode, "error": error}).to_string(),
        )
    }

    /// Spawn a mock whose ONLY configured behaviour is what
    /// `is_localpart_available` answers.
    async fn spawn_localpart_mock(
        reply: (axum::http::StatusCode, String),
    ) -> (SynapseClient, tokio::task::JoinHandle<()>) {
        let (client, _log, handle) = spawn_mock_synapse(
            MockReplies::new(axum::http::StatusCode::OK).localpart(reply.0, &reply.1),
        )
        .await;
        (client, handle)
    }

    /// 200 → `Available`, and the two-valued wrapper agrees.
    #[tokio::test]
    async fn an_available_localpart_is_available_and_the_wrapper_says_true() {
        let (client, handle) = spawn_localpart_mock(localpart_free()).await;

        assert_eq!(
            client.localpart_status("k3f9x2q7ab4d8m1p").await.unwrap(),
            LocalpartStatus::Available
        );
        assert!(
            client
                .is_localpart_available("k3f9x2q7ab4d8m1p")
                .await
                .unwrap(),
            "a 200 is the only shape that means 'free to register'"
        );
        handle.abort();
    }

    /// `400 M_USER_IN_USE` — the ONE refusal that really does mean an account
    /// exists — is `InUse`, and the wrapper's `Ok(false)`.
    #[tokio::test]
    async fn a_localpart_already_registered_is_in_use_and_the_wrapper_says_false() {
        let (client, handle) =
            spawn_localpart_mock(localpart_refused("M_USER_IN_USE", "User ID already taken."))
                .await;

        assert_eq!(
            client.localpart_status("k3f9x2q7ab4d8m1p").await.unwrap(),
            LocalpartStatus::InUse
        );
        assert!(
            !client
                .is_localpart_available("k3f9x2q7ab4d8m1p")
                .await
                .unwrap(),
            "M_USER_IN_USE is the only errcode that may become Ok(false)"
        );
        handle.abort();
    }

    /// **The central invariant.** A localpart Synapse refuses as unusable must
    /// never be reported as an existing account — not as
    /// [`LocalpartStatus::InUse`], and not as the wrapper's `Ok(false)`.
    ///
    /// The real-world trigger, confirmed live on dev: a long DID —
    /// `did:peer:2` runs to ~287 characters — derives a LEGACY localpart
    /// (`did-peer-2.ez6lsp…`) whose `@localpart:server` form is past Synapse's
    /// `MAX_USERID_LENGTH` of 255. `RegistrationHandler.check_username` then
    /// raises `400 M_INVALID_USERNAME`, and under the old any-4xx-is-taken
    /// mapping `localpart::resolve_identity` read that as "a grandfathered
    /// account already lives here" and stopped looking — for an account that
    /// cannot exist, because Synapse will not let it.
    ///
    /// A **plain `assert!(matches!(…))`** on the enum is not enough on its own;
    /// the wrapper is where callers actually read the answer, so the `Err`
    /// assertion below is the one that has to hold.
    #[tokio::test]
    async fn an_unusable_localpart_is_never_reported_as_taken() {
        let (client, handle) = spawn_localpart_mock(localpart_refused(
            "M_INVALID_USERNAME",
            "User ID may not be longer than 255 characters",
        ))
        .await;

        let status = client.localpart_status("did-peer-2.ez6lsp…").await.unwrap();
        assert_eq!(
            status,
            LocalpartStatus::Unusable {
                errcode: "M_INVALID_USERNAME".to_string(),
                message: "User ID may not be longer than 255 characters".to_string(),
            }
        );
        assert_ne!(
            status,
            LocalpartStatus::InUse,
            "an over-long localpart is refused, NOT occupied"
        );

        let err = client
            .is_localpart_available("did-peer-2.ez6lsp…")
            .await
            .expect_err(
                "the wrapper has no honest bool for `Unusable` — it MUST be an Err, never the \
                 Ok(false) that invents an account",
            )
            .to_string();
        assert!(
            err.contains("M_INVALID_USERNAME"),
            "the error must name the errcode so the cause is diagnosable: {err}"
        );
        assert!(
            err.contains("NOT an existing account"),
            "the error must say what it is not, since the old answer said the opposite: {err}"
        );
        handle.abort();
    }

    /// `M_EXCLUSIVE` (an appservice-reserved namespace) is another refusal, and
    /// lands in the same variant. No account exists there either.
    #[tokio::test]
    async fn an_appservice_reserved_localpart_is_unusable_not_in_use() {
        let (client, handle) = spawn_localpart_mock(localpart_refused(
            "M_EXCLUSIVE",
            "This user ID is reserved by an application service.",
        ))
        .await;

        let status = client.localpart_status("_bridge_alice").await.unwrap();
        assert!(
            matches!(&status, LocalpartStatus::Unusable { errcode, .. } if errcode == "M_EXCLUSIVE"),
            "expected Unusable{{M_EXCLUSIVE}}, got {status:?}"
        );
        assert_ne!(status, LocalpartStatus::InUse);
        assert!(
            client
                .is_localpart_available("_bridge_alice")
                .await
                .is_err(),
            "an appservice namespace is not an account the wrapper may report as taken"
        );
        handle.abort();
    }

    /// A 400 whose body carries no `errcode`, and a 400 whose body is not JSON
    /// at all, are both INDETERMINATE: an `Err`, never `InUse` and (since
    /// 2026-09-13) never `Unusable` either.
    ///
    /// **Retargeted, not weakened.** This test used to assert `Unusable` for
    /// both shapes. The invariant it was written to protect — *a refusal we
    /// cannot read must never become "an account exists"* — is unchanged and is
    /// still asserted explicitly below; what changed is that `Unusable` is no
    /// longer an acceptable place to put an unreadable answer, because
    /// [`crate::localpart::resolve_identity`] acts on `Unusable` by abandoning
    /// the user's legacy localpart. A body we cannot read is evidence of
    /// nothing, and must produce no verdict at all.
    #[tokio::test]
    async fn a_refusal_we_cannot_parse_is_indeterminate_never_in_use_and_never_unusable() {
        // (a) valid JSON, no `errcode`.
        let (client, handle) = spawn_localpart_mock((
            axum::http::StatusCode::BAD_REQUEST,
            json!({"error": "something went wrong"}).to_string(),
        ))
        .await;
        let status = client.localpart_status("whoever").await;
        assert_ne!(
            status.as_ref().ok(),
            Some(&LocalpartStatus::InUse),
            "a body with no errcode proves nothing — above all not that an account exists"
        );
        assert!(
            !matches!(status.as_ref().ok(), Some(LocalpartStatus::Unusable { .. })),
            "nor that Synapse refuses the name: `Unusable` is an errcode allowlist, and \
             `resolve_identity` abandons the legacy localpart on it"
        );
        let err = status
            .expect_err("an unreadable 4xx is indeterminate, not a verdict")
            .to_string();
        assert!(
            err.contains(NO_ERRCODE),
            "the error must name the MISSING errcode, not omit it: {err}"
        );
        assert!(
            err.contains("INDETERMINATE"),
            "and must say it is not a verdict, in as many words: {err}"
        );
        assert!(client.is_localpart_available("whoever").await.is_err());
        handle.abort();

        // (b) not JSON at all — an HTML error page from a proxy in the way.
        let (client, handle) = spawn_localpart_mock((
            axum::http::StatusCode::BAD_REQUEST,
            "<html><body>400 Bad Request</body></html>".to_string(),
        ))
        .await;
        let status = client.localpart_status("whoever").await;
        assert_ne!(status.as_ref().ok(), Some(&LocalpartStatus::InUse));
        assert!(!matches!(
            status.as_ref().ok(),
            Some(LocalpartStatus::Unusable { .. })
        ));
        let err = status
            .expect_err("a non-JSON body is indeterminate too")
            .to_string();
        assert!(
            err.contains("400 Bad Request"),
            "the raw body must survive into the error as the only diagnosis there is: {err}"
        );
        assert!(client.is_localpart_available("whoever").await.is_err());
        handle.abort();
    }

    /// **The 2026-09-13 regression, at the client layer.** A `404 M_NOT_FOUND`
    /// — what a reverse proxy answers for a route it does not serve, and what
    /// Synapse answers for an unrecognised request — is an `Err`, NOT
    /// [`LocalpartStatus::Unusable`].
    ///
    /// It is the difference between "this homeserver will not allow an account
    /// under this name" and "we never reached the homeserver". Classifying it
    /// as `Unusable` let [`crate::localpart::resolve_identity`] fall through to
    /// the modern localpart for a user whose legacy account genuinely exists —
    /// severing them permanently (Synapse has no rename API) and publishing a
    /// second signed `io.inblock.did` assertion under the new account
    /// (2026-09-10 audit, **D4**). The end-to-end proof is
    /// `crate::localpart::resolve_identity_tests::a_proxy_404_never_severs_a_grandfathered_account_onto_the_modern_localpart`.
    #[tokio::test]
    async fn a_proxy_404_is_indeterminate_never_unusable_and_never_in_use() {
        let (client, handle) = spawn_localpart_mock((
            axum::http::StatusCode::NOT_FOUND,
            json!({"errcode": "M_NOT_FOUND", "error": "Unrecognized request"}).to_string(),
        ))
        .await;

        let status = client.localpart_status("k3f9x2q7ab4d8m1p").await;
        assert!(
            !matches!(status.as_ref().ok(), Some(LocalpartStatus::Unusable { .. })),
            "a 404 says the ROUTE is missing, not that the NAME is refused — and \
             `resolve_identity` abandons a grandfathered account on `Unusable`"
        );
        assert_ne!(status.as_ref().ok(), Some(&LocalpartStatus::InUse));

        let err = status
            .expect_err("a 404 from in front of Synapse is indeterminate")
            .to_string();
        assert!(
            err.contains("404"),
            "the status must be in the message: {err}"
        );
        assert!(
            err.contains("M_NOT_FOUND"),
            "and so must the errcode it refused to act on: {err}"
        );
        assert!(
            err.contains("INDETERMINATE"),
            "and it must say the answer is not a verdict: {err}"
        );
        assert!(client
            .is_localpart_available("k3f9x2q7ab4d8m1p")
            .await
            .is_err());
        handle.abort();
    }

    /// A `429 M_LIMIT_EXCEEDED` is INDETERMINATE: being rate-limited is a fact
    /// about the caller, never a fact about the localpart.
    ///
    /// The damaging misreading is `Unusable`, because that is the one a caller
    /// acts on destructively — and rate limiting is the most ordinary transient
    /// fault a homeserver produces, so it would fire on healthy accounts under
    /// load rather than in some exotic misconfiguration.
    #[tokio::test]
    async fn a_rate_limited_probe_is_indeterminate_never_a_verdict_about_the_localpart() {
        let (client, handle) = spawn_localpart_mock((
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            json!({"errcode": "M_LIMIT_EXCEEDED", "error": "Too Many Requests",
                   "retry_after_ms": 2000})
            .to_string(),
        ))
        .await;

        let status = client.localpart_status("k3f9x2q7ab4d8m1p").await;
        assert!(!matches!(
            status.as_ref().ok(),
            Some(LocalpartStatus::Unusable { .. })
        ));
        assert_ne!(status.as_ref().ok(), Some(&LocalpartStatus::InUse));
        let err = status
            .expect_err("a rate limit is not an answer about the name")
            .to_string();
        assert!(
            err.contains("M_LIMIT_EXCEEDED") && err.contains("429"),
            "the error must carry both the errcode and the status: {err}"
        );
        assert!(client
            .is_localpart_available("k3f9x2q7ab4d8m1p")
            .await
            .is_err());
        handle.abort();
    }

    /// The allowlist itself, stated once as a table: exactly three errcodes
    /// produce a verdict, and every other shape produces none.
    ///
    /// Drives [`classify_localpart_refusal`] directly, so the rule is pinned
    /// independently of any HTTP plumbing — and so a future edit that adds a
    /// fourth errcode has to change a test that spells out what the allowlist
    /// is for, rather than one that merely happens to fail.
    #[test]
    fn exactly_three_errcodes_produce_a_verdict_and_every_other_shape_produces_none() {
        let verdict = |errcode: &str| {
            classify_localpart_refusal(&json!({"errcode": errcode, "error": "…"}).to_string())
        };

        assert_eq!(
            verdict("M_USER_IN_USE"),
            Some(LocalpartStatus::InUse),
            "the only errcode that means an account is there"
        );
        for refused in ["M_INVALID_USERNAME", "M_EXCLUSIVE"] {
            assert!(
                matches!(verdict(refused), Some(LocalpartStatus::Unusable { ref errcode, .. })
                    if errcode == refused),
                "{refused} is a PROVEN refusal and must stay `Unusable` — it is what makes \
                 `resolve_identity`'s fall-through safe"
            );
        }

        // Everything else proves nothing. `M_FORBIDDEN` is here for the record
        // only: 401/403 never reach this function, because `localpart_status`
        // bails on them before the 4xx branch.
        for indeterminate in [
            "M_NOT_FOUND",
            "M_LIMIT_EXCEEDED",
            "M_UNKNOWN",
            "M_FORBIDDEN",
            "M_MISSING_PARAM",
            "M_SOMETHING_WE_HAVE_NEVER_SEEN",
        ] {
            assert_eq!(
                verdict(indeterminate),
                None,
                "{indeterminate} tells us nothing about the localpart, so it must produce \
                 no verdict at all — above all not `Unusable`"
            );
        }

        // The unreadable shapes, for completeness: no errcode, and no JSON.
        assert_eq!(classify_localpart_refusal(r#"{"error":"eh"}"#), None);
        assert_eq!(classify_localpart_refusal("<html>502</html>"), None);
        assert_eq!(classify_localpart_refusal(""), None);
    }

    /// **A rejected MAS shared secret is an `Err`, and must never become a
    /// verdict about the localpart.**
    ///
    /// `assert_request_is_from_mas` raises **403** ("This endpoint must only be
    /// called by MAS") before `check_username` runs, so the response carries no
    /// information about the localpart whatsoever. 403 is a client error, and
    /// the pre-2026-09-12 `is_localpart_available` returned `Ok(false)` for
    /// every client error — which meant a rotated or mistyped secret silently
    /// reported **every localpart on the homeserver as taken**, turning off
    /// new-account detection with no error anywhere.
    #[tokio::test]
    async fn a_rejected_mas_secret_is_an_error_never_a_verdict_about_the_localpart() {
        for status in [
            axum::http::StatusCode::FORBIDDEN,
            axum::http::StatusCode::UNAUTHORIZED,
        ] {
            let (client, handle) = spawn_localpart_mock((
                status,
                json!({"errcode": "M_FORBIDDEN", "error": "This endpoint must only be called by MAS"})
                    .to_string(),
            ))
            .await;

            let err = client
                .localpart_status("k3f9x2q7ab4d8m1p")
                .await
                .expect_err("a rejected credential is not an answer about the localpart")
                .to_string();
            assert!(
                err.contains("authentication failed"),
                "the message must name this as an AUTH failure, not a localpart verdict: {err}"
            );
            assert!(
                err.contains("MAS shared secret"),
                "and must point the operator at the credential to fix: {err}"
            );
            assert!(
                err.contains("says NOTHING about whether"),
                "and must explicitly disclaim the verdict reading: {err}"
            );
            assert!(
                client
                    .is_localpart_available("k3f9x2q7ab4d8m1p")
                    .await
                    .is_err(),
                "the wrapper must propagate the auth failure, never degrade it to Ok(false) \
                 (= InUse), which is exactly what the old any-4xx mapping did"
            );
            handle.abort();
        }
    }

    /// A 5xx stays a hard error — unchanged from before the three-way split.
    #[tokio::test]
    async fn a_server_error_from_the_availability_probe_stays_an_error() {
        let (client, handle) = spawn_localpart_mock((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            json!({"errcode": "M_UNKNOWN", "error": "Internal server error"}).to_string(),
        ))
        .await;

        let err = client
            .localpart_status("k3f9x2q7ab4d8m1p")
            .await
            .expect_err("a 500 is not a verdict either")
            .to_string();
        assert!(
            err.contains("500"),
            "the status must be in the message: {err}"
        );
        assert!(client
            .is_localpart_available("k3f9x2q7ab4d8m1p")
            .await
            .is_err());
        handle.abort();
    }

    // -- query_user ---------------------------------------------------------

    /// `404 "User not found"` is `Ok(None)` — the new-identity case — and not
    /// an error.
    ///
    /// The distinction matters because `Ok(None)` and `Err` route to opposite
    /// decisions in [`crate::webauthn::reject_if_deactivated`]: absent means
    /// "nothing to gate", an error means "could not check".
    #[tokio::test]
    async fn query_user_reports_an_absent_account_as_ok_none_not_an_error() {
        let (client, _log, handle) = spawn_mock_synapse(
            MockReplies::new(axum::http::StatusCode::NOT_FOUND)
                .body(json!({"errcode": "M_NOT_FOUND", "error": "User not found"})),
        )
        .await;

        assert!(
            client.query_user("nobody").await.unwrap().is_none(),
            "a 404 from query_user is the absent-account case, not a failure"
        );
        handle.abort();
    }

    /// A 200 parses into [`MasUserInfo`], including the `is_deactivated` flag
    /// the sign-in gate keys on.
    #[tokio::test]
    async fn query_user_parses_the_mas_payload_including_is_deactivated() {
        let (client, _log, handle) =
            spawn_mock_synapse(MockReplies::new(axum::http::StatusCode::OK).body(json!({
                "user_id": "@k3f9x2q7ab4d8m1p:inblock.io",
                "display_name": "Quiet Meadow",
                "avatar_url": null,
                "is_suspended": false,
                "is_deactivated": true,
            })))
            .await;

        let info = client
            .query_user("k3f9x2q7ab4d8m1p")
            .await
            .unwrap()
            .expect("a 200 must parse into Some(MasUserInfo)");
        assert_eq!(info.user_id, "@k3f9x2q7ab4d8m1p:inblock.io");
        assert_eq!(info.display_name.as_deref(), Some("Quiet Meadow"));
        assert!(
            info.is_deactivated,
            "the deactivation gate reads this field; a default-false parse would open it"
        );
        assert!(
            !info.is_suspended,
            "suspension is parsed but is not a login gate"
        );
        handle.abort();
    }

    // -- room_state (guest room audit, S2a) ----------------------------------

    /// A body no log line and no error may ever carry.
    const ROOM_SECRET: &str = "Board-meeting-of-Erika-Mustermann";

    #[tokio::test]
    async fn room_state_wire_shape_and_parse() {
        let state = json!({"state": [
            {"type": "m.room.name", "state_key": "", "sender": "@h:example.org",
             "content": {"name": ROOM_SECRET}}
        ]});
        let (client, log, handle) =
            spawn_mock_synapse(MockReplies::new(axum::http::StatusCode::OK).body(state)).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };

        let logs = siwx_oidc::test_support::LogCapture::start();
        let events = client
            .room_state("!abc:example.org")
            .await
            .expect("a 200 is Ok")
            .expect("a 200 is Some");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["content"]["name"], ROOM_SECRET);

        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "one read, got {recorded:?}");
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(
            recorded[0].path, "/_synapse/admin/v1/rooms/%21abc%3Aexample.org/state",
            "the room id is ONE percent-encoded path segment"
        );
        let token = recorded[0]
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
            .expect("a bearer token");
        assert!(
            token.starts_with(ADMIN_TOKEN_PREFIX),
            "a minted admin token"
        );
        let out = logs.output();
        assert!(out.contains("room_state read"), "the read is logged: {out}");
        assert!(!out.contains(ROOM_SECRET), "no body in the log: {out}");
        handle.abort();
    }

    #[tokio::test]
    async fn room_state_unknown_room_is_none() {
        let (client, _log, handle) =
            spawn_mock_synapse(MockReplies::new(axum::http::StatusCode::NOT_FOUND)).await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };
        assert!(client.room_state("!gone").await.unwrap().is_none());
        handle.abort();
    }

    #[tokio::test]
    async fn room_state_failure_logs_and_returns_no_body() {
        let (client, _log, handle) = spawn_mock_synapse(
            MockReplies::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                .body(json!({"error": ROOM_SECRET})),
        )
        .await;
        let Some(client) = with_redis_mint(client).await else {
            handle.abort();
            return;
        };
        let logs = siwx_oidc::test_support::LogCapture::start();
        let err = client
            .room_state("!abc:example.org")
            .await
            .expect_err("a 500 is Err");
        let out = logs.output();
        assert!(
            out.contains("room_state failed"),
            "the failure is logged: {out}"
        );
        assert!(!out.contains(ROOM_SECRET), "no body in the log: {out}");
        assert!(
            !format!("{err:#}").contains(ROOM_SECRET),
            "no body in the error"
        );
        handle.abort();
    }

    // -- deleting a room ------------------------------------------------------

    const DOOMED: &str = "!abc:example.org";
    const DOOMED_PATH: &str = "%21abc%3Aexample.org";

    /// One reply of the room mock: status, body, and how long it waits first.
    type RoomReply = (u16, serde_json::Value, std::time::Duration);

    fn reply(status: u16, body: serde_json::Value) -> RoomReply {
        (status, body, std::time::Duration::ZERO)
    }

    /// A mock that answers the replies in order (the last one repeats) and records
    /// every request except the admin mint's existence probe.
    async fn room_mock(
        replies: Vec<RoomReply>,
    ) -> Option<(
        SynapseClient,
        std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
        tokio::task::JoinHandle<()>,
    )> {
        use axum::extract::Request;
        use axum::response::IntoResponse;
        use std::sync::{Arc, Mutex};

        let log: Arc<Mutex<Vec<RecordedRequest>>> = Arc::default();
        let seen = log.clone();
        let app = axum::Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::Json(json!({"errcode": "M_USER_IN_USE", "error": "taken"})),
                    )
                }),
            )
            .fallback(move |req: Request| {
                let (seen, replies) = (seen.clone(), replies.clone());
                async move {
                    let method = req.method().to_string();
                    let path = req.uri().path().to_string();
                    let authorization = req
                        .headers()
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let bytes = axum::body::to_bytes(req.into_body(), 64 * 1024)
                        .await
                        .unwrap_or_default();
                    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                    let n = {
                        let mut seen = seen.lock().unwrap();
                        seen.push(RecordedRequest {
                            method,
                            path,
                            authorization,
                            body,
                        });
                        seen.len() - 1
                    };
                    let (status, body, wait) = replies[n.min(replies.len() - 1)].clone();
                    tokio::time::sleep(wait).await;
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        body.to_string(),
                    )
                        .into_response()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral mock-synapse port");
        let addr = listener.local_addr().expect("mock-synapse local_addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock-synapse");
        });
        let client = SynapseClient::new(&format!("http://{addr}"), "shared-secret");
        match with_redis_mint(client).await {
            Some(client) => Some((client, log, handle)),
            None => {
                handle.abort();
                None
            }
        }
    }

    #[tokio::test]
    async fn room_delete_details_wire_shape_unknown_and_other_404() {
        let Some((client, log, handle)) = room_mock(vec![
            reply(200, json!({"room_id": DOOMED, "name": ROOM_SECRET})),
            reply(
                404,
                json!({"errcode": "M_NOT_FOUND", "error": "Room not found"}),
            ),
            reply(
                404,
                json!({"errcode": "M_UNRECOGNIZED", "error": ROOM_SECRET}),
            ),
            reply(500, json!({"error": ROOM_SECRET})),
        ])
        .await
        else {
            return;
        };
        let logs = siwx_oidc::test_support::LogCapture::start();
        let details = client.room_details(DOOMED).await.unwrap().unwrap();
        assert_eq!(details["room_id"], DOOMED);
        assert!(client.room_details(DOOMED).await.unwrap().is_none());
        for _ in 0..2 {
            let err = client.room_details(DOOMED).await.expect_err("is Err");
            assert!(!format!("{err:#}").contains(ROOM_SECRET));
        }
        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(
            recorded[0].path,
            format!("/_synapse/admin/v1/rooms/{DOOMED_PATH}")
        );
        let out = logs.output();
        assert!(out.contains("room_details failed"), "{out}");
        assert!(!out.contains(ROOM_SECRET), "no body in the log: {out}");
        assert!(!out.contains("abc"), "no room id in the log: {out}");
        handle.abort();
    }

    #[tokio::test]
    async fn room_joined_count_is_the_live_list_or_an_error() {
        let Some((client, log, handle)) = room_mock(vec![
            reply(200, json!({"members": ["@a:x", "@b:x"], "total": 2})),
            reply(200, json!({"members": [], "total": 0})),
            reply(
                404,
                json!({"errcode": "M_NOT_FOUND", "error": "Room not found"}),
            ),
            reply(404, json!({"errcode": "M_UNRECOGNIZED"})),
            reply(200, json!({"members": ["@a:x"], "total": 0})),
            reply(200, json!({"members": []})),
            reply(200, json!({"total": 0})),
            reply(502, json!({})),
        ])
        .await
        else {
            return;
        };
        assert_eq!(client.room_joined_count(DOOMED).await.unwrap(), Some(2));
        assert_eq!(client.room_joined_count(DOOMED).await.unwrap(), Some(0));
        assert_eq!(client.room_joined_count(DOOMED).await.unwrap(), None);
        for odd in ["other 404", "total differs", "no total", "no list", "502"] {
            assert!(client.room_joined_count(DOOMED).await.is_err(), "{odd}");
        }
        assert_eq!(
            log.lock().unwrap()[0].path,
            format!("/_synapse/admin/v1/rooms/{DOOMED_PATH}/members")
        );
        handle.abort();
    }

    #[tokio::test]
    async fn room_delete_leave_and_purge_wire_shape() {
        let Some((client, log, handle)) = room_mock(vec![
            reply(200, json!({"delete_id": "d1"})),
            reply(200, json!({"delete_id": "d2"})),
        ])
        .await
        else {
            return;
        };
        let room = ErasableRoom::for_test(DOOMED);
        let id = client.start_room_delete(&room, DeleteKind::Leave).await;
        assert_eq!(id.unwrap(), "d1");
        let id = client.start_room_delete(&room, DeleteKind::Purge).await;
        assert_eq!(id.unwrap(), "d2");
        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        for (request, purge) in recorded.iter().zip([false, true]) {
            assert_eq!(request.method, "DELETE");
            assert_eq!(
                request.path,
                format!("/_synapse/admin/v2/rooms/{DOOMED_PATH}")
            );
            // Exactly these two fields: never force_purge.
            assert_eq!(request.body, json!({"block": false, "purge": purge}));
        }
        handle.abort();
    }

    #[tokio::test]
    async fn room_delete_is_sent_once_on_500_502_and_429() {
        for status in [500, 502, 429, 400, 404] {
            let Some((client, log, handle)) = room_mock(vec![reply(
                status,
                json!({"errcode": "M_UNKNOWN", "error": ROOM_SECRET}),
            )])
            .await
            else {
                return;
            };
            let room = ErasableRoom::for_test(DOOMED);
            let err = client
                .start_room_delete(&room, DeleteKind::Purge)
                .await
                .expect_err("is Err");
            assert!(err.to_string().contains(&status.to_string()), "{err}");
            assert!(!format!("{err:#}").contains(ROOM_SECRET));
            assert_eq!(log.lock().unwrap().len(), 1, "status {status}");
            handle.abort();
        }
    }

    #[tokio::test]
    async fn room_delete_is_sent_once_on_a_timeout() {
        let Some((mut client, log, handle)) = room_mock(vec![(
            200,
            json!({"delete_id": "late"}),
            std::time::Duration::from_secs(3),
        )])
        .await
        else {
            return;
        };
        client.http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let room = ErasableRoom::for_test(DOOMED);
        let err = client
            .start_room_delete(&room, DeleteKind::Leave)
            .await
            .expect_err("a timeout is Err");
        // A caller may log the error: it must not carry the URL with the room id.
        assert!(!format!("{err:#} {err:?}").contains("abc"), "{err:?}");
        assert_eq!(log.lock().unwrap().len(), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn room_delete_is_sent_again_only_after_a_new_token() {
        for (status, body) in [
            (401, json!({"errcode": "M_UNKNOWN_TOKEN"})),
            (500, json!({"error": MAS_USER_NOT_FOUND})),
        ] {
            let Some((client, log, handle)) = room_mock(vec![
                reply(status, body),
                reply(200, json!({"delete_id": "d1"})),
            ])
            .await
            else {
                return;
            };
            let room = ErasableRoom::for_test(DOOMED);
            let id = client.start_room_delete(&room, DeleteKind::Purge).await;
            assert_eq!(id.unwrap(), "d1");
            let recorded = log.lock().unwrap().clone();
            assert_eq!(recorded.len(), 2, "status {status}");
            assert_ne!(recorded[0].authorization, recorded[1].authorization);
            handle.abort();
        }
    }

    #[tokio::test]
    async fn room_delete_tasks_parse_and_404_is_no_task() {
        let Some((client, log, handle)) = room_mock(vec![
            reply(
                200,
                json!({"results": [
                    {"delete_id": "a", "status": "complete", "shutdown_room":
                        {"kicked_users": [], "failed_to_kick_users": ["@x:h", "@y:h"]}},
                    {"delete_id": "b", "status": "active", "shutdown_room": null},
                    {"delete_id": "c", "status": "scheduled"},
                    {"delete_id": "d", "status": "failed", "error": "x"},
                    {"delete_id": "e", "status": "cancelled"},
                    {"delete_id": "f", "status": "something_new"},
                ]}),
            ),
            reply(
                404,
                json!({"errcode": "M_NOT_FOUND", "error": "No delete task"}),
            ),
            reply(404, json!({"errcode": "M_UNRECOGNIZED"})),
            reply(500, json!({"error": ROOM_SECRET})),
        ])
        .await
        else {
            return;
        };
        let logs = siwx_oidc::test_support::LogCapture::start();
        let tasks = client.room_delete_tasks(DOOMED).await.unwrap();
        let got: Vec<_> = tasks
            .iter()
            .map(|t| (t.delete_id.as_str(), t.status, t.failed_to_kick_users))
            .collect();
        use DeleteStatus::*;
        assert_eq!(
            got,
            [
                ("a", Complete, 2),
                ("b", Active, 0),
                ("c", Scheduled, 0),
                ("d", Failed, 0),
                ("e", Cancelled, 0),
                ("f", Other, 0),
            ]
        );
        assert!(client.room_delete_tasks(DOOMED).await.unwrap().is_empty());
        // Any other 404 says nothing about tasks.
        assert!(client.room_delete_tasks(DOOMED).await.is_err());
        let err = client.room_delete_tasks(DOOMED).await.expect_err("is Err");
        assert!(!format!("{err:#}").contains(ROOM_SECRET));
        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(
            recorded[0].path,
            format!("/_synapse/admin/v2/rooms/{DOOMED_PATH}/delete_status")
        );
        let out = logs.output();
        assert!(!out.contains(ROOM_SECRET), "no body in the log: {out}");
        assert!(!out.contains("abc"), "no room id in the log: {out}");
        handle.abort();
    }

    #[tokio::test]
    async fn room_delete_takes_a_job_only_once_its_leave_is_asked() {
        use siwx_oidc::db::meeting_delete::{create, get, mark_asked, Created, NewJob};
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let id = uuid::Uuid::new_v4().simple().to_string();
        let room = format!("!{id}:example.org");
        let new = NewJob {
            room_id: &room,
            caller: &id,
            creator: "@host:example.org",
        };
        let Created::New(job) = create(&db, &new).await.unwrap() else {
            panic!("a new room");
        };
        assert!(ErasableRoom::from_job(&job).is_none());
        assert!(mark_asked(&db, &room, job.id()).await.unwrap());
        let job = get(&db, &room).await.unwrap().unwrap();
        assert_eq!(ErasableRoom::from_job(&job).unwrap().room_id(), room);
    }
}
