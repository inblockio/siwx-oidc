// Portions of this file are derived from siwe-oidc (https://github.com/spruceid/siwe-oidc),
// Copyright Spruce Systems, Inc. and contributors, used under the Apache License 2.0.
// Modified by inblock.io assets GmbH. See NOTICE.

use anyhow::Result;
use async_trait::async_trait;
use chrono::{offset::Utc, DateTime};
use openidconnect::{
    core::{
        CoreApplicationType, CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey,
        CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreResponseType,
        CoreSubjectIdentifierType,
    },
    registration::{
        AdditionalClientMetadata, ClientMetadata, ClientRegistrationResponse,
        EmptyAdditionalClientRegistrationResponse,
    },
    Nonce, PostLogoutRedirectUrl, RegistrationAccessToken,
};
use serde::{Deserialize, Serialize};
use url::Url;

pub mod grant;
pub mod guest_invites;
pub mod guest_records;
pub mod meeting_delete;
pub mod outbox;
mod redis;
pub mod seal;
pub mod tokens;
pub use self::redis::{device_has_live_grant_on, RedisClient, REDIS_RESPONSE_TIMEOUT};

const KV_CLIENT_PREFIX: &str = "clients";
/// Redis SET of the client ids written from `default_clients`, so the next start can
/// delete the ones the configuration no longer names. A plain key, outside `clients/`.
/// Every client records in it except a test's, which names a set of its own
/// ([`RedisClient::with_static_clients_key`]).
const KV_STATIC_CLIENTS_KEY: &str = "clients:static";

// Credentials a client holds are stored only as their SHA-256 digest
// ([`tokens::digest`]): authorization codes `code/{digest}`, login sessions
// `session/{digest}`, device codes `device_code/{digest}`, user codes
// `user_code/{digest}`, CAIP-122 nonces `caip122/{category}/{digest}` and
// WebAuthn ceremony state under [`Ceremony`]. Each prefix differs from the
// legacy one it replaces, so the legacy read below can never reach a digest
// entry: a client presenting a stored digest as its credential reads
// `codes/{digest}`, which nothing writes.
const KV_CODE_DIGEST_PREFIX: &str = "code";
const KV_SESSION_DIGEST_PREFIX: &str = "session";
const KV_DEVICE_CODE_DIGEST_PREFIX: &str = "device_code";
const KV_USER_CODE_DIGEST_PREFIX: &str = "user_code";
const KV_CAIP122_NONCE_DIGEST_PREFIX: &str = "caip122";

// The raw-keyed layout of the builds before digest keys. Entries in it are
// read, and used once, for their remaining lifetime (codes and sessions 300 s,
// device codes 1800 s, nonces 300 s, ceremonies 120 s) and never written anew.
// TODO(remove one release after Phase 2b): the legacy reads.
const KV_SESSION_PREFIX: &str = "sessions";
const KV_CODE_PREFIX: &str = "codes";
const KV_LEGACY_DEVICE_CODE_PREFIX: &str = "device_codes";
const KV_LEGACY_USER_CODE_PREFIX: &str = "user_codes";
/// Legacy token entries `token/{raw}`, written by builds before the grant record
/// and only read and deleted now (see [`DBClient::set_token`]).
const KV_TOKEN_PREFIX: &str = "token";
/// Legacy secondary index: a Redis SET of `token/{raw}` keys per
/// `(username, device_id)`, which builds before the grant record kept so
/// revocation was an atomic O(members) delete (S3-3 / H3 fix). Revocation still
/// sweeps it; the lift of a legacy refresh token removes its member.
const KV_DEVICE_TOKEN_IDX_PREFIX: &str = "idx:user_device";
/// Short-lived tombstone marking a `(username, device_id)` as just-revoked, so an
/// in-flight refresh that completes right after the sweep cannot leave a survivor
/// (S3-3 / H3 fix). Checked by the rotation and lift scripts (`db::grant`).
const KV_DEVICE_TOMBSTONE_PREFIX: &str = "tombstone:device";
/// Durable deleted-id marker `deleted:device/{localpart lowercased}/{device_id}`
/// (SS4 flag 2, `refuse_deleted_device_ids`, 8.12): planted by every siwx-oidc
/// delete path after Synapse deleted the device, with the delete time in Unix ms
/// (Redis `TIME`) as its value and `deleted_device_marker_ttl_secs` as its TTL; a
/// sign-in naming the id is refused while it lives. Distinct from the 900 s
/// tombstone above, which the rotation and lift scripts read.
pub const KV_DELETED_DEVICE_PREFIX: &str = "deleted:device";
/// Per-user tombstone that builds before the user epoch (I9) planted at
/// `logout/all`, deactivation and erasure. No build writes it any more; the
/// rotation and lift scripts (`db::grant`) still read it so one a previous
/// build planted refuses for the rest of its lifetime. TODO(remove one release
/// after Phase 3): the read, and this key.
const KV_USER_TOMBSTONE_PREFIX: &str = "tombstone:user";
/// Durable erasure markers: `erased:user/{localpart}` and
/// `erased:did/{hex(sha256(canonical DID))}`, written with NO TTL before an
/// account is erased and checked before any reactivation. They are what makes
/// an erasure final: Synapse's `reactivate_user` (1.161.0) clears its own erased
/// flag and recreates the profile row, and `query_user` does not report erasure.
/// The DID is stored as a hash so an erased account leaves no DID in cleartext.
const KV_ERASED_USER_PREFIX: &str = "erased:user";
const KV_ERASED_DID_PREFIX: &str = "erased:did";
/// Legacy prefix for server-issued, single-use CAIP-122 nonces (C1), now stored
/// under `caip122/{category}/{digest}`. Used by the device-approval and account
/// CAIP-122 paths, which (unlike the login path) have no session to carry the
/// nonce: it is minted on a dedicated GET and consumed on submit. The stored
/// value is the operation context the nonce is bound to.
const KV_CAIP122_NONCE_PREFIX: &str = "caip122_nonce";
/// TTL for a server-issued CAIP-122 device/account nonce (seconds). Long enough
/// for the user to read the page and complete a wallet signing prompt, short
/// enough to bound the replay window. Matches the auth-code lifetime.
pub const CAIP122_NONCE_TTL_SECS: u64 = 300; // 5 min
pub const ENTRY_LIFETIME: usize = 300; // 5min — auth codes must outlive redirect chains
pub const SESSION_LIFETIME: u64 = 300; // 5min
pub const CLIENT_LIFETIME: u64 = 30 * 24 * 3600; // 30 days
pub const SESSION_COOKIE_NAME: &str = "session";

/// Redis key prefix for the `webauthn:by_did/{did}` reverse index: a SET of the
/// `cred_id_b64` values registered/linked for a DID. Maintained at
/// `register_finish` / `link_finish` (SADD) and `purge_identity` (SREM), so a
/// login-time `get_passkeys_for_did` lookup is an O(members) SMEMBERS instead of
/// a full credential keyspace scan. Advisory: a read-only scan twin self-heals a
/// missing/stale index, so the index never becomes load-bearing for correctness.
pub const KV_WEBAUTHN_BY_DID_PREFIX: &str = "webauthn:by_did";

/// Redis key prefix for the short-lived scan marker the device approval page reads and
/// writes: `webauthn:no_passkey/{sha256(did)}` -> `scanning` while one request runs the
/// full credential scan for the DID (claimed atomically before the scan, so concurrent
/// requests do not each scan), then `1` for [`WEBAUTHN_NO_PASSKEY_TTL_SECS`] when the scan
/// found no passkey. While `1` lives, that page skips the scan for the DID. Nothing else
/// reads it, and a passkey registered or linked afterwards lands in `webauthn:by_did`,
/// which is read first.
pub const KV_WEBAUTHN_NO_PASSKEY_PREFIX: &str = "webauthn:no_passkey";

/// How long the "no passkey" marker lives (seconds): the longest a credential scan
/// for one DID is repeated on behalf of the unauthenticated device page.
pub const WEBAUTHN_NO_PASSKEY_TTL_SECS: u64 = 600;

/// Redis key prefix for the device page's per-code answer:
/// `device_passkey_offer/{sha256(user code)}` -> `offered`, `no_passkey` or `no_account`.
/// A separate key, never a field of the `DeviceCodeEntry`: writing the answer back into the
/// entry would race an approval and could undo it.
pub const KV_DEVICE_PASSKEY_OFFER_PREFIX: &str = "device_passkey_offer";

/// Redis key prefix for a stored passkey credential:
/// `webauthn:credential/{cred_id_b64}` -> the raw serialized `webauthn_rs::Passkey`
/// JSON. Written by `register_finish`/`link_finish` and rewritten on every login
/// (the sign counter lives INSIDE this blob, at `cred.counter`).
pub const KV_WEBAUTHN_CREDENTIAL_PREFIX: &str = "webauthn:credential";

/// Redis key prefix for an account link: `webauthn:link/{cred_id_b64}` -> a JSON
/// `{ primary_did, label }`. Owned and written by the binary's account-linking
/// ceremony (`link_start`/`link_finish`); nothing else may write it.
///
/// It is declared here because it is part of the credential **read** path, not
/// because ownership moves: a link OVERRIDES the DID derived from the passkey, so
/// any reader that resolves a credential's identity has to consult it or it will
/// silently attribute a linked credential to the wrong principal. Reading is not
/// owning. See [`crate::credential_migration`].
pub const KV_WEBAUTHN_LINK_PREFIX: &str = "webauthn:link";

/// The state of a WebAuthn ceremony between its start and its finish, keyed by
/// the digest of the ceremony id the client holds (the login `session` cookie,
/// the `session_id` the account re-auth start returns, or the device approval's
/// `device_passkey_{user_code}`). See [`RedisClient::put_ceremony_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ceremony {
    /// Registration or authentication: `webauthn:ceremony/{digest}`.
    Challenge,
    /// Linking a passkey to an account: `webauthn:link_ceremony/{digest}`.
    Link,
    /// Store-free unified login: the sign-up key hint stored with the login
    /// challenge, then the first assertion's pending recovery while a second
    /// assertion is awaited: `webauthn:unified_ceremony/{digest}`.
    Unified,
    /// Action + device_id bound to an `/account/passkey/start` `session_id`:
    /// `webauthn:account_binding/{digest}`.
    AccountBinding,
}

impl Ceremony {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Ceremony::Challenge => "webauthn:ceremony",
            Ceremony::Link => "webauthn:link_ceremony",
            Ceremony::Unified => "webauthn:unified_ceremony",
            Ceremony::AccountBinding => "webauthn:account_binding",
        }
    }

    /// Where a build before digest keys stored the same state, by raw id.
    pub(crate) fn legacy_prefix(self) -> &'static str {
        match self {
            Ceremony::Challenge => "webauthn:challenge",
            Ceremony::Link => "webauthn:link_challenge",
            Ceremony::Unified => "webauthn:unified_challenge",
            Ceremony::AccountBinding => "webauthn:account_binding_legacy",
        }
    }
}

/// Where builds before Phase 4 of the token rework kept the opaque login
/// user-session, by raw token: `user:session/{token}` -> DID. Read for the
/// remaining lifetime of such an entry ([`USER_SESSION_LIFETIME`]) and never
/// written anew; [`OwnSession::PickerHint`] keys it by digest now.
/// TODO(remove 30 days after Phase 4 is deployed): the legacy read and sweep.
pub const KV_USER_SESSION_PREFIX: &str = "user:session";
/// Where builds before Phase 4 kept the account-page session, by raw token.
/// Lives [`OwnSession::Account`]'s 600 s at most.
/// TODO(remove one release after Phase 4): the legacy read and sweep.
const KV_LEGACY_ACCOUNT_SESSION_PREFIX: &str = "account_session";

/// Per-DID index of the user's own sessions: `idx:own_sessions/{digest}`, the
/// digest of the canonical DID ([`crate::mxid::canonicalize`]), a sorted set of
/// the session keys with their expiry (Unix ms) as score. It is what lets
/// `logout/all`, deactivation and erasure end every own session of the user
/// without a keyspace scan.
pub const KV_OWN_SESSION_IDX_PREFIX: &str = "idx:own_sessions";

/// siwx-oidc's own browser sessions, each keyed by the digest of the cookie
/// value the browser holds (I1), like the credentials of Phase 2b:
///
/// - [`PickerHint`](Self::PickerHint): the `siwx_user` cookie, an OPAQUE random
///   token that scopes the passkey picker's `allowCredentials` on a returning
///   login (`siwx_user/{digest}` -> DID). A forged or guessed value is a Redis
///   miss and so a usernameless login (the enumeration-safety invariant).
/// - [`Account`](Self::Account): the `acct_session` cookie of the account page
///   (`acct_session/{digest}` -> the session JSON with its DID and CSRF token).
///
/// Both prefixes differ from the raw-keyed layout of earlier builds, so a
/// stored digest presented as a cookie matches nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnSession {
    PickerHint,
    Account,
}

impl OwnSession {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            OwnSession::PickerHint => "siwx_user",
            OwnSession::Account => "acct_session",
        }
    }

    /// Where a build before Phase 4 stored the same session, by raw token.
    pub(crate) fn legacy_prefix(self) -> &'static str {
        match self {
            OwnSession::PickerHint => KV_USER_SESSION_PREFIX,
            OwnSession::Account => KV_LEGACY_ACCOUNT_SESSION_PREFIX,
        }
    }

    /// The DID an entry of this kind is bound to, from its stored value.
    pub(crate) fn did_of(self, value: &str) -> Option<String> {
        match self {
            OwnSession::PickerHint => Some(value.to_string()),
            OwnSession::Account => serde_json::from_str::<serde_json::Value>(value)
                .ok()?
                .get("did")?
                .as_str()
                .map(str::to_string),
        }
    }
}

/// TTL for an opaque login user-session (seconds). Long enough that a returning
/// user's picker stays scoped across normal usage, bounded so a leaked token does
/// not scope forever. 30 days mirrors a typical "remember this device" horizon.
pub const USER_SESSION_LIFETIME: u64 = 30 * 24 * 3600; // 30 days

/// Lifetime of an access token (both modes).
pub const ACCESS_TOKEN_TTL: u64 = 300; // 5 minutes
/// Inactivity lifetime of a grant with a refresh token: it ends this long after
/// its last rotation (both modes).
pub const REFRESH_TOKEN_TTL: u64 = 7_776_000; // 90 days

/// The longest lifetime (`exp - iat`) an access token is ever written with: a
/// user access token lives [`ACCESS_TOKEN_TTL`] and a minted admin token at most
/// 900 s (`admin_token::ADMIN_TOKEN_TTL_MAX`, which a const assertion in that
/// module ties to this value). Every refresh token lives [`REFRESH_TOKEN_TTL`].
/// Read only by [`legacy_token_kind`].
pub const ACCESS_TOKEN_MAX_LIFETIME: i64 = 900;

const _: () = assert!(
    (ACCESS_TOKEN_TTL as i64) <= ACCESS_TOKEN_MAX_LIFETIME
        && ACCESS_TOKEN_MAX_LIFETIME < REFRESH_TOKEN_TTL as i64,
    "the lifetimes of the two token kinds must not overlap, or legacy_token_kind \
     cannot tell them apart"
);

/// The scope Synapse tests in `is_server_admin()`. Only a minted admin token
/// (an access token) ever carries it; see [`legacy_token_kind`].
pub const SYNAPSE_ADMIN_SCOPE: &str = "urn:synapse:admin:*";

/// TTL of the short-lived device tombstone, which device revocation plants
/// and the rotation and lift scripts (`grant::ROTATE_LUA`, `grant::LIFT_LUA`)
/// refuse a grant under (and of the user tombstone builds before the user
/// epoch planted, still read for one release).
/// Long enough to outlast a refresh that was in flight when a revoke sweep ran.
/// A lingering tombstone only makes a refresh refuse, and a fresh sign-in never
/// consults it.
pub const TOMBSTONE_TTL_SECS: u64 = 900; // 15 min

/// Default device code lifetime (RFC 8628 `expires_in`).
pub const DEVICE_CODE_LIFETIME: u64 = 1800; // 30 minutes
/// Minimum polling interval for device code grant (seconds).
pub const DEVICE_CODE_INTERVAL: u64 = 5;
/// The least a decided device code keeps of its lifetime: two poll intervals, so the
/// device collects an approval or a denial made in the code's last seconds.
pub const DEVICE_CODE_DECIDED_GRACE_SECS: u64 = 2 * DEVICE_CODE_INTERVAL;

#[derive(Clone, Serialize, Deserialize)]
pub struct CodeEntry {
    pub exchange_count: usize,
    /// The authenticated DID (e.g. `did:pkh:eip155:1:0x…`).
    pub did: String,
    pub nonce: Option<Nonce>,
    pub client_id: String,
    pub auth_time: DateTime<Utc>,
    /// PKCE code_challenge (S256-hashed verifier, base64url-encoded).
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// PKCE code_challenge_method. Only "S256" is accepted: /authorize rejects
    /// "plain", and /token refuses any stored method other than "S256".
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    /// Device ID generated during Synapse provisioning (MSC3861).
    #[serde(default)]
    pub device_id: Option<String>,
    /// The Matrix localpart `resolve_identity` resolved at `sign_in` time
    /// (grandfathered legacy, already-migrated modern, or a genuinely new
    /// modern identity — see `localpart::resolve_identity`). The
    /// `authorization_code` grant runs in a SEPARATE request from the sign_in
    /// that provisioned the account, so it reads this back rather than
    /// recomputing a localpart from `did` (which could otherwise land on the
    /// wrong scheme for a grandfathered account). `#[serde(default)]` so an
    /// entry written by a pre-migration build deserializes to `None`; callers
    /// fall back to `localpart::legacy_localpart(&did)` in that case — correct
    /// for every account that predates this field, since accounts that
    /// existed before grandfathering are, by definition, legacy accounts.
    #[serde(default)]
    pub localpart: Option<String>,
    /// The scope the authorization request asked for, exactly as `/authorize`
    /// bound it to the session. The token endpoint reads what was requested
    /// from here, never from the front channel. `#[serde(default)]` so a code
    /// written by an earlier build, which a new build reads for up to
    /// [`ENTRY_LIFETIME`], deserializes to `None`: the token endpoint then
    /// answers as it did before the scope travelled.
    #[serde(default)]
    pub scope: Option<String>,
    /// The class of the client the code was issued to: the branch `sign_in` took (a
    /// Matrix-class sign-in provisions a device, a generic-class one does not). `None` for a
    /// code written before the class was recorded, which a new build reads for up to
    /// [`ENTRY_LIFETIME`], so `#[serde(default)]`.
    #[serde(default)]
    pub client_class: Option<ClientClass>,
    /// The resource the authorization request named (RFC 8707), copied from
    /// the bound request. The exchange issues a grant for that resource only.
    /// `#[serde(default)]` so a code the previous build wrote reads as an
    /// ordinary one.
    #[serde(default)]
    pub resource: Option<String>,
}

/// Registration metadata this provider reads beyond OIDC Core client
/// registration: `post_logout_redirect_uris` (OpenID Connect RP-Initiated
/// Logout 1.0 §3.1), `backchannel_logout_uri` and
/// `backchannel_logout_session_required` (OpenID Connect Back-Channel Logout
/// 1.0 §2.2). Flattened into the registration document, so an entry written
/// before they existed reads with none, and a build that does not know them
/// ignores them.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct LogoutClientMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<PostLogoutRedirectUrl>>,
    /// Where a logout token is POSTed when one of the client's `oidc` grants
    /// is deleted. Checked by the SSRF guard at registration and at delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<Url>,
    /// The client requires a `sid` in every logout token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_session_required: Option<bool>,
}

impl AdditionalClientMetadata for LogoutClientMetadata {}

/// A client's registration: OIDC Core client metadata plus [`LogoutClientMetadata`].
pub type SiwxClientMetadata = ClientMetadata<
    LogoutClientMetadata,
    CoreApplicationType,
    CoreClientAuthMethod,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

/// The registration response, echoing [`LogoutClientMetadata`].
pub type SiwxClientRegistrationResponse = ClientRegistrationResponse<
    LogoutClientMetadata,
    EmptyAdditionalClientRegistrationResponse,
    CoreApplicationType,
    CoreClientAuthMethod,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

/// The class a client is registered with; `client_policy` holds the rules for each.
///
/// `Matrix` is the default for every client, dynamic registrations included, and is
/// what every client was before classes existed. `Generic` is settable only through
/// `default_clients`: it needs [`ClientEntry::allowed_scopes`], and start-up refuses a
/// Matrix or Synapse scope in them.
///
/// Test a class with an exhaustive `match`, never `==` or `!=`: a class added later must
/// make every such decision fail to compile instead of falling into the `else`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientClass {
    #[default]
    Matrix,
    Generic,
}

/// A client's registration. The client secret and the registration access
/// token are stored only as their SHA-256 digests ([`tokens::digest`]), and a
/// presented value is compared with them digest against digest
/// ([`ClientEntry::secret_matches`], [`ClientEntry::access_token_matches`]).
/// Both are random (16 and 11 alphanumeric characters from `POST /register`),
/// so an unsalted digest is enough; an operator-chosen `default_clients`
/// secret may be weak, but its plaintext sits in the configuration anyway.
///
/// Deserializes from the stored form (`secret_digest`, `access_token_digest`)
/// and from the form a build before digest keys stored and `default_clients`
/// still configures (`secret`, `access_token`, in the clear), which it digests
/// on the way in; it serializes only the digests. The member names differ on
/// purpose: a stored digest presented as the secret is digested again and
/// never matches.
///
/// The class and the scope policy are not credentials and are stored as they
/// are. An entry written before they existed reads as a [`ClientClass::Matrix`]
/// client with no scope policy, so no existing client changes. A build that
/// predates the members ignores them and reads a generic client as a Matrix
/// client, so every instance that shares one Redis must run a build that knows
/// them.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredClientEntry")]
pub struct ClientEntry {
    pub secret_digest: String,
    pub metadata: SiwxClientMetadata,
    pub access_token_digest: Option<String>,
    /// See [`ClientClass`]. `Matrix` for every dynamic registration: `POST /register`
    /// builds its entry with [`ClientEntry::new`], so nothing in a request can reach
    /// the class or the scope policy.
    pub class: ClientClass,
    /// The scopes a generic client may be granted. Meaningful only for
    /// [`ClientClass::Generic`]; start-up refuses it on any other static client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_scopes: Option<Vec<String>>,
    /// Scopes a generic client is granted even when it does not request them, for a
    /// client that cannot ask for a scope it needs. Start-up requires them to be a
    /// subset of `allowed_scopes` and refuses `openid`; empty for every other client.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub always_granted_scopes: Vec<String>,
}

/// Every form a client entry is read in; see [`ClientEntry`].
#[derive(Deserialize)]
struct StoredClientEntry {
    #[serde(default)]
    secret_digest: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    metadata: SiwxClientMetadata,
    #[serde(default)]
    access_token_digest: Option<String>,
    #[serde(default)]
    access_token: Option<RegistrationAccessToken>,
    #[serde(default)]
    class: ClientClass,
    #[serde(default)]
    allowed_scopes: Option<Vec<String>>,
    #[serde(default)]
    always_granted_scopes: Vec<String>,
}

/// The refusals of a client entry that read as JSON. Fixed texts, none of them quotes
/// the entry, so `client_policy::parse_static_clients` may show them where it must not
/// show what serde says about a value of the wrong type.
pub const CLIENT_ENTRY_FAULTS: [&str; 3] = [
    "a client entry holds its secret both as a digest and in the clear",
    "a client entry holds no secret",
    "a client entry holds its registration access token both as a digest and in the clear",
];

impl TryFrom<StoredClientEntry> for ClientEntry {
    type Error = &'static str;

    fn try_from(stored: StoredClientEntry) -> Result<Self, Self::Error> {
        let secret_digest = match (stored.secret_digest, stored.secret) {
            (Some(digest), None) => digest,
            (None, Some(secret)) => tokens::digest(&secret),
            (Some(_), Some(_)) => return Err(CLIENT_ENTRY_FAULTS[0]),
            (None, None) => return Err(CLIENT_ENTRY_FAULTS[1]),
        };
        let access_token_digest = match (stored.access_token_digest, stored.access_token) {
            (digest, None) => digest,
            (None, Some(token)) => Some(tokens::digest(token.secret())),
            (Some(_), Some(_)) => return Err(CLIENT_ENTRY_FAULTS[2]),
        };
        Ok(ClientEntry {
            secret_digest,
            metadata: stored.metadata,
            access_token_digest,
            class: stored.class,
            allowed_scopes: stored.allowed_scopes,
            always_granted_scopes: stored.always_granted_scopes,
        })
    }
}

impl ClientEntry {
    /// The registration of a [`ClientClass::Matrix`] client with no scope policy,
    /// with `secret` and, if it has one, the registration access token
    /// `access_token`; it keeps their digests. The only constructor `POST /register`
    /// uses.
    pub fn new(secret: &str, metadata: SiwxClientMetadata, access_token: Option<&str>) -> Self {
        ClientEntry {
            secret_digest: tokens::digest(secret),
            metadata,
            access_token_digest: access_token.map(tokens::digest),
            class: ClientClass::Matrix,
            allowed_scopes: None,
            always_granted_scopes: Vec::new(),
        }
    }

    /// Whether `presented` is the client secret.
    pub fn secret_matches(&self, presented: &str) -> bool {
        digests_match(&tokens::digest(presented), &self.secret_digest)
    }

    /// Whether `presented` is the registration access token. A client without
    /// one (a `default_clients` entry that configures none) matches nothing.
    pub fn access_token_matches(&self, presented: &str) -> bool {
        self.access_token_digest
            .as_deref()
            .is_some_and(|stored| digests_match(&tokens::digest(presented), stored))
    }
}

/// Constant-time comparison of two digests. Both are 64 hex characters, so
/// the length check never short-circuits on a real comparison.
fn digests_match(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// The digest-only form of a stored client entry that holds its secret or its
/// registration access token in the clear (written by a build before digest
/// keys), or `None` when it holds neither. Only those two members change, so
/// nothing else the entry holds is lost: not the class, not the scope policy, not a
/// member this build does not know.
/// TODO(remove once no entry a build before Phase 2b wrote can be alive:
/// [`CLIENT_LIFETIME`] after the deploy).
pub fn client_entry_without_plaintext(stored: &serde_json::Value) -> Option<serde_json::Value> {
    let object = stored.as_object()?;
    if !object.contains_key("secret") && !object.contains_key("access_token") {
        return None;
    }
    let mut upgraded = object.clone();
    for (plain, digested) in [
        ("secret", "secret_digest"),
        ("access_token", "access_token_digest"),
    ] {
        if let Some(value) = upgraded.remove(plain) {
            let digest = match value {
                serde_json::Value::String(plain) => {
                    serde_json::Value::String(tokens::digest(&plain))
                }
                _ => serde_json::Value::Null,
            };
            upgraded.insert(digested.to_string(), digest);
        }
    }
    Some(serde_json::Value::Object(upgraded))
}

/// A login session, started at `/authorize`.
///
/// Deserializes through [`StoredSessionEntry`], which also reads the form a
/// build before Phase 2b stored, with the scope and the OIDC nonce beside the
/// bound request instead of in it, and moves them into the request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(from = "StoredSessionEntry")]
pub struct SessionEntry {
    pub siwe_nonce: String,
    pub secret: String,
    pub signin_count: u64,
    /// Set by a server-verified ceremony (e.g. WebAuthn) before redirecting to /sign_in.
    /// When present, sign_in trusts this DID without re-verifying a CAIP-122 cookie.
    #[serde(default)]
    pub verified_did: Option<String>,
    /// The authorization request `/authorize` validated and bound to this
    /// session. `sign_in` issues the code for this request, never for
    /// front-channel parameters. `None` only on a session written by an older
    /// build, which `sign_in` refuses with a "restart sign-in" error.
    #[serde(default)]
    pub request: Option<AuthorizationRequest>,
    /// Set by the `/authorize` marker branch (`urn:io.inblock:guest`) to the localpart of
    /// the guest record whose cookie started this session. Such a session is completed only
    /// through `/guest/continue`, which writes `verified_did`; `sign_in` refuses it
    /// otherwise. Absent on every other session.
    #[serde(default)]
    pub guest_id: Option<String>,
}

/// Every form a login session is read in; see [`SessionEntry`].
#[derive(Deserialize)]
struct StoredSessionEntry {
    siwe_nonce: String,
    secret: String,
    signin_count: u64,
    #[serde(default)]
    verified_did: Option<String>,
    #[serde(default)]
    request: Option<AuthorizationRequest>,
    #[serde(default)]
    guest_id: Option<String>,
    /// Beside the request in a session a build before Phase 2b stored; it
    /// lives [`SESSION_LIFETIME`]. TODO(remove one release after Phase 2b).
    #[serde(default)]
    oidc_nonce: Option<Nonce>,
    /// Same.
    #[serde(default)]
    scope: Option<String>,
}

impl From<StoredSessionEntry> for SessionEntry {
    fn from(stored: StoredSessionEntry) -> Self {
        let request = stored.request.map(|mut request| {
            request.scope = request.scope.or(stored.scope);
            request.nonce = request.nonce.or(stored.oidc_nonce);
            request
        });
        SessionEntry {
            siwe_nonce: stored.siwe_nonce,
            secret: stored.secret,
            signin_count: stored.signin_count,
            verified_did: stored.verified_did,
            request,
            guest_id: stored.guest_id,
        }
    }
}

/// An authorization request as `/authorize` validated it, bound to the login
/// session as one value.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub client_id: String,
    /// Exactly as sent, and registered for `client_id`.
    pub redirect_uri: String,
    pub state: String,
    /// `query` (or absent) or `fragment`.
    #[serde(default)]
    pub response_mode: Option<String>,
    /// The S256 PKCE challenge (base64url). The method is always S256:
    /// `/authorize` refuses any other.
    pub code_challenge: String,
    /// The scope as requested. `sign_in` copies it into the code (where the
    /// token endpoint reads what was requested) and takes a client-proposed
    /// device id from it.
    #[serde(default)]
    pub scope: Option<String>,
    /// The OIDC `nonce`, which the ID token carries.
    #[serde(default)]
    pub nonce: Option<Nonce>,
    /// The resource the request named (RFC 8707), a configured resource's URI
    /// byte for byte. `sign_in` copies it into the code; the exchange grants
    /// the resource's scopes and issues a JWT access token with it as `aud`.
    /// `None`: an ordinary request. `#[serde(default)]` so a session the
    /// previous build bound reads as one.
    #[serde(default)]
    pub resource: Option<String>,
}

/// Written out because [`Nonce`] has no `PartialEq`; destructured so that a
/// field added later cannot be left out of the comparison.
impl PartialEq for AuthorizationRequest {
    fn eq(&self, other: &Self) -> bool {
        let AuthorizationRequest {
            client_id,
            redirect_uri,
            state,
            response_mode,
            code_challenge,
            scope,
            nonce,
            resource,
        } = self;
        *client_id == other.client_id
            && *redirect_uri == other.redirect_uri
            && *state == other.state
            && *response_mode == other.response_mode
            && *code_challenge == other.code_challenge
            && *scope == other.scope
            && nonce.as_ref().map(Nonce::secret) == other.nonce.as_ref().map(Nonce::secret)
            && *resource == other.resource
    }
}

impl Eq for AuthorizationRequest {}

/// Status of an RFC 8628 device authorization code.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum DeviceCodeStatus {
    Pending,
    Approved,
    Denied,
}

/// An RFC 8628 device authorization code stored in Redis.
///
/// `Debug` is written by hand: the user code is a credential for the approval
/// page, so it prints as its fingerprint (see [`crate::redact`]).
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceCodeEntry {
    /// SHA-256 digest of the user code ([`tokens::digest`]); the user code
    /// itself is never stored. Empty in an entry a build before digest keys
    /// wrote until [`DeviceCodeEntry::from_stored`] fills it in.
    #[serde(default)]
    pub user_code_digest: String,
    /// The user code in the clear: present only in an entry a build before
    /// digest keys wrote (as `user_code`), never in a new one. It names that
    /// entry's legacy `user_codes/{raw}` mapping, deleted with it.
    /// TODO(remove one release after Phase 2b).
    #[serde(default, rename = "user_code", skip_serializing_if = "Option::is_none")]
    pub legacy_user_code: Option<String>,
    pub client_id: String,
    pub scope: String,
    pub status: DeviceCodeStatus,
    pub did: Option<String>,
    pub device_id: Option<String>,
    pub last_poll: Option<i64>,
    pub created_at: i64,
    /// When the user approved the request (Unix milliseconds, Redis `TIME`):
    /// the authentication, so the grant's `auth_ms` and `auth_time`. `None` before approval and
    /// in an entry an older build approved, whose grant then counts from the
    /// poll that redeems it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_ms: Option<i64>,
    /// The account the device asked to be signed in as (its `login_hint`), as a
    /// full Matrix ID `@localpart:server_name`. Only an identity that signs in as
    /// that account may approve the code. `None` when the request named no account,
    /// and in an entry an older build wrote; the key is left out when `None`, so an
    /// older build reads a new entry exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mxid: Option<String>,
}

impl std::fmt::Debug for DeviceCodeEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCodeEntry")
            // A fingerprint is the digest's first eight hex characters.
            .field(
                "user_code_fp",
                &self.user_code_digest.get(..8).unwrap_or_default(),
            )
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("status", &self.status)
            .field("did", &self.did)
            .field("device_id", &self.device_id)
            .field("last_poll", &self.last_poll)
            .field("created_at", &self.created_at)
            .field("auth_ms", &self.auth_ms)
            .field("expected_mxid", &self.expected_mxid)
            .finish()
    }
}

impl DeviceCodeEntry {
    /// A new entry for the user code `user_code`, which it stores as a digest.
    pub fn new(user_code: &str, client_id: String, scope: String, created_at: i64) -> Self {
        DeviceCodeEntry {
            user_code_digest: tokens::digest(user_code),
            legacy_user_code: None,
            client_id,
            scope,
            status: DeviceCodeStatus::Pending,
            did: None,
            device_id: None,
            last_poll: None,
            created_at,
            auth_ms: None,
            expected_mxid: None,
        }
    }

    /// Parse a stored entry, in either layout: an entry a build before digest
    /// keys wrote carries the user code in the clear and gets its digest here.
    pub fn from_stored(json: &str) -> serde_json::Result<Self> {
        let mut entry: DeviceCodeEntry = serde_json::from_str(json)?;
        if entry.user_code_digest.is_empty() {
            if let Some(user_code) = &entry.legacy_user_code {
                entry.user_code_digest = tokens::digest(user_code);
            }
        }
        Ok(entry)
    }
}

/// Where a device code's entry is stored. It comes from a lookup
/// ([`DBClient::get_device_code`], [`DBClient::get_device_code_by_user_code`])
/// and names the entry for the update or delete that follows, in the layout
/// the lookup found it in: an entry a build before digest keys wrote under
/// `device_codes/{raw}` is updated and deleted there, and its user-code
/// mapping still holds the raw device code, so it stays in that layout until it
/// is redeemed or expires. Its `Debug` prints a fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCodeRef {
    pub(crate) digest: String,
    /// The raw device code, set only when the entry was found under the
    /// legacy `device_codes/{raw}`. TODO(remove one release after Phase 2b).
    pub(crate) legacy: Option<String>,
}

impl std::fmt::Debug for DeviceCodeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCodeRef")
            .field("fp", &self.digest.get(..8).unwrap_or_default())
            .field("legacy", &self.legacy.is_some())
            .finish()
    }
}

/// What a stored token may be presented for.
///
/// Every endpoint accepts exactly one kind, and answers a token of the other
/// kind exactly like an unknown token, leaving it untouched:
///
/// | Endpoint | Accepts |
/// |---|---|
/// | `POST /token` (`grant_type=refresh_token`), `POST /_matrix/client/v3/refresh` | [`TokenKind::Refresh`] |
/// | `POST /oauth2/introspect`, `/userinfo`, the bearer-authenticated Matrix routes (`logout`, `logout/all`, device deletion) | [`TokenKind::Access`] |
/// | `POST /oauth2/revoke` (RFC 7009) | either |
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// A bearer credential. A minted admin token is an access token.
    Access,
    /// Presented only to a refresh endpoint, to rotate into a new pair.
    Refresh,
}

/// Classify a token entry written before [`TokenMetadata::kind`] existed.
///
/// Every writer of such an entry used a fixed lifetime (`exp - iat`), and the
/// lifetimes of the two kinds do not overlap:
///
/// | Writer | Lifetime | Prefix in Matrix mode |
/// |---|---|---|
/// | access token (code, refresh and device-code grants, Matrix refresh) | [`ACCESS_TOKEN_TTL`] = 300 s | `mat_` |
/// | minted admin token | 30 s to 900 s | `msa_` |
/// | refresh token (the same four writers) | [`REFRESH_TOKEN_TTL`] = 90 days | `mcr_` |
///
/// so the lifetime alone decides, in both modes (generic mode has no prefix,
/// and the prefixes agree with this rule in Matrix mode). The admin scope was
/// only ever written on minted admin tokens, which are access tokens, so a
/// long-lived entry that carries it fits no writer's shape: it gets no kind,
/// and every endpoint answers it like an unknown token. Revocation still
/// removes it.
pub fn legacy_token_kind(meta: &TokenMetadata) -> Option<TokenKind> {
    if meta.exp - meta.iat <= ACCESS_TOKEN_MAX_LIFETIME {
        Some(TokenKind::Access)
    } else if meta.scope.split(' ').any(|s| s == SYNAPSE_ADMIN_SCOPE) {
        None
    } else {
        Some(TokenKind::Refresh)
    }
}

/// Metadata stored alongside an opaque token in Redis (MSC3861 introspection).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenMetadata {
    /// The Matrix-compatible username: the localpart `resolve_identity`
    /// resolved for this DID (`localpart::resolve_identity`). NOT simply "DID
    /// with colons replaced by dashes" any more — that legacy, always-colons-
    /// to-dashes shape (`localpart::legacy_localpart`) is used ONLY for an
    /// account that already existed under it (grandfathering); a genuinely new
    /// identity gets the opaque base36 shape (`localpart::localpart_for`)
    /// instead, because matrix.org's policy server refuses the long,
    /// hyphen-heavy legacy shape (see `localpart` module doc).
    pub username: String,
    /// The Synapse device this token is bound to: the client-proposed id from
    /// the scope, or a fresh `SIWX_{uuid}` minted at provisioning. Empty for
    /// deviceless tokens (standalone mode, minted admin tokens, failed
    /// provisioning), which introspection renders as JSON `null`.
    pub device_id: String,
    /// Space-separated OAuth2 scopes granted.
    pub scope: String,
    /// The client_id that requested the token.
    pub client_id: String,
    /// Token issued-at (Unix timestamp).
    pub iat: i64,
    /// Token expiry (Unix timestamp).
    pub exp: i64,
    /// The original DID (used as OIDC `sub` claim for consistency with ID token).
    pub did: String,
    /// Display name (for a user token: the ENS name, else the DID). Echoed as
    /// `name` by introspection; Synapse does not read it, and the Matrix
    /// displayname is the alias seeded at first sign-in.
    pub name: String,
    /// Which kind of token this is. Every writer sets it, and
    /// [`DBClient::set_token`] refuses an entry without one. `None` therefore
    /// appears only on an entry written before the field existed. Readers go
    /// through [`TokenMetadata::is_kind`], never this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<TokenKind>,
    /// The kind of the grant behind the token, set by [`grant::AccessGrant::metadata`] from
    /// the grant record. `None` for an entry read from a legacy `token/{raw}` key, which has
    /// no grant. Never stored (`#[serde(skip)]`): the grant record is its only source, so
    /// no writer can contradict it.
    #[serde(skip)]
    pub grant_kind: Option<grant::GrantKind>,
}

impl TokenMetadata {
    /// The kind this entry is accepted as: the recorded kind, or for an entry
    /// written before kinds were recorded, [`legacy_token_kind`]. `None` means
    /// the entry is accepted nowhere.
    pub fn effective_kind(&self) -> Option<TokenKind> {
        self.kind.or_else(|| legacy_token_kind(self))
    }

    /// Whether this entry may be presented where `kind` is required.
    pub fn is_kind(&self, kind: TokenKind) -> bool {
        self.effective_kind() == Some(kind)
    }

    /// Whether Synapse and the Matrix routes of a delegated-auth deployment act
    /// on this token: [`grant::is_matrix_credential`] of its grant's kind.
    pub fn is_matrix_credential(&self) -> bool {
        grant::is_matrix_credential(self.grant_kind)
    }
}

#[async_trait]
pub trait DBClient {
    /// Store `client_entry` under `client_id`, replacing any earlier entry. The client lives
    /// [`CLIENT_LIFETIME`] from now, except that a client that currently has no expiry (a
    /// static one) is rewritten without one: no caller can give a static client a TTL.
    async fn set_client(&self, client_id: String, client_entry: ClientEntry) -> Result<()>;
    async fn get_client(&self, client_id: String) -> Result<Option<ClientEntry>>;
    async fn delete_client(&self, client_id: String) -> Result<()>;
    /// Make the static clients in Redis equal `clients`: every entry is written with NO
    /// TTL and its id recorded in the static-client set, and every recorded id that
    /// `clients` no longer names is deleted. Returns how many were deleted.
    ///
    /// Before it overwrites or deletes the stored entry of a client whose grants the change
    /// ends ([`crate::client_policy::grant_end`]: a generic client removed, reclassified, given
    /// other allowed scopes or no longer allowed to refresh), it sets that client's epoch, so
    /// none of its older grants survives the change.
    async fn sync_static_clients(&self, clients: Vec<(String, ClientEntry)>) -> Result<usize>;
    /// Extend a DYNAMIC client's lifetime to [`CLIENT_LIFETIME`] from now. A client without
    /// a TTL (a static one) and an unknown id are left as they are. Call sites treat it as
    /// best-effort: its result never changes the outcome of a request.
    async fn touch_client(&self, client_id: &str) -> Result<()>;
    async fn set_code(&self, code: String, code_entry: CodeEntry) -> Result<()>;
    async fn set_session(&self, id: String, entry: SessionEntry) -> Result<()>;
    async fn get_session(&self, id: String) -> Result<Option<SessionEntry>>;
    /// Whether a guest record exists for the DID (under `localpart_for` or the legacy
    /// localpart). M6: a guest DID is refused wherever a signature would sign it in, except
    /// at `/guest/continue`. No record, or guest mode never on, is `false`.
    async fn guest_did_has_record(&self, did: &str) -> Result<bool>;
    /// Atomically consume an authorization code: read and delete its entry in
    /// one step. Returns the entry to exactly one caller, or None if the code is
    /// unknown, expired or already consumed. Codes are read only at the token
    /// endpoint: there, and only there, a code is redeemable.
    async fn try_consume_code(&self, code: String) -> Result<Option<CodeEntry>>;
    /// Read an authorization code's entry without consuming it: the entry
    /// [`try_consume_code`](Self::try_consume_code) would hand out now, or None.
    /// The token endpoint checks the request against it first, so a request that
    /// fails a check (client, secret, PKCE verifier) leaves the code for the
    /// client it was issued to; only a request that passes consumes it.
    async fn peek_code(&self, code: &str) -> Result<Option<CodeEntry>>;
    /// Atomically mark a session as signed-in. Returns true on first call,
    /// false if the session was already signed-in.
    async fn try_mark_session_signed_in(&self, id: String) -> Result<bool>;

    /// Atomically claim an *approved* device code for redemption. Returns `true`
    /// only for the first caller; concurrent polls get `false` and must not issue
    /// tokens (S3-1 / H9): a `SET device_code/{digest}/redeemed 1 NX EX <ttl>`
    /// so exactly one poll wins, as exactly one caller of
    /// [`try_consume_code`](Self::try_consume_code) receives a code. A claim a
    /// build before digest keys left (`device_codes/{raw}/redeemed`) counts too.
    async fn try_claim_device_code(&self, device_code: &str) -> Result<bool>;
    /// Undo [`try_claim_device_code`](Self::try_claim_device_code) for a poll that issued
    /// nothing (SS4 flag 2, 8.27: the homeserver could not provision the device), so a
    /// later poll can redeem the still-approved code. Deletes only the digest-keyed claim,
    /// the one a claim writes.
    async fn release_device_code_claim(&self, device_code: &str) -> Result<()>;

    // -- Legacy token entries (`token/{raw}`) -----------------------------------
    //
    // Builds before the grant record stored every token this way. Tokens now
    // live in grants (`db::grant`); these entries are only read (the access
    // check's fallback, teardown, the migration of refresh tokens) and deleted.

    /// Store a legacy token entry with a TTL in seconds. No production code
    /// writes one any more; tests use it to seed the layout an older build
    /// left. Refuses an entry whose [`TokenMetadata::kind`] is unset.
    async fn set_token(&self, token: &str, metadata: &TokenMetadata, ttl: u64) -> Result<()>;
    /// Retrieve a legacy token entry (None if expired or missing).
    async fn get_token(&self, token: &str) -> Result<Option<TokenMetadata>>;
    /// Delete a legacy token entry (e.g. on revocation).
    async fn delete_token(&self, token: &str) -> Result<()>;

    // -- RFC 8628 device code storage -----------------------------------------
    //
    // A device code is stored under its digest, `device_code/{digest}`, and a
    // user code as `user_code/{digest}` -> the device code's digest. The entry
    // holds the user code's digest, never the code.

    /// Store a new device code entry with a TTL in seconds.
    async fn set_device_code(
        &self,
        device_code: &str,
        entry: &DeviceCodeEntry,
        ttl: u64,
    ) -> Result<()>;
    /// Look up the device code a client presents.
    async fn get_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<(DeviceCodeRef, DeviceCodeEntry)>>;
    /// Update the entry a lookup returned, where the lookup found it, and answer
    /// whether it was written: a code that expired since the lookup is not written
    /// again (`false`). A pending code keeps the expiry it was created with (RFC 8628
    /// §3.2: `expires_in` is its lifetime), however often it is polled. A decided code
    /// (approved or denied) keeps at least [`DEVICE_CODE_DECIDED_GRACE_SECS`], so the
    /// device's next poll, one interval away, still finds the decision; it can no
    /// longer be approved, so the grace opens nothing.
    async fn update_device_code(
        &self,
        device_code: &DeviceCodeRef,
        entry: &DeviceCodeEntry,
    ) -> Result<bool>;
    /// Redis `TIME` in Unix milliseconds: the clock of every lifetime deadline
    /// (I6) and of the epochs (I9), so instances with skewed clocks agree.
    async fn server_time_ms(&self) -> Result<i64>;
    /// Plant the deleted-id marker of `(localpart, device_id)` for `ttl_secs`
    /// (SS4 flag 2, [`KV_DELETED_DEVICE_PREFIX`]); idempotent, a replant renews it.
    async fn plant_deleted_device_marker(
        &self,
        localpart: &str,
        device_id: &str,
        ttl_secs: u64,
    ) -> Result<()>;
    /// Whether `(localpart, device_id)` carries a live deleted-id marker (`EXISTS`).
    async fn is_deleted_device(&self, localpart: &str, device_id: &str) -> Result<bool>;
    /// Delete the entry a lookup returned.
    async fn delete_device_code(&self, device_code: &DeviceCodeRef) -> Result<()>;
    /// Look up a device code by the user code a person presents, exactly as
    /// presented: the server never normalised user codes (the approval page
    /// trims and upper-cases what the person types before sending it).
    async fn get_device_code_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<(DeviceCodeRef, DeviceCodeEntry)>>;
    /// Store the user code -> device code mapping with a TTL.
    async fn set_user_code_mapping(
        &self,
        user_code: &str,
        device_code: &str,
        ttl: u64,
    ) -> Result<()>;
    /// Delete the user-code mapping of `entry`, in the layout it was written.
    async fn delete_user_code_mapping(&self, entry: &DeviceCodeEntry) -> Result<()>;

    // -- CAIP-122 server-issued single-use nonce store (C1) -------------------

    /// Mint a server-issued single-use CAIP-122 nonce in `category`, bound to
    /// `binding` (the operation context, e.g. the device `user_code` or the
    /// account `action`). Returns the nonce string to embed in the page's signed
    /// message. TTL is [`CAIP122_NONCE_TTL_SECS`].
    async fn mint_caip122_nonce(&self, category: &str, binding: &str) -> Result<String>;

    /// Atomically consume a previously-minted CAIP-122 nonce in `category`.
    /// Returns `Some(binding)` for the FIRST consumer (the operation context the
    /// nonce was minted for); `None` if the nonce is unknown/expired OR was already
    /// consumed (replay). Single use: the entry is read and deleted in one
    /// atomic step. A legacy nonce's binding is returned as that build stored
    /// it (for the device category, the user code in the clear).
    async fn try_consume_caip122_nonce(
        &self,
        category: &str,
        nonce: &str,
    ) -> Result<Option<String>>;
}

#[cfg(test)]
mod token_kind_tests {
    use super::*;

    /// An entry exactly as a build without the `kind` field serialized it.
    fn legacy_json(iat: i64, lifetime: i64, scope: &str, device_id: &str) -> String {
        serde_json::json!({
            "username": "k3f9x2q7ab4d8m1p",
            "device_id": device_id,
            "scope": scope,
            "client_id": "c",
            "iat": iat,
            "exp": iat + lifetime,
            "did": "did:key:zDnaeLegacy",
            "name": "n",
        })
        .to_string()
    }

    fn classify(json: &str) -> Option<TokenKind> {
        let meta: TokenMetadata =
            serde_json::from_str(json).expect("a legacy entry must still deserialize");
        assert_eq!(meta.kind, None, "a legacy entry records no kind");
        meta.effective_kind()
    }

    const MATRIX_SCOPE: &str = "openid urn:matrix:client:api:* urn:matrix:client:device:SIWX_a";
    const ADMIN_SCOPE: &str = "urn:matrix:client:api:* urn:synapse:admin:*";

    /// Every shape a pre-kind build wrote, in both modes, gets its correct kind,
    /// so no live session breaks when the kinds start being enforced.
    #[test]
    fn every_legacy_entry_shape_is_classified() {
        let iat = 1_790_000_000;
        let refresh = REFRESH_TOKEN_TTL as i64;
        let access = ACCESS_TOKEN_TTL as i64;
        // Matrix mode (mat_ / mcr_), from the code, refresh, device-code grants
        // and the Matrix refresh endpoint.
        assert_eq!(
            classify(&legacy_json(iat, access, MATRIX_SCOPE, "SIWX_a")),
            Some(TokenKind::Access)
        );
        assert_eq!(
            classify(&legacy_json(iat, refresh, MATRIX_SCOPE, "SIWX_a")),
            Some(TokenKind::Refresh)
        );
        // Generic mode (no prefix, no device).
        assert_eq!(
            classify(&legacy_json(iat, access, "openid profile", "")),
            Some(TokenKind::Access)
        );
        assert_eq!(
            classify(&legacy_json(iat, refresh, "openid profile", "")),
            Some(TokenKind::Refresh)
        );
        // Minted admin tokens (msa_), at both ends of the clamped TTL window.
        for ttl in [30, 300, ACCESS_TOKEN_MAX_LIFETIME] {
            assert_eq!(
                classify(&legacy_json(iat, ttl, ADMIN_SCOPE, "")),
                Some(TokenKind::Access),
                "an admin token with a {ttl} s lifetime is an access token"
            );
        }
    }

    /// No writer ever stored the admin scope with a refresh lifetime, so such an
    /// entry gets no kind and is accepted nowhere.
    #[test]
    fn a_long_lived_admin_scoped_legacy_entry_has_no_kind() {
        let json = legacy_json(1_790_000_000, REFRESH_TOKEN_TTL as i64, ADMIN_SCOPE, "");
        assert_eq!(classify(&json), None);
        let meta: TokenMetadata = serde_json::from_str(&json).unwrap();
        assert!(!meta.is_kind(TokenKind::Access));
        assert!(!meta.is_kind(TokenKind::Refresh));
    }

    /// The boundary sits between the longest access lifetime and the refresh one.
    #[test]
    fn the_lifetime_boundary_is_the_longest_access_lifetime() {
        let iat = 1_790_000_000;
        assert_eq!(
            classify(&legacy_json(iat, ACCESS_TOKEN_MAX_LIFETIME, "openid", "")),
            Some(TokenKind::Access)
        );
        assert_eq!(
            classify(&legacy_json(
                iat,
                ACCESS_TOKEN_MAX_LIFETIME + 1,
                "openid",
                ""
            )),
            Some(TokenKind::Refresh)
        );
    }

    /// A recorded kind is authoritative and round-trips through the store's
    /// JSON; the lifetime is consulted only when no kind is recorded.
    #[test]
    fn a_recorded_kind_wins_and_round_trips() {
        let meta = TokenMetadata {
            username: "u".into(),
            device_id: String::new(),
            scope: "openid".into(),
            client_id: "c".into(),
            iat: 0,
            exp: 60,
            did: "did:key:zDnaeRecorded".into(),
            name: "n".into(),
            kind: Some(TokenKind::Refresh),
            grant_kind: None,
        };
        assert!(meta.is_kind(TokenKind::Refresh), "recorded kind wins");
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains(r#""kind":"refresh""#), "{json}");
        let back: TokenMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind, Some(TokenKind::Refresh));
    }

    /// The grant's kind comes from the grant record alone: it is not written into a
    /// stored entry, and a stored entry reads without one.
    #[test]
    fn the_grant_kind_is_never_stored_and_a_stored_entry_reads_without_one() {
        let meta = TokenMetadata {
            username: "u".into(),
            device_id: String::new(),
            scope: "openid".into(),
            client_id: "c".into(),
            iat: 0,
            exp: 60,
            did: "did:key:zDnaeGrantKind".into(),
            name: "n".into(),
            kind: Some(TokenKind::Access),
            grant_kind: Some(grant::GrantKind::Oidc),
        };
        let stored = serde_json::to_value(&meta).unwrap();
        assert!(stored.get("grant_kind").is_none(), "{stored}");
        let back: TokenMetadata = serde_json::from_value(stored).unwrap();
        assert_eq!(back.grant_kind, None);
    }
}

#[cfg(test)]
mod code_entry_tests {
    use super::*;

    /// A code is stored for [`ENTRY_LIFETIME`] (300 s), so a build that adds a
    /// field reads the codes its predecessor wrote for that long. Such a code
    /// has no `scope`, which the token endpoint reads as "requested nothing
    /// known" and answers with the behaviour that predates the field.
    #[test]
    fn a_code_written_before_the_scope_travelled_has_none() {
        let before = r#"{
            "exchange_count": 0,
            "did": "did:key:zDnaeOLD",
            "nonce": null,
            "client_id": "client",
            "auth_time": "2026-10-02T00:00:00Z",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
            "device_id": null,
            "localpart": null
        }"#;
        let entry: CodeEntry = serde_json::from_str(before).expect("an old code still reads");
        assert_eq!(entry.scope, None);

        let with_scope = CodeEntry {
            scope: Some("openid offline_access".to_string()),
            ..entry
        };
        let round_trip: CodeEntry =
            serde_json::from_str(&serde_json::to_string(&with_scope).unwrap()).unwrap();
        assert_eq!(round_trip.scope.as_deref(), Some("openid offline_access"));
    }

    /// A code written before the class was recorded reads without one, and a recorded
    /// class survives storage in every form.
    #[test]
    fn a_code_written_before_the_class_was_recorded_reads_without_one() {
        let before = r#"{
            "exchange_count": 0,
            "did": "did:key:zDnaeOLD",
            "nonce": null,
            "client_id": "client",
            "auth_time": "2026-10-02T00:00:00Z"
        }"#;
        let entry: CodeEntry = serde_json::from_str(before).expect("an old code still reads");
        assert_eq!(entry.client_class, None);

        for class in [ClientClass::Matrix, ClientClass::Generic] {
            let recorded = CodeEntry {
                client_class: Some(class),
                ..entry.clone()
            };
            let round_trip: CodeEntry =
                serde_json::from_str(&serde_json::to_string(&recorded).unwrap()).unwrap();
            assert_eq!(round_trip.client_class, Some(class));
        }
    }
}

#[cfg(test)]
mod client_entry_tests {
    use super::*;
    use openidconnect::RedirectUrl;

    fn metadata() -> SiwxClientMetadata {
        SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://rp.example.org/cb".into()).unwrap()],
            Default::default(),
        )
    }

    /// The entry as a build before digest keys stored it, and as
    /// `default_clients` configures it.
    fn plaintext_entry() -> serde_json::Value {
        serde_json::json!({
            "secret": "the-client-secret",
            "metadata": metadata(),
            "access_token": "the-registration-token",
        })
    }

    #[test]
    fn a_client_entry_stores_only_the_digests_of_its_credentials() {
        let entry = ClientEntry::new(
            "the-client-secret",
            metadata(),
            Some("the-registration-token"),
        );
        let stored = serde_json::to_string(&entry).unwrap();
        assert!(!stored.contains("the-client-secret"), "{stored}");
        assert!(!stored.contains("the-registration-token"), "{stored}");
        assert!(stored.contains(&tokens::digest("the-client-secret")));
        assert!(stored.contains(&tokens::digest("the-registration-token")));
        let read: ClientEntry = serde_json::from_str(&stored).unwrap();
        assert!(read.secret_matches("the-client-secret"));
        assert!(read.access_token_matches("the-registration-token"));
    }

    /// A previous build's entry (and a configured one) authenticates exactly
    /// as before: the same secret and token match, nothing else does.
    #[test]
    fn a_plaintext_client_entry_authenticates_as_before() {
        let entry: ClientEntry = serde_json::from_value(plaintext_entry()).unwrap();
        assert!(entry.secret_matches("the-client-secret"));
        assert!(entry.access_token_matches("the-registration-token"));
        assert!(!entry.secret_matches("the-client-secre"));
        assert!(!entry.secret_matches("the-registration-token"));
        assert!(!entry.access_token_matches("the-client-secret"));
        let mut tokenless = plaintext_entry();
        tokenless["access_token"] = serde_json::Value::Null;
        let tokenless: ClientEntry = serde_json::from_value(tokenless).unwrap();
        assert!(!tokenless.access_token_matches(""));
        assert!(!tokenless.access_token_matches("the-registration-token"));
    }

    /// Someone who can read Redis cannot present what is stored there.
    #[test]
    fn a_stored_digest_presented_as_a_credential_matches_nothing() {
        let entry = ClientEntry::new("the-client-secret", metadata(), Some("tok"));
        assert!(!entry.secret_matches(&entry.secret_digest));
        assert!(!entry.access_token_matches(entry.access_token_digest.as_deref().unwrap()));
    }

    /// The upgrade replaces exactly the two credentials by their digests and
    /// keeps every other member, including one this build does not know.
    #[test]
    fn the_digest_only_form_changes_only_the_two_credentials() {
        let mut stored = plaintext_entry();
        stored["io.example.unknown"] = serde_json::json!({"kept": true});
        let upgraded = client_entry_without_plaintext(&stored).expect("a plaintext entry");
        let mut expected = stored.as_object().unwrap().clone();
        expected.remove("secret");
        expected.remove("access_token");
        expected.insert(
            "secret_digest".into(),
            tokens::digest("the-client-secret").into(),
        );
        expected.insert(
            "access_token_digest".into(),
            tokens::digest("the-registration-token").into(),
        );
        assert_eq!(upgraded, serde_json::Value::Object(expected));
        let read: ClientEntry = serde_json::from_value(upgraded.clone()).unwrap();
        assert!(read.secret_matches("the-client-secret"));
        assert!(read.access_token_matches("the-registration-token"));
        assert_eq!(
            client_entry_without_plaintext(&upgraded),
            None,
            "idempotent"
        );

        let mut tokenless = plaintext_entry();
        tokenless["access_token"] = serde_json::Value::Null;
        let upgraded = client_entry_without_plaintext(&tokenless).unwrap();
        assert_eq!(upgraded["access_token_digest"], serde_json::Value::Null);
        assert!(upgraded.get("access_token").is_none());
    }

    #[test]
    fn a_client_entry_with_a_credential_in_both_forms_is_refused() {
        let mut both = plaintext_entry();
        both["secret_digest"] = tokens::digest("other").into();
        assert!(serde_json::from_value::<ClientEntry>(both).is_err());
        let mut both = plaintext_entry();
        both["access_token_digest"] = tokens::digest("other").into();
        assert!(serde_json::from_value::<ClientEntry>(both).is_err());
        let mut none = plaintext_entry();
        none.as_object_mut().unwrap().remove("secret");
        assert!(serde_json::from_value::<ClientEntry>(none).is_err());
    }

    const MAIL_SCOPES: [&str; 3] = ["openid", "profile", "io.inblock.mail"];

    /// A generic client as `default_clients` configures it.
    fn generic_plaintext_entry() -> serde_json::Value {
        serde_json::json!({
            "secret": "the-client-secret",
            "metadata": metadata(),
            "class": "generic",
            "allowed_scopes": MAIL_SCOPES,
            "always_granted_scopes": ["io.inblock.mail"],
        })
    }

    fn scopes(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_client_class_is_stored_under_its_lowercase_name() {
        for class in [ClientClass::Matrix, ClientClass::Generic] {
            let name = match class {
                ClientClass::Matrix => "matrix",
                ClientClass::Generic => "generic",
            };
            assert_eq!(serde_json::to_value(class).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<ClientClass>(serde_json::json!(name)).unwrap(),
                class
            );
        }
        assert_eq!(ClientClass::default(), ClientClass::Matrix);
    }

    /// Both the stored form and the configured form an earlier build wrote carry no
    /// class; they read as the behaviour every client had.
    #[test]
    fn a_client_entry_written_before_client_classes_reads_as_matrix() {
        let stored_by_the_previous_build = serde_json::json!({
            "secret_digest": tokens::digest("the-client-secret"),
            "metadata": metadata(),
            "access_token_digest": null,
        });
        for old in [plaintext_entry(), stored_by_the_previous_build] {
            let entry: ClientEntry = serde_json::from_value(old).unwrap();
            assert_eq!(entry.class, ClientClass::Matrix);
            assert_eq!(entry.allowed_scopes, None);
            assert!(entry.always_granted_scopes.is_empty());
        }
    }

    #[test]
    fn a_generic_client_entry_parses_from_default_clients_json() {
        let entry: ClientEntry = serde_json::from_value(generic_plaintext_entry()).unwrap();
        assert_eq!(entry.class, ClientClass::Generic);
        assert_eq!(entry.allowed_scopes, Some(scopes(&MAIL_SCOPES)));
        assert_eq!(entry.always_granted_scopes, scopes(&["io.inblock.mail"]));
        assert!(entry.secret_matches("the-client-secret"));
        assert_eq!(entry.access_token_digest, None);

        let mut without_always_granted = generic_plaintext_entry();
        without_always_granted
            .as_object_mut()
            .unwrap()
            .remove("always_granted_scopes");
        let entry: ClientEntry = serde_json::from_value(without_always_granted).unwrap();
        assert!(entry.always_granted_scopes.is_empty());
    }

    #[test]
    fn a_client_entry_survives_a_storage_round_trip() {
        let generic: ClientEntry = serde_json::from_value(generic_plaintext_entry()).unwrap();
        let stored = serde_json::to_string(&generic).unwrap();
        assert!(!stored.contains("the-client-secret"), "{stored}");
        let read: ClientEntry = serde_json::from_str(&stored).unwrap();
        assert_eq!(read.class, ClientClass::Generic);
        assert_eq!(read.allowed_scopes, Some(scopes(&MAIL_SCOPES)));
        assert_eq!(read.always_granted_scopes, scopes(&["io.inblock.mail"]));
        assert!(read.secret_matches("the-client-secret"));

        let matrix = serde_json::to_value(ClientEntry::new("s", metadata(), None)).unwrap();
        assert_eq!(matrix["class"], "matrix");
        assert!(
            matrix.get("allowed_scopes").is_none() && matrix.get("always_granted_scopes").is_none(),
            "a Matrix-class entry stores no scope policy: {matrix}"
        );
    }

    /// The upgrade of a plaintext entry rewrites it in place; a configured generic client
    /// must come out of it as the same generic client.
    #[test]
    fn an_upgraded_plaintext_entry_keeps_its_class_and_scope_policy() {
        let upgraded =
            client_entry_without_plaintext(&generic_plaintext_entry()).expect("a plaintext entry");
        assert_eq!(upgraded["class"], "generic");
        assert_eq!(upgraded["allowed_scopes"], serde_json::json!(MAIL_SCOPES));
        assert_eq!(
            upgraded["always_granted_scopes"],
            serde_json::json!(["io.inblock.mail"])
        );
        assert!(upgraded.get("secret").is_none(), "{upgraded}");

        let read: ClientEntry = serde_json::from_value(upgraded).unwrap();
        assert_eq!(read.class, ClientClass::Generic);
        assert_eq!(read.allowed_scopes, Some(scopes(&MAIL_SCOPES)));
        assert_eq!(read.always_granted_scopes, scopes(&["io.inblock.mail"]));
        assert!(read.secret_matches("the-client-secret"));
    }
}

#[cfg(test)]
mod session_entry_tests {
    use super::*;

    /// A session as the previous build serialized it: the scope and the OIDC
    /// nonce beside the bound request.
    fn previous_build_session() -> serde_json::Value {
        serde_json::json!({
            "siwe_nonce": "siwe-nonce",
            "oidc_nonce": "oidc-nonce",
            "secret": "s",
            "signin_count": 0,
            "verified_did": null,
            "scope": "openid urn:matrix:client:device:ABC",
            "request": {
                "client_id": "client",
                "redirect_uri": "https://rp.example.org/cb",
                "state": "state",
                "response_mode": null,
                "code_challenge": "challenge",
            },
        })
    }

    /// It deserializes with the scope and the nonce moved into the request,
    /// and is written back as one request with nothing beside it.
    #[test]
    fn a_previous_build_session_reads_its_scope_and_nonce_into_the_request() {
        let session: SessionEntry = serde_json::from_value(previous_build_session()).unwrap();
        let request = session.request.clone().expect("the bound request");
        assert_eq!(
            request.scope.as_deref(),
            Some("openid urn:matrix:client:device:ABC")
        );
        assert_eq!(
            request
                .nonce
                .as_ref()
                .map(Nonce::secret)
                .map(String::as_str),
            Some("oidc-nonce")
        );
        assert_eq!(request.client_id, "client");
        assert_eq!(request.code_challenge, "challenge");

        let written = serde_json::to_value(&session).unwrap();
        assert!(written.get("scope").is_none(), "{written}");
        assert!(written.get("oidc_nonce").is_none(), "{written}");
        assert_eq!(
            written["request"]["scope"],
            "openid urn:matrix:client:device:ABC"
        );
        assert_eq!(written["request"]["nonce"], "oidc-nonce");
        let again: SessionEntry = serde_json::from_value(written).unwrap();
        assert_eq!(again.request, Some(request));
    }

    /// A previous-build session without a nonce or scope has none in its
    /// request, and one that predates the bound request still has none (sign_in
    /// refuses it with "restart sign-in").
    #[test]
    fn absent_legacy_members_stay_absent() {
        let mut stored = previous_build_session();
        stored["oidc_nonce"] = serde_json::Value::Null;
        stored.as_object_mut().unwrap().remove("scope");
        let session: SessionEntry = serde_json::from_value(stored.clone()).unwrap();
        let request = session.request.unwrap();
        assert!(request.scope.is_none() && request.nonce.is_none());
        stored.as_object_mut().unwrap().remove("request");
        let session: SessionEntry = serde_json::from_value(stored).unwrap();
        assert!(session.request.is_none());
    }
}
