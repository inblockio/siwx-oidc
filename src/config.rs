// Portions of this file are derived from siwe-oidc (https://github.com/spruceid/siwe-oidc),
// Copyright Spruce Systems, Inc. and contributors, used under the Apache License 2.0.
// Modified by inblock.io assets GmbH. See NOTICE.

use figment::{
    providers::{Env, Format, Serialized, Toml},
    Figment,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
};
use url::Url;

/// The documented environment prefix: `SIWXOIDC_PORT`, `SIWXOIDC_BASE_URL`, …
pub const ENV_PREFIX: &str = "SIWXOIDC_";
/// The prefix inherited from siwe-oidc. Still read, with no removal scheduled,
/// because live deployments set it. It ranks below [`ENV_PREFIX`].
pub const LEGACY_ENV_PREFIX: &str = "SIWEOIDC_";
/// The documented config file, looked up in the working directory and then in
/// each parent directory (figment's `Toml::file` search).
pub const CONFIG_FILE: &str = "siwx-oidc.toml";
/// The config file name inherited from siwe-oidc. Still read, below
/// [`CONFIG_FILE`].
pub const LEGACY_CONFIG_FILE: &str = "siwe-oidc.toml";

/// The layered configuration source. Precedence, lowest to highest:
///
/// 1. [`Config::default`]
/// 2. [`LEGACY_CONFIG_FILE`] (`siwe-oidc.toml`)
/// 3. [`CONFIG_FILE`] (`siwx-oidc.toml`)
/// 4. [`LEGACY_ENV_PREFIX`] variables (`SIWEOIDC_*`)
/// 5. [`ENV_PREFIX`] variables (`SIWXOIDC_*`)
///
/// So a key set under both names takes the new name's value, and a deployment
/// that sets only the legacy names keeps working unchanged. Every layer is
/// optional: a missing file contributes nothing, which is how the container
/// image runs (it ships no config file).
///
/// The files are `nested()`: their top-level tables are figment profiles
/// (`[default]`, `[global]`). Both env prefixes are `global()` and split on
/// `__`, so `SIWXOIDC_DEFAULT_CLIENTS__MYCLIENT=…` sets
/// `default_clients.myclient`. Prefix matching is case-insensitive, as in
/// figment itself.
///
/// Figment ranks profiles before merge order: anything in the `global`
/// profile beats anything in `default`. The ladder above therefore holds
/// between layers that write the same profile, and a file's `[default]`
/// table always ranks below the environment.
pub fn figment() -> Figment {
    Figment::from(Serialized::defaults(Config::default()))
        .merge(Toml::file(LEGACY_CONFIG_FILE).nested())
        .merge(Toml::file(CONFIG_FILE).nested())
        .merge(Env::prefixed(LEGACY_ENV_PREFIX).split("__").global())
        .merge(Env::prefixed(ENV_PREFIX).split("__").global())
}

/// The legacy configuration names a figment actually draws on, for the startup
/// deprecation warning. It holds variable NAMES and a file path only, never a
/// value: several of these variables carry secrets (`…_SIGNING_KEY_PEM`,
/// `…_MAS_SHARED_SECRET`).
#[derive(Debug, Default, PartialEq)]
pub struct LegacyNames {
    /// `SIWEOIDC_*` variables present in the process environment, sorted.
    pub env_vars: Vec<String>,
    /// The `siwe-oidc.toml` the figment found and read, if any.
    pub file: Option<PathBuf>,
}

impl LegacyNames {
    /// Inspects the process environment and the files `figment` resolved.
    pub fn detect(figment: &Figment) -> Self {
        LegacyNames {
            env_vars: legacy_env_var_names(std::env::vars_os().map(|(key, _)| key)),
            file: figment.metadata().find_map(|md| {
                let path = md.source.as_ref()?.file_path()?;
                (path.file_name()? == LEGACY_CONFIG_FILE).then(|| path.to_path_buf())
            }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.env_vars.is_empty() && self.file.is_none()
    }
}

/// The keys among `keys` that the legacy env provider would read, sorted.
/// Takes the keys alone, so no value can reach the caller.
fn legacy_env_var_names(keys: impl IntoIterator<Item = std::ffi::OsString>) -> Vec<String> {
    let mut names: Vec<String> = keys
        .into_iter()
        .map(|key| key.to_string_lossy().into_owned())
        .filter(|key| has_prefix(key, LEGACY_ENV_PREFIX))
        .collect();
    names.sort();
    names
}

/// ASCII case-insensitive prefix test, matching how figment's
/// `Env::prefixed` selects variables.
fn has_prefix(key: &str, prefix: &str) -> bool {
    key.len() >= prefix.len()
        && key.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Deserializes an optional URL, treating an empty (or all-whitespace) string
/// as `None`. Environment variables cannot express "unset" once a default
/// exists, so an empty value is how an operator switches an optional URL off.
fn empty_string_as_none<'de, D>(deserializer: D) -> Result<Option<Url>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<String>::deserialize(deserializer)? {
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => Url::parse(raw.trim())
            .map(Some)
            .map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}

/// Deserializes an optional string, treating an empty or blank value as `None`,
/// so `SIWXOIDC_RP_ID=` (a compose `${VAR:-}` default) means unset.
fn blank_string_as_none<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty()))
}

/// Deserializes an optional absolute `http`/`https` URL, treating an empty
/// string as `None` like [`empty_string_as_none`]. Anything else, a relative
/// path or another scheme, is an error, so a bad value stops the server at
/// startup instead of being published in discovery.
fn http_url_or_none<'de, D>(deserializer: D) -> Result<Option<Url>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(url) = empty_string_as_none(deserializer)? else {
        return Ok(None);
    };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(serde::de::Error::custom(format!(
            "expected an absolute http(s) URL, got {url}"
        )));
    }
    Ok(Some(url))
}

/// Deserializes an optional string that is a secret, or that may be one (the path of a
/// secret file, with the secret pasted into it). figment reads an environment value that
/// looks like a number or a boolean as one (a secret of digits only, say), and serde's
/// error for the wrong type quotes the value, which start-up prints. Such a value is
/// refused here without quoting it, with `not_a_string` as the reason. It is not
/// converted back to a string: `007` was read as 7, so the original is gone.
fn non_quoting_string<'de, D>(
    deserializer: D,
    not_a_string: &'static str,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{Error, Visitor};

    struct SecretVisitor(&'static str);
    impl<'de> Visitor<'de> for SecretVisitor {
        type Value = Option<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string")
        }
        fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }
        fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
        fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
        fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
        fn visit_i128<E: Error>(self, _: i128) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
        fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
        fn visit_u128<E: Error>(self, _: u128) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
        fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(E::custom(self.0))
        }
    }
    deserializer.deserialize_option(SecretVisitor(not_a_string))
}

/// A secret given inline (`mas_shared_secret`). See [`non_quoting_string`]. A secret file is
/// not parsed this way: its content is text.
fn secret_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    non_quoting_string(
        deserializer,
        "must be a string, but the value was read as a number or a boolean (the value is \
         not shown): quote it in the TOML file, or give it as a file",
    )
}

/// The path of a secret file (`mas_shared_secret_file`, `redis_password_file`), a blank
/// value meaning unset like [`blank_string_as_none`]. An operator who pastes the secret
/// itself into this setting must not see it echoed, by figment's type error for a value it
/// read as a number any more than by an "unreadable file" error (`secret_file::read`
/// refuses a path that is not absolute without showing it).
fn secret_file_path<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(non_quoting_string(
        deserializer,
        "must be the absolute path of a file (a string), but the value was read as a number \
         or a boolean (the value is not shown)",
    )?
    .map(|raw| raw.trim().to_string())
    .filter(|raw| !raw.is_empty()))
}

/// Deserializes `redis_url`. The error says that the value is not a URL and why, and
/// never quotes the value: a Redis URL carries the password in its user information,
/// and `Url`'s own `Deserialize` quotes the whole string in its error, which start-up
/// prints.
fn redis_url<'de, D>(deserializer: D) -> Result<Url, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Url::parse(&raw)
        .map_err(|e| serde::de::Error::custom(format!("redis_url is not a valid URL: {e}")))
}

/// The server's configuration. Deliberately **not** `Debug`: it holds secrets (the MAS
/// shared secret, the signing key, the Redis password inside `redis_url`, the secrets of
/// `default_clients`), and a `{:?}` of it in a log or a panic would print them. A test pins
/// that (`the_config_is_not_debug`).
#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub address: IpAddr,
    pub port: u16,
    pub base_url: Url,
    /// PKCS#8 PEM for the ES256 (P-256 ECDSA) signing key.
    /// If absent, a random key is generated on startup. Refused with
    /// `signing_backend = ephemeral` or `socket`.
    pub signing_key_pem: Option<String>,
    /// One or more **public** (SPKI `-----BEGIN PUBLIC KEY-----`) P-256 PEM
    /// blocks, concatenated, for signing keys this provider has RETIRED.
    ///
    /// They are appended to the published JWKS with their own derived `kid`s so
    /// that DID assertions minted before a rotation stay verifiable. Signing
    /// always uses `signing_key_pem` alone. A **private** key here is a hard
    /// startup error — see `oidc::parse_retired_verification_keys` for why the
    /// public-only restriction is load-bearing rather than fussy.
    ///
    /// Env: `SIWEOIDC_RETIRED_SIGNING_KEYS_PEM`
    pub retired_signing_keys_pem: Option<String>,
    /// Where the signing key is held: `pem` (this process, from
    /// `signing_key_pem`), `ephemeral` (generated at start) or `socket` (the
    /// `siwx-signer` process at `signer_socket`). Unset keeps the behaviour
    /// from before backends: `pem` when `signing_key_pem` is set, else
    /// `ephemeral`. See [`Config::signing_backend`].
    ///
    /// Env: `SIWXOIDC_SIGNING_BACKEND`
    pub signing_backend: Option<SigningBackendKind>,
    /// The `siwx-signer` socket, for `signing_backend = socket` only.
    ///
    /// Env: `SIWXOIDC_SIGNER_SOCKET`
    pub signer_socket: Option<PathBuf>,
    /// The bound on one signer round trip, in milliseconds (`socket` only).
    /// A signature not had in time fails the request with a 503.
    ///
    /// Env: `SIWXOIDC_SIGNER_TIMEOUT_MS`
    pub signer_timeout_ms: u64,
    /// Redis holding sessions, codes, tokens, clients and passkeys. A password goes in
    /// the URL's user information or, to keep it out of the environment, in
    /// `redis_password_file`, never both.
    #[serde(deserialize_with = "redis_url")]
    pub redis_url: Url,
    /// A file holding the Redis password (read once at start, one trailing newline
    /// removed); it becomes the password of `redis_url`, percent-encoded as needed. Start
    /// refuses it when `redis_url` already carries a password, when `redis_url` is a
    /// unix-socket URL of any spelling (the client reads such a password only from the
    /// URL's `pass` parameter) or cannot carry a password (no host), and when the file is
    /// not an absolute path to a regular file, is unreadable or empty, or has whitespace
    /// at either end, a control character or a byte order mark. An empty value means unset.
    /// Env: `SIWXOIDC_REDIS_PASSWORD_FILE`
    #[serde(default, deserialize_with = "secret_file_path")]
    pub redis_password_file: Option<String>,
    pub default_clients: HashMap<String, String>,
    /// The resource servers this provider issues access tokens for (RFC 8707), a map of
    /// a name of your choosing to a JSON entry `{"uri": …, "scopes": […]}`: the resource's
    /// canonical URI, as it names itself and as clients send it in `resource`, and the
    /// scopes it understands. Start-up refuses an entry that is not canonical (lowercase
    /// scheme and host, no default port, no query, fragment or trailing slash), lists no
    /// scope, lists one twice, or lists a scope that belongs to this provider or the
    /// homeserver (`openid`, `profile`, `offline_access`, `urn:matrix:*`, `urn:synapse:*`).
    /// A request that names one of these resources is granted its scopes only and gets
    /// RFC 9068 JWT access tokens with the URI as `aud` (`resource`, `access_token`).
    /// Optional members: `apps` (the only client ids, each in `default_clients`, that may
    /// ask for it), `account: "existing"` (no account is made for it, and its tokens name
    /// the chat account) and `sentence` (what the person says yes to on the sign-in page).
    /// Env: `SIWXOIDC_RESOURCES__<name>`
    pub resources: HashMap<String, String>,
    pub require_secret: bool,
    /// ID token lifetime in seconds. Default: 300 (5 minutes).
    pub id_token_ttl_secs: u64,
    pub eth_provider: Option<Url>,
    /// ENS reverse-lookup API URL. Appended with `/{address}` and must return
    /// JSON with an `ens_primary` field. Opt-in, no default: the API receives
    /// the Ethereum address of every `did:pkh:eip155` sign-in, and a default
    /// deployment must not send that to a third party. Setting it (for
    /// example `https://api.ensdata.net`) enables the HTTP lookup; an empty
    /// string (`SIWXOIDC_ENS_API_URL=`) disables it again.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub ens_api_url: Option<Url>,
    /// DID method names accepted at sign-in (e.g. ["pkh"]).
    /// Must be a subset of the methods registered in aqua-auth.
    pub supported_did_methods: Vec<String>,
    /// did:pkh namespaces accepted at sign-in (e.g. ["eip155", "ed25519", "p256"]).
    /// Must be a subset of the cipher suites registered in aqua-auth.
    pub supported_pkh_namespaces: Vec<String>,
    /// WebAuthn Relying Party ID (domain). Defaults to the hostname of `base_url`.
    /// An empty value is unset (as for `rp_origin` and `legacy_rp_id`).
    #[serde(default, deserialize_with = "blank_string_as_none")]
    pub rp_id: Option<String>,
    /// WebAuthn expected origin. Defaults to `base_url` (scheme + host + port).
    #[serde(default, deserialize_with = "blank_string_as_none")]
    pub rp_origin: Option<String>,
    /// The RP ID of the legacy ceremony (registration, linking, account and
    /// device flows). Setting it together with a different `rp_id` is what turns
    /// on two RPs: `rp_id` / `rp_origin` then name the unified RP. Without it
    /// there is one RP (`rp_id`, else the hostname of `base_url`).
    #[serde(default, deserialize_with = "blank_string_as_none")]
    pub legacy_rp_id: Option<String>,
    /// The MAS shared secret (MSC3861 mode); must equal Synapse's
    /// `matrix_authentication_service.secret`. It authenticates Synapse to
    /// `/oauth2/introspect` and `/oauth2/admin_token`, and this provider to
    /// Synapse's `/_synapse/mas/*`. When set, issued tokens carry the Matrix
    /// `mat_`/`mcr_` prefixes and scopes (tokens are opaque and stored in Redis
    /// in both modes) and those two endpoints become active. Set but empty (or only
    /// whitespace) is a start error, never "unset": see [`Config::read_secret_files`].
    /// Env: `SIWEOIDC_MAS_SHARED_SECRET`
    #[serde(default, deserialize_with = "secret_string")]
    pub mas_shared_secret: Option<String>,
    /// A file holding the MAS shared secret (read once at start, one trailing newline
    /// removed), in place of `mas_shared_secret`. Start refuses it together with
    /// `mas_shared_secret`, and when the file is not an absolute path to a regular file,
    /// is unreadable or empty, or has whitespace at either end, a control character or a
    /// byte order mark. An empty value means unset.
    /// Env: `SIWXOIDC_MAS_SHARED_SECRET_FILE`
    #[serde(default, deserialize_with = "secret_file_path")]
    pub mas_shared_secret_file: Option<String>,
    /// Synapse homeserver endpoint for provisioning calls (MSC3861 Agent C).
    /// Example: `http://matrix_synapse:8080`
    /// Env: `SIWEOIDC_SYNAPSE_ENDPOINT`
    pub synapse_endpoint: Option<Url>,
    /// Log output format: "pretty" (default, human-readable) or "json" (structured).
    /// Env: `SIWEOIDC_LOG_FORMAT`
    pub log_format: String,
    /// Matrix homeserver server_name (e.g. `matrix.inblock.io`).
    /// Needed wherever a full mxid is built: account and device actions,
    /// session teardown, `io.inblock.did` publication, the `io.inblock.mxid`
    /// userinfo claim and `GET /resolve`. Without it those degrade or are skipped.
    /// Env: `SIWEOIDC_MATRIX_SERVER_NAME`
    pub matrix_server_name: Option<String>,
    /// The domain of the mailbox address (`<localpart>@<mail_domain>`) of an account that
    /// signs in to a generic-class client. Unset: no account gets one. Must be a lowercase
    /// DNS name that is not an IP address, and is required when a static client allows
    /// `io.inblock.mail`; start-up refuses anything else.
    /// Env: `SIWXOIDC_MAIL_DOMAIN`
    #[serde(default)]
    pub mail_domain: Option<String>,
    /// This deployment's terms of service, advertised as `op_tos_uri` in
    /// discovery. Unset or empty (the default): the field is omitted, because
    /// no deployment should advertise terms it did not write. An absolute
    /// http(s) URL, checked at startup.
    /// Env: `SIWXOIDC_OP_TOS_URI`
    #[serde(default, deserialize_with = "http_url_or_none")]
    pub op_tos_uri: Option<Url>,
    /// This deployment's privacy policy, advertised as `op_policy_uri` in
    /// discovery. Same rules as [`Config::op_tos_uri`].
    /// Env: `SIWXOIDC_OP_POLICY_URI`
    #[serde(default, deserialize_with = "http_url_or_none")]
    pub op_policy_uri: Option<Url>,
    /// MSC4191: Account management URI advertised in OIDC discovery.
    /// When absent, defaults to `{base_url}/account`.
    /// Env: `SIWEOIDC_ACCOUNT_MANAGEMENT_URI`
    pub account_management_uri: Option<Url>,
    /// Optional allowlist of exact origins that `/account` terminal views may
    /// offer a "Return to {hostname}" link back to (handles Element's
    /// `rel="noreferrer"`). Each entry must be `https://host[:port]` with no
    /// path, query, fragment, userinfo, or trailing slash; `http://localhost`
    /// and `http://127.0.0.1` are permitted only when `base_url` is localhost.
    /// Env: `SIWXOIDC_ACCOUNT_RETURN_ORIGINS`
    #[serde(default)]
    pub account_return_origins: Vec<String>,
    /// Lifetime, in seconds, of an admin-scoped token minted at
    /// `POST /oauth2/admin_token`.
    ///
    /// Clamped in code to `admin_token::ADMIN_TOKEN_TTL_MIN..=ADMIN_TOKEN_TTL_MAX`
    /// — the configured value cannot promote the mint into a long-lived standing
    /// admin credential. Default: 300 (5 minutes).
    /// Env: `SIWEOIDC_ADMIN_TOKEN_TTL_SECS`
    pub admin_token_ttl_secs: u64,
    /// Localpart of the Synapse service user that admin-scoped tokens are bound
    /// to. Synapse 1.159 resolves the introspected `username` against its own
    /// `users` table, so this account is auto-provisioned (idempotently) on the
    /// first mint. Default: `siwx-admin`.
    /// Env: `SIWEOIDC_ADMIN_TOKEN_LOCALPART`
    pub admin_token_localpart: String,
    /// Absolute lifetime of every grant, in seconds, counted from the
    /// original authentication (I6): past it the refresh token and every
    /// access token of the grant are refused, however recently it was used.
    /// Unset (the default): no cap, a grant ends only after 90 days without a
    /// refresh. At least [`MIN_GRANT_ABSOLUTE_LIFETIME_SECS`]. Provisional (D1).
    /// Env: `SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS`
    #[serde(default)]
    pub grant_absolute_lifetime_secs: Option<u64>,
    /// The same per client id, overriding the global value for that client,
    /// longer or shorter (D1, provisional).
    /// Env: `SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS_BY_CLIENT__<client id>`
    #[serde(default)]
    pub grant_absolute_lifetime_secs_by_client: HashMap<String, u64>,
    /// Hosts a `backchannel_logout_uri` may name without the address check
    /// (OIDC Back-Channel Logout; the SSRF guard): a listed host may resolve
    /// to a loopback or private address and may use `http`. Matched against
    /// the URI's host, case-insensitively, any port. Empty (the default):
    /// every URI must be `https` and resolve only to public addresses.
    /// Env: `SIWXOIDC_BACKCHANNEL_LOGOUT_ALLOWED_HOSTS='["rp.internal"]'`
    #[serde(default)]
    pub backchannel_logout_allowed_hosts: Vec<String>,
    /// Refuse the dynamic registration of a client that may receive refresh
    /// tokens unless it registers a `backchannel_logout_uri` (D4,
    /// provisional). Enforced in generic mode only: in Matrix mode every grant
    /// is a Matrix device grant, which never sends a logout token. Default off.
    /// Env: `SIWXOIDC_BACKCHANNEL_LOGOUT_REQUIRED_FOR_REFRESH`
    #[serde(default)]
    pub backchannel_logout_required_for_refresh: bool,
    /// Revoke the grant when a superseded refresh token is presented (I5
    /// phase B): the rotation script that detects the reuse deletes the grant
    /// (never the Synapse device), so its current holder is refused too. Off
    /// (the default, phase A): reuse is refused and logged, nothing revoked.
    /// Stays off until the maintainers decide (design decision D2: 30 days of
    /// phase-A telemetry with every reuse event explained). Read once at startup.
    /// Env: `SIWXOIDC_REUSE_REVOKES_GRANT`
    #[serde(default)]
    pub reuse_revokes_grant: bool,
    // -- Session end removes its device (SS4). Every switch is off by default:
    // a build with all three off behaves as before them (model D8). --
    /// Flag 1. On: `POST /oauth2/revoke` of a Matrix-credential grant ends the
    /// session including its Synapse device (other grant kinds keep tokens-only
    /// revocation), every teardown becomes strict (Synapse delete, then the
    /// deleted-id marker, then revoke; a transient Synapse failure answers 503
    /// and revokes nothing), and a guest claim tears the pre-claim devices down.
    /// Off (the default): revoke keeps the device; teardown is best-effort and
    /// answers 200. Read once at startup.
    /// Env: `SIWXOIDC_REVOKE_DELETES_DEVICE`
    #[serde(default)]
    pub revoke_deletes_device: bool,
    /// Flag 2. On: every device delete plants a deleted-id marker and a sign-in
    /// naming such an id is refused. Off (the default): no marker is written.
    /// Env: `SIWXOIDC_REFUSE_DELETED_DEVICE_IDS`
    #[serde(default)]
    pub refuse_deleted_device_ids: bool,
    /// Flag 3. On: the device reaper runs. Off (the default): no reaper task.
    /// Env: `SIWXOIDC_DEVICE_REAPER_ENABLED`
    #[serde(default)]
    pub device_reaper_enabled: bool,
    /// Lifetime of a deleted-id marker (flag 2), seconds. Default 365 days.
    /// Env: `SIWXOIDC_DELETED_DEVICE_MARKER_TTL_SECS`
    pub deleted_device_marker_ttl_secs: u64,
    /// Localparts the device reaper (flag 3) never touches. Default empty.
    /// Env: `SIWXOIDC_DEVICE_REAPER_SPARE_USERS`
    #[serde(default)]
    pub device_reaper_spare_users: Vec<String>,
    /// Device reaper (flag 3): a pass deletes nothing and only reports (counts in
    /// the log, the full list in `device_reaper_report_path`). Default true, so
    /// turning flag 3 on starts with a dry run; set false to delete.
    /// Env: `SIWXOIDC_DEVICE_REAPER_DRY_RUN`
    pub device_reaper_dry_run: bool,
    /// Device reaper (flag 3): seconds between two passes of the fleet (one
    /// instance per interval holds the lease). Default 86400 (one day). A zero
    /// is read as one second.
    /// Env: `SIWXOIDC_DEVICE_REAPER_INTERVAL_SECS`
    pub device_reaper_interval_secs: u64,
    /// Device reaper (flag 3): added to the refresh-token lifetime (90 days) to
    /// give the idle time after which Synapse's `last_seen` makes a device a
    /// candidate. Default 604800 (7 days).
    /// Env: `SIWXOIDC_DEVICE_REAPER_MARGIN_SECS`
    pub device_reaper_margin_secs: u64,
    /// Device reaper (flag 3): when set, replaces the idle threshold (refresh
    /// lifetime plus margin) by this many seconds. A device with a live grant, a
    /// NULL `last_seen` or on a spared account is still never deleted. For a
    /// test deployment only; unset (the default) on production.
    /// Env: `SIWXOIDC_DEVICE_REAPER_MIN_IDLE_SECS`
    #[serde(default)]
    pub device_reaper_min_idle_secs: Option<u64>,
    /// Device reaper (flag 3): a file each pass writes its full list to (one
    /// JSON line per device with its account, type and verdict), mode 0600,
    /// replaced each pass. It holds Matrix ids in clear, so it belongs on the
    /// host only, never in logs or a repository. Unset (the default): no file.
    /// Env: `SIWXOIDC_DEVICE_REAPER_REPORT_PATH`
    #[serde(default)]
    pub device_reaper_report_path: Option<String>,
    // -- Guest server path (S1). Flat on purpose, like the rest of the struct. --
    /// Master switch for the guest server path. Off (the default): every other `guest_*` key is ignored and the guest endpoints do not exist. On: start-up runs `guest::validate_guest_config` and refuses to start when a prerequisite is missing.
    /// Env: `SIWXOIDC_GUEST_ENABLED`
    #[serde(default)]
    pub guest_enabled: bool,
    /// Whether a host may delete a meeting room (`POST /guest/meetings/delete`). Off (the default): the request answers 503 `disabled`; the list of a host's own deletions stays readable. The route is part of the guest path, so it exists only with `guest_enabled`.
    /// Env: `SIWXOIDC_MEETING_DELETE_ENABLED`
    #[serde(default)]
    pub meeting_delete_enabled: bool,
    /// Optional date and time in RFC 3339 (quoted in a TOML file). A room made before it that has no meeting mark in its create event may still be deleted, under the narrower rule for old rooms. Unset or blank: no such room. Unreadable: the service does not start.
    /// Env: `SIWXOIDC_MEETING_DELETE_OLD_ROOMS_BEFORE`
    #[serde(default, deserialize_with = "blank_string_as_none")]
    pub meeting_delete_old_rooms_before: Option<String>,
    /// The fixed Meet start URL a guest invitation leads to. Required when guest mode is on; https (http only for a `localhost` `base_url`). An empty string unsets it.
    /// Env: `SIWXOIDC_GUEST_CLIENT_URL`
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub guest_client_url: Option<Url>,
    /// The OIDC `client_id` of the Meet client guests sign in through. Required when guest mode is on.
    /// Env: `SIWXOIDC_GUEST_CLIENT_ID`
    #[serde(default)]
    pub guest_client_id: Option<String>,
    /// Optional display name of the guest client. It becomes the client's `client_name`, which is the name a new guest device gets in the device list; without one the device is named after `guest_client_id`. Unset or blank: the `client_id`. Only a device created after the change is named by it. Read at start-up, when the client is written again.
    /// Env: `SIWXOIDC_GUEST_CLIENT_NAME`
    #[serde(default)]
    pub guest_client_name: Option<String>,
    /// Redirect URIs the guest client may use. At least one is required when guest mode is on; each must be https (http only for a `localhost` `base_url`).
    /// Env: `SIWXOIDC_GUEST_CLIENT_REDIRECT_URIS`
    #[serde(default)]
    pub guest_client_redirect_uris: Vec<Url>,
    /// Localparts or DIDs allowed to create guest invitations. At least one is required when guest mode is on.
    /// Env: `SIWXOIDC_GUEST_HOSTS`
    #[serde(default)]
    pub guest_hosts: Vec<String>,
    /// How the guest client is deployed relative to this provider: `same-site` or `cross-site`. Anything else is refused when guest mode is on.
    /// Env: `SIWXOIDC_GUEST_CLIENT_TOPOLOGY`
    pub guest_client_topology: String,
    /// Longest lifetime of a guest session, in seconds. Must be non-zero when guest mode is on.
    /// Env: `SIWXOIDC_GUEST_SESSION_MAX_SECS`
    pub guest_session_max_secs: u64,
    /// Suffix appended to a guest's display name.
    /// Env: `SIWXOIDC_GUEST_NAME_SUFFIX`
    pub guest_name_suffix: String,
    /// Whether a guest is asked for an e-mail address at redeem: `off` (no address accepted), `optional` or `required`. The same for every invitation.
    /// Env: `SIWXOIDC_GUEST_EMAIL_POLICY`
    pub guest_email_policy: String,
    /// Allow invitations that any holder of the link may use (open links). Off by default.
    /// Env: `SIWXOIDC_GUEST_ALLOW_OPEN_LINKS`
    #[serde(default)]
    pub guest_allow_open_links: bool,
    /// Allow a guest to claim a persistent account. Off by default.
    /// Env: `SIWXOIDC_GUEST_CLAIM_ENABLED`
    #[serde(default)]
    pub guest_claim_enabled: bool,
    /// Quota: guests per invitation.
    /// Env: `SIWXOIDC_GUEST_MAX_GUESTS`
    pub guest_max_guests: u64,
    /// Quota: live invitations per host.
    /// Env: `SIWXOIDC_GUEST_HOST_MAX_INVITES`
    pub guest_host_max_invites: u64,
    /// Quota: live guests per host.
    /// Env: `SIWXOIDC_GUEST_HOST_MAX_LIVE_GUESTS`
    pub guest_host_max_live_guests: u64,
    /// Quota: invitations a host may create per hour.
    /// Env: `SIWXOIDC_GUEST_HOST_INVITES_PER_HOUR`
    pub guest_host_invites_per_hour: u64,
    /// Quota: active guests across the deployment.
    /// Env: `SIWXOIDC_GUEST_GLOBAL_MAX_ACTIVE`
    pub guest_global_max_active: u64,
    /// Quota: guest identities minted per day across the deployment.
    /// Env: `SIWXOIDC_GUEST_DAILY_MINT_MAX`
    pub guest_daily_mint_max: u64,
    /// Quota: claimed guest accounts across the deployment.
    /// Env: `SIWXOIDC_GUEST_MAX_CLAIMED`
    pub guest_max_claimed: u64,
    /// Quota: devices per guest.
    /// Env: `SIWXOIDC_GUEST_MAX_DEVICES`
    pub guest_max_devices: u64,
    /// Quota: device hand-offs per guest per minute.
    /// Env: `SIWXOIDC_GUEST_HANDOFF_PER_MINUTE`
    pub guest_handoff_per_minute: u64,
    /// Quota: uses of one open link.
    /// Env: `SIWXOIDC_GUEST_OPEN_LINK_MAX_USES`
    pub guest_open_link_max_uses: u64,
    /// Quota: longest lifetime of an open link, in seconds.
    /// Env: `SIWXOIDC_GUEST_OPEN_LINK_MAX_TTL_SECS`
    pub guest_open_link_max_ttl_secs: u64,
    /// Quota: live open links per host.
    /// Env: `SIWXOIDC_GUEST_HOST_MAX_OPEN_INVITES`
    pub guest_host_max_open_invites: u64,
    /// Brake: guests reaped within `guest_brake_reaping_secs` that pause minting.
    /// Env: `SIWXOIDC_GUEST_BRAKE_REAPING_COUNT`
    pub guest_brake_reaping_count: u64,
    /// Brake: the window, in seconds, over which `guest_brake_reaping_count` is counted.
    /// Env: `SIWXOIDC_GUEST_BRAKE_REAPING_SECS`
    pub guest_brake_reaping_secs: u64,
    /// Seconds between two ticks of the guest reaper. The reaper runs whether or not
    /// `guest_enabled` is set, so guests are still erased after an operator turns guests
    /// off. A zero is read as one second.
    /// Env: `SIWXOIDC_GUEST_REAPER_INTERVAL_SECS`
    pub guest_reaper_interval_secs: u64,
    /// Alert (GP-SEC-47): a `reaping` record due for longer than this many seconds.
    /// Zero turns the alert off.
    /// Env: `SIWXOIDC_GUEST_ALERT_REAPING_SECS`
    pub guest_alert_reaping_secs: u64,
    /// Alert: live guests at this percentage of `guest_global_max_active`. Zero is off.
    /// Env: `SIWXOIDC_GUEST_ALERT_LIVE_PCT`
    pub guest_alert_live_pct: u64,
    /// Alert: guests minted today at this percentage of `guest_daily_mint_max`. Zero is off.
    /// Env: `SIWXOIDC_GUEST_ALERT_DAILY_PCT`
    pub guest_alert_daily_pct: u64,
    /// Alert: more than this many refused guest requests in one minute, across
    /// instances. Zero is off.
    /// Env: `SIWXOIDC_GUEST_ALERT_REFUSALS_PER_MIN`
    pub guest_alert_refusals_per_min: u64,
    /// Seconds between two report-only orphan scans (guest accounts in Synapse that have
    /// no record). Zero turns the scan off.
    /// Env: `SIWXOIDC_GUEST_ORPHAN_REPORT_SECS`
    pub guest_orphan_report_secs: u64,
}

/// The shortest configurable absolute grant lifetime: a device code's
/// lifetime, the longest a client may legitimately take between the
/// authentication and the grant (the code flow takes at most 300 s). A shorter
/// cap would refuse grants before their first token.
pub const MIN_GRANT_ABSOLUTE_LIFETIME_SECS: u64 = siwx_oidc::db::DEVICE_CODE_LIFETIME;

impl Config {
    /// Reads the secrets that live in files (`mas_shared_secret_file`,
    /// `redis_password_file`), once, into `mas_shared_secret` and the password of
    /// `redis_url`, and refuses a `mas_shared_secret` that is empty. A setting that is not
    /// set changes nothing. The error names the setting and the path and never any
    /// content (see [`siwx_oidc::secret_file`]).
    pub fn read_secret_files(&mut self) -> Result<(), String> {
        use siwx_oidc::secret_file;
        if let Some(path) = self.mas_shared_secret_file.as_deref() {
            if self.mas_shared_secret.is_some() {
                return Err(secret_file::both_set(
                    "mas_shared_secret_file (SIWXOIDC_MAS_SHARED_SECRET_FILE)",
                    "mas_shared_secret (SIWXOIDC_MAS_SHARED_SECRET)",
                ));
            }
            let secret = secret_file::read("mas_shared_secret_file", path)?;
            self.mas_shared_secret = Some(secret);
            tracing::info!(path, "mas_shared_secret read from its file");
        }
        // A compose `${VAR:-}` default hands the server an empty `mas_shared_secret`. It
        // would switch Matrix mode on with a secret that every caller who sends an empty
        // field matches, so an empty or blank value is refused, not taken as unset: the
        // operator who meant "off" removes the variable, and the one who meant a secret
        // gives it one.
        if self
            .mas_shared_secret
            .as_deref()
            .is_some_and(|secret| secret.trim().is_empty())
        {
            return Err(
                "mas_shared_secret (SIWXOIDC_MAS_SHARED_SECRET) is set but empty: give \
                 it a value, give the secret as mas_shared_secret_file \
                 (SIWXOIDC_MAS_SHARED_SECRET_FILE), or remove the setting to leave Matrix mode off"
                    .into(),
            );
        }
        if let Some(path) = self.redis_password_file.as_deref() {
            self.redis_url = secret_file::redis_url_with_password_file(
                "redis_url (SIWXOIDC_REDIS_URL)",
                &self.redis_url,
                "redis_password_file (SIWXOIDC_REDIS_PASSWORD_FILE)",
                path,
            )?;
            tracing::info!(path, "redis_url password read from its file");
        }
        Ok(())
    }

    /// SS4: the session-end flags must be switched on together where they
    /// depend on each other, or the reason the combination is refused.
    ///
    /// Flag 1 without flag 2 is refused: strict teardown deletes the device,
    /// but nothing stops a client that proposes the same device id again from
    /// getting the deleted id recreated (H4b).
    pub fn check_session_end_flags(&self) -> Result<(), String> {
        if self.revoke_deletes_device && !self.refuse_deleted_device_ids {
            return Err("SIWXOIDC_REVOKE_DELETES_DEVICE is on but \
                 SIWXOIDC_REFUSE_DELETED_DEVICE_IDS is off: a client that proposes a \
                 deleted device id again would get it recreated. Turn \
                 SIWXOIDC_REFUSE_DELETED_DEVICE_IDS on as well, or \
                 SIWXOIDC_REVOKE_DELETES_DEVICE off."
                .to_string());
        }
        Ok(())
    }

    /// Validate `account_return_origins` (`SIWXOIDC_ACCOUNT_RETURN_ORIGINS`) at
    /// startup and return canonical `scheme://host[:port]` origin strings.
    ///
    /// Security (Grok D4): refuses wildcard hosts, arbitrary `http:` origins,
    /// paths, queries, fragments, userinfo, and trailing slashes so `/account`
    /// never becomes an open redirect. `http://localhost[:port]` and
    /// `http://127.0.0.1[:port]` are permitted only when `base_url` is itself
    /// localhost/127.0.0.1.
    pub fn validated_account_return_origins(&self) -> Result<Vec<String>, String> {
        let base_is_localhost = matches!(self.base_url.host_str(), Some("localhost" | "127.0.0.1"));
        let mut out = Vec::with_capacity(self.account_return_origins.len());
        for (idx, raw) in self.account_return_origins.iter().enumerate() {
            let entry_num = idx + 1;
            if raw.is_empty() || raw.trim() != raw {
                return Err(format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} must be a non-empty origin without leading or trailing whitespace"
                ));
            }
            // Check raw authority termination before Url::parse normalizes dot-segments (e.g. `/.`).
            if raw.ends_with('/')
                || raw.contains('?')
                || raw.contains('#')
                || raw
                    .split_once("://")
                    .is_some_and(|(_, rest)| rest.contains('/'))
            {
                return Err(format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} must be an exact origin (scheme://host[:port]) with no path, query, fragment, or trailing slash"
                ));
            }
            let url = Url::parse(raw).map_err(|_| {
                format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} is not a valid origin URL"
                )
            })?;
            if !url.username().is_empty() || url.password().is_some() || url.path() != "/" {
                return Err(format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} must not contain userinfo or a path"
                ));
            }
            let host = url.host_str().ok_or_else(|| {
                format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} must have a host"
                )
            })?;
            if host.contains('*') {
                return Err(format!(
                    "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                     entry #{entry_num} must not use a wildcard host; list exact origins"
                ));
            }
            match url.scheme() {
                "https" => {}
                "http" => {
                    if !base_is_localhost || !matches!(host, "localhost" | "127.0.0.1") {
                        return Err(format!(
                            "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                             entry #{entry_num} uses http, which is allowed only for localhost/127.0.0.1 when base_url is localhost"
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "account_return_origins (SIWXOIDC_ACCOUNT_RETURN_ORIGINS): \
                         entry #{entry_num} uses an unsupported scheme; expected https"
                    ));
                }
            }
            let canonical = url.origin().ascii_serialization();
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        }
        Ok(out)
    }

    /// The absolute-lifetime caps the grant store enforces (I6), or the
    /// reason the configured values are refused.
    pub fn grant_lifetime(&self) -> Result<siwx_oidc::db::grant::GrantLifetime, String> {
        let check = |name: String, secs: u64| {
            if secs < MIN_GRANT_ABSOLUTE_LIFETIME_SECS {
                Err(format!(
                    "{name} = {secs}: an absolute grant lifetime must be at least \
                     {MIN_GRANT_ABSOLUTE_LIFETIME_SECS} s (a device code's lifetime)"
                ))
            } else {
                Ok(())
            }
        };
        if let Some(secs) = self.grant_absolute_lifetime_secs {
            check("grant_absolute_lifetime_secs".to_string(), secs)?;
        }
        for (client_id, secs) in &self.grant_absolute_lifetime_secs_by_client {
            check(
                format!("grant_absolute_lifetime_secs_by_client.{client_id}"),
                *secs,
            )?;
        }
        Ok(siwx_oidc::db::grant::GrantLifetime {
            global_secs: self.grant_absolute_lifetime_secs,
            per_client_secs: std::sync::Arc::new(
                self.grant_absolute_lifetime_secs_by_client.clone(),
            ),
        })
    }
}

/// The values `signing_backend` takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningBackendKind {
    Pem,
    Ephemeral,
    Socket,
}

/// The signing backend start-up builds, resolved from `signing_backend`,
/// `signing_key_pem`, `signer_socket` and `signer_timeout_ms`. Holds no key
/// material: the `pem` backend reads `signing_key_pem` itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningBackend {
    /// The key from `signing_key_pem`, held in this process.
    Pem,
    /// A key generated at start, held in this process until it exits.
    Ephemeral,
    /// The `siwx-signer` process at `path`; each round trip bounded by `timeout`.
    Socket {
        path: PathBuf,
        timeout: std::time::Duration,
    },
}

impl Config {
    /// The signing backend, or why the configuration is refused at start.
    ///
    /// | `signing_backend` | needs | refuses |
    /// |---|---|---|
    /// | unset | nothing (`pem` with `signing_key_pem`, else `ephemeral`) | `signer_socket` |
    /// | `pem` | `signing_key_pem` | `signer_socket` |
    /// | `ephemeral` | nothing | `signing_key_pem`, `signer_socket` |
    /// | `socket` | `signer_socket`, a non-zero `signer_timeout_ms` | `signing_key_pem` |
    ///
    /// `signing_key_pem` is refused whatever layer set it (either env prefix or
    /// either config file): the figment merges them all into this one field.
    /// A `signer_socket` without `socket` is refused rather than ignored: an
    /// operator who set it meant the key to live elsewhere, and silently
    /// signing with a key in this process would defeat that.
    pub fn signing_backend(&self) -> Result<SigningBackend, String> {
        let pem = self.signing_key_pem.is_some();
        let kind = match self.signing_backend {
            Some(kind) => kind,
            None if pem => SigningBackendKind::Pem,
            None => SigningBackendKind::Ephemeral,
        };
        if kind != SigningBackendKind::Socket && self.signer_socket.is_some() {
            return Err(
                "signer_socket (SIWXOIDC_SIGNER_SOCKET) is set but signing_backend is \
                 not `socket`: set SIWXOIDC_SIGNING_BACKEND=socket to sign through the \
                 signer, or unset SIWXOIDC_SIGNER_SOCKET."
                    .to_string(),
            );
        }
        match kind {
            SigningBackendKind::Pem if !pem => Err("signing_backend = pem needs \
                 signing_key_pem (SIWXOIDC_SIGNING_KEY_PEM)."
                .to_string()),
            SigningBackendKind::Pem => Ok(SigningBackend::Pem),
            SigningBackendKind::Ephemeral if pem => Err("signing_backend = ephemeral refuses \
                 a configured signing_key_pem. Unset it (SIWXOIDC_SIGNING_KEY_PEM, \
                 SIWEOIDC_SIGNING_KEY_PEM and the entry in siwx-oidc.toml or siwe-oidc.toml), \
                 or set signing_backend = pem."
                .to_string()),
            SigningBackendKind::Ephemeral => Ok(SigningBackend::Ephemeral),
            SigningBackendKind::Socket if pem => Err("signing_backend = socket refuses \
                 signing_key_pem from every layer, because the signer process holds the key \
                 and this process must hold none. Remove it (SIWXOIDC_SIGNING_KEY_PEM, \
                 SIWEOIDC_SIGNING_KEY_PEM and the entry in siwx-oidc.toml or siwe-oidc.toml)."
                .to_string()),
            SigningBackendKind::Socket => {
                let path = self.signer_socket.clone().ok_or_else(|| {
                    "signing_backend = socket needs signer_socket (SIWXOIDC_SIGNER_SOCKET), \
                     the path of the siwx-signer socket."
                        .to_string()
                })?;
                if self.signer_timeout_ms == 0 {
                    return Err(
                        "signer_timeout_ms (SIWXOIDC_SIGNER_TIMEOUT_MS) must be at least 1: \
                         a zero bound fails every signature."
                            .to_string(),
                    );
                }
                Ok(SigningBackend::Socket {
                    path,
                    timeout: std::time::Duration::from_millis(self.signer_timeout_ms),
                })
            }
        }
    }
}

impl Config {
    /// `meeting_delete_old_rooms_before` in milliseconds since 1970, the unit of an event's
    /// `origin_server_ts`.
    pub fn meeting_delete_old_rooms_before_ms(&self) -> Result<Option<i64>, String> {
        let Some(raw) = self.meeting_delete_old_rooms_before.as_deref() else {
            return Ok(None);
        };
        chrono::DateTime::parse_from_rfc3339(raw.trim())
            .map(|t| Some(t.timestamp_millis()))
            .map_err(|e| format!("meeting_delete_old_rooms_before = {raw:?}: not RFC 3339: {e}"))
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            address: Ipv4Addr::new(127, 0, 0, 1).into(),
            port: 8000,
            base_url: Url::parse("http://127.0.0.1:8000").unwrap(),
            signing_key_pem: None,
            retired_signing_keys_pem: None,
            signing_backend: None,
            signer_socket: None,
            signer_timeout_ms: 2000,
            redis_url: Url::parse("redis://localhost").unwrap(),
            redis_password_file: None,
            default_clients: HashMap::default(),
            resources: HashMap::default(),
            require_secret: true,
            id_token_ttl_secs: 300,
            eth_provider: None,
            ens_api_url: None,
            supported_did_methods: vec!["pkh".to_string(), "key".to_string()],
            supported_pkh_namespaces: vec![
                "eip155".to_string(),
                "ed25519".to_string(),
                "p256".to_string(),
            ],
            rp_id: None,
            rp_origin: None,
            legacy_rp_id: None,
            mas_shared_secret: None,
            mas_shared_secret_file: None,
            synapse_endpoint: None,
            log_format: "pretty".to_string(),
            matrix_server_name: None,
            mail_domain: None,
            op_tos_uri: None,
            op_policy_uri: None,
            account_management_uri: None,
            account_return_origins: Vec::new(),
            admin_token_ttl_secs: 300,
            admin_token_localpart: "siwx-admin".to_string(),
            grant_absolute_lifetime_secs: None,
            grant_absolute_lifetime_secs_by_client: HashMap::new(),
            backchannel_logout_allowed_hosts: Vec::new(),
            backchannel_logout_required_for_refresh: false,
            reuse_revokes_grant: false,
            revoke_deletes_device: false,
            refuse_deleted_device_ids: false,
            device_reaper_enabled: false,
            deleted_device_marker_ttl_secs: 31_536_000,
            device_reaper_spare_users: Vec::new(),
            device_reaper_dry_run: true,
            device_reaper_interval_secs: 86_400,
            device_reaper_margin_secs: 604_800,
            device_reaper_min_idle_secs: None,
            device_reaper_report_path: None,
            guest_enabled: false,
            meeting_delete_enabled: false,
            meeting_delete_old_rooms_before: None,
            guest_client_url: None,
            guest_client_id: None,
            guest_client_name: None,
            guest_client_redirect_uris: Vec::new(),
            guest_hosts: Vec::new(),
            guest_client_topology: "same-site".to_string(),
            guest_session_max_secs: 7200,
            guest_name_suffix: " (Guest)".to_string(),
            guest_email_policy: "off".to_string(),
            guest_allow_open_links: false,
            guest_claim_enabled: false,
            guest_max_guests: 10,
            guest_host_max_invites: 5,
            guest_host_max_live_guests: 25,
            guest_host_invites_per_hour: 20,
            guest_global_max_active: 50,
            guest_daily_mint_max: 500,
            guest_max_claimed: 200,
            guest_max_devices: 8,
            guest_handoff_per_minute: 3,
            guest_open_link_max_uses: 10,
            guest_open_link_max_ttl_secs: 86400,
            guest_host_max_open_invites: 1,
            guest_brake_reaping_count: 50,
            guest_brake_reaping_secs: 900,
            guest_reaper_interval_secs: 15,
            guest_alert_reaping_secs: 900,
            guest_alert_live_pct: 80,
            guest_alert_daily_pct: 80,
            guest_alert_refusals_per_min: 50,
            guest_orphan_report_secs: 604_800,
        }
    }
}

#[cfg(test)]
// `figment::Jail::expect_with` fixes the closure's return type to
// `figment::Result<()>`; its error type is figment's, not ours to shrink.
#[allow(clippy::result_large_err)]
mod tests {
    //! The naming contract for configuration sources. Each test runs in a
    //! `figment::Jail`: a fresh temporary working directory (so no real
    //! `siwe-oidc.toml` / `siwx-oidc.toml` is in reach) and env vars that are
    //! restored when the jail drops.

    use super::*;
    use figment::Jail;

    #[test]
    fn the_old_rooms_date_is_rfc_3339_or_refused() {
        let ms = |v: Option<&str>| {
            Config {
                meeting_delete_old_rooms_before: v.map(Into::into),
                ..Config::default()
            }
            .meeting_delete_old_rooms_before_ms()
        };
        assert_eq!(ms(None), Ok(None));
        assert_eq!(ms(Some("1970-01-01T00:00:01Z")), Ok(Some(1000)));
        assert_eq!(ms(Some("1970-01-01T01:00:00+01:00")), Ok(Some(0)));
        for bad in ["2026-12-01", "yesterday", "1764547200"] {
            assert!(ms(Some(bad)).is_err(), "{bad}");
        }
        assert!(!Config::default().meeting_delete_enabled);
    }

    /// Removes every `SIWXOIDC_*` / `SIWEOIDC_*` variable the ambient
    /// environment carries (a shell that sourced `e2e/env.sh` has a dozen),
    /// so each test sees only the layers it sets up. Each variable is first
    /// registered with the jail, which records the original value and
    /// restores it on drop.
    fn scrub_config_env(jail: &mut Jail) {
        let ambient: Vec<String> = std::env::vars_os()
            .filter_map(|(key, _)| key.into_string().ok())
            .filter(|key| has_prefix(key, ENV_PREFIX) || has_prefix(key, LEGACY_ENV_PREFIX))
            .collect();
        for key in ambient {
            jail.set_env(&key, "");
            std::env::remove_var(&key);
        }
    }

    #[test]
    fn new_env_prefix_is_read() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_PORT", 4101);
            assert_eq!(figment().extract::<Config>()?.port, 4101);
            Ok(())
        });
    }

    #[test]
    fn the_mail_domain_is_unset_by_default_and_read_from_the_environment() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            assert_eq!(figment().extract::<Config>()?.mail_domain, None);
            jail.set_env("SIWXOIDC_MAIL_DOMAIN", "matrix.example.org");
            assert_eq!(
                figment().extract::<Config>()?.mail_domain.as_deref(),
                Some("matrix.example.org")
            );
            Ok(())
        });
    }

    #[test]
    fn an_empty_webauthn_rp_variable_means_unset() {
        // A compose file's `SIWXOIDC_RP_ID=${SIWXOIDC_RP_ID:-}` passes an empty
        // string; it must fall back to the default RP, not name an RP "".
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_BASE_URL", "https://issuer.example.org");
            jail.set_env("SIWXOIDC_RP_ID", "");
            jail.set_env("SIWXOIDC_RP_ORIGIN", " ");
            jail.set_env("SIWXOIDC_LEGACY_RP_ID", "");
            let config = figment().extract::<Config>()?;
            assert_eq!(config.rp_id, None);
            assert_eq!(config.rp_origin, None);
            assert_eq!(config.legacy_rp_id, None);
            let (wa, dispatch) = crate::webauthn::build_rp_dispatch(
                &config.base_url,
                config.rp_id.as_deref(),
                config.rp_origin.as_deref(),
                config.legacy_rp_id.as_deref(),
            )
            .expect("an empty RP variable builds the default RP");
            assert_eq!(wa.rp_id, "issuer.example.org");
            assert_eq!(dispatch.legacy_rp_id, "issuer.example.org");
            jail.set_env("SIWXOIDC_RP_ID", "example.org");
            assert_eq!(
                figment().extract::<Config>()?.rp_id.as_deref(),
                Some("example.org")
            );
            Ok(())
        });
    }

    #[test]
    fn guest_mode_is_off_with_the_documented_defaults_and_reads_the_environment() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let c = figment().extract::<Config>()?;
            assert!(!c.guest_enabled && !c.guest_allow_open_links && !c.guest_claim_enabled);
            assert_eq!(c.guest_client_url, None);
            assert_eq!(c.guest_client_name, None);
            assert!(c.guest_client_redirect_uris.is_empty() && c.guest_hosts.is_empty());
            assert_eq!(c.guest_client_topology, "same-site");
            assert_eq!(c.guest_name_suffix, " (Guest)");
            assert_eq!(
                [
                    c.guest_session_max_secs,
                    c.guest_max_guests,
                    c.guest_host_max_invites,
                    c.guest_host_max_live_guests,
                    c.guest_host_invites_per_hour,
                    c.guest_global_max_active,
                    c.guest_daily_mint_max,
                    c.guest_max_claimed,
                    c.guest_max_devices,
                    c.guest_handoff_per_minute,
                    c.guest_open_link_max_uses,
                    c.guest_open_link_max_ttl_secs,
                    c.guest_host_max_open_invites,
                    c.guest_brake_reaping_count,
                    c.guest_brake_reaping_secs,
                ],
                [7200, 10, 5, 25, 20, 50, 500, 200, 8, 3, 10, 86400, 1, 50, 900]
            );
            jail.set_env("SIWXOIDC_GUEST_ENABLED", "true");
            jail.set_env("SIWXOIDC_GUEST_HOSTS", r#"["alice","bob"]"#);
            jail.set_env(
                "SIWXOIDC_GUEST_CLIENT_URL",
                "https://meet.example.org/start",
            );
            jail.set_env("SIWXOIDC_GUEST_MAX_GUESTS", "3");
            let c = figment().extract::<Config>()?;
            assert!(c.guest_enabled);
            assert_eq!(c.guest_hosts, ["alice", "bob"]);
            assert_eq!(
                c.guest_client_url.map(String::from).as_deref(),
                Some("https://meet.example.org/start")
            );
            assert_eq!(c.guest_max_guests, 3);
            jail.set_env("SIWXOIDC_GUEST_CLIENT_URL", "");
            assert_eq!(figment().extract::<Config>()?.guest_client_url, None);
            jail.set_env("SIWXOIDC_GUEST_CLIENT_NAME", "Meet guest");
            assert_eq!(
                figment().extract::<Config>()?.guest_client_name.as_deref(),
                Some("Meet guest")
            );
            Ok(())
        });
    }

    #[test]
    fn legacy_env_prefix_is_still_read() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_PORT", 4102);
            assert_eq!(figment().extract::<Config>()?.port, 4102);
            Ok(())
        });
    }

    #[test]
    fn new_env_prefix_beats_legacy_when_both_are_set() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_PORT", 4103);
            jail.set_env("SIWXOIDC_PORT", 4104);
            assert_eq!(figment().extract::<Config>()?.port, 4104);
            Ok(())
        });
    }

    #[test]
    fn both_env_prefixes_keep_the_double_underscore_split() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_DEFAULT_CLIENTS__ALPHA", "from-legacy");
            jail.set_env("SIWXOIDC_DEFAULT_CLIENTS__BETA", "from-new");
            let clients = figment().extract::<Config>()?.default_clients;
            assert_eq!(
                clients.get("alpha").map(String::as_str),
                Some("from-legacy")
            );
            assert_eq!(clients.get("beta").map(String::as_str), Some("from-new"));
            Ok(())
        });
    }

    #[test]
    fn resources_are_a_map_of_json_entries_from_the_file_and_the_environment() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.create_file(
                CONFIG_FILE,
                "[default.resources]\nmcp = '{\"uri\":\"https://mcp.example.org/mcp\",\"scopes\":[\"aqua:read\"]}'\n",
            )?;
            jail.set_env(
                "SIWXOIDC_RESOURCES__FILES",
                r#"{"uri":"https://files.example.org","scopes":["files:read"]}"#,
            );
            let resources = figment().extract::<Config>()?.resources;
            let registry = siwx_oidc::resource::Registry::parse(&resources)?;
            assert!(registry.find("https://mcp.example.org/mcp").is_some());
            assert_eq!(
                registry
                    .find("https://files.example.org")
                    .map(|r| r.scopes.clone()),
                Some(vec!["files:read".to_string()])
            );
            assert!(Config::default().resources.is_empty());
            Ok(())
        });
    }

    #[test]
    fn legacy_file_is_still_read() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.create_file(LEGACY_CONFIG_FILE, "[default]\nport = 4105\n")?;
            assert_eq!(figment().extract::<Config>()?.port, 4105);
            Ok(())
        });
    }

    #[test]
    fn new_file_overrides_legacy_file() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.create_file(LEGACY_CONFIG_FILE, "[default]\nport = 4106\n")?;
            jail.create_file(CONFIG_FILE, "[default]\nport = 4107\n")?;
            assert_eq!(figment().extract::<Config>()?.port, 4107);
            Ok(())
        });
    }

    #[test]
    fn missing_config_files_are_fine() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let figment = figment();
            let config = figment.extract::<Config>()?;
            assert_eq!(config.port, Config::default().port);
            assert!(
                figment.metadata().all(|md| md
                    .source
                    .as_ref()
                    .and_then(|s| s.file_path())
                    .is_none()),
                "no provider may report a file source when no file exists"
            );
            Ok(())
        });
    }

    /// All five layers at once. Key `k` is written by every layer up to and
    /// including the one it is named for, so its value can only come from that
    /// layer if the order is exactly defaults < legacy file < new file <
    /// legacy env < new env.
    #[test]
    fn full_precedence_ladder() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.create_file(
                LEGACY_CONFIG_FILE,
                "[default]\nport = 1001\nid_token_ttl_secs = 1001\n\
                 admin_token_ttl_secs = 1001\nadmin_token_localpart = \"legacy-file\"\n",
            )?;
            jail.create_file(
                CONFIG_FILE,
                "[default]\nid_token_ttl_secs = 2002\n\
                 admin_token_ttl_secs = 2002\nadmin_token_localpart = \"new-file\"\n",
            )?;
            jail.set_env("SIWEOIDC_ADMIN_TOKEN_TTL_SECS", 3003);
            jail.set_env("SIWEOIDC_ADMIN_TOKEN_LOCALPART", "legacy-env");
            jail.set_env("SIWXOIDC_ADMIN_TOKEN_LOCALPART", "new-env");

            let config = figment().extract::<Config>()?;
            assert_eq!(
                config.log_format, "pretty",
                "untouched key keeps its default"
            );
            assert_eq!(config.port, 1001, "legacy file beats defaults");
            assert_eq!(config.id_token_ttl_secs, 2002, "new file beats legacy file");
            assert_eq!(
                config.admin_token_ttl_secs, 3003,
                "legacy env beats new file"
            );
            assert_eq!(
                config.admin_token_localpart, "new-env",
                "new env beats legacy env"
            );
            Ok(())
        });
    }

    #[test]
    fn client_key_file_var_is_not_server_config() {
        // `siwx-oidc-auth` reads `SIWX_KEY_FILE`. The server prefix is
        // `SIWXOIDC_`, so the two must never meet.
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWX_KEY_FILE", "/nonexistent/identity.pem");
            assert_eq!(Env::prefixed(ENV_PREFIX).iter().count(), 0);
            assert_eq!(Env::prefixed(LEGACY_ENV_PREFIX).iter().count(), 0);
            figment().extract::<Config>()?;
            Ok(())
        });
    }

    #[test]
    fn legacy_env_names_are_matched_like_figment_and_reported_by_name() {
        let keys = [
            "SIWXOIDC_PORT",
            "SIWEOIDC_SIGNING_KEY_PEM",
            "PATH",
            "siweoidc_base_url",
            "SIWX_KEY_FILE",
            "SIWEOIDC",
        ]
        .map(std::ffi::OsString::from);
        assert_eq!(
            legacy_env_var_names(keys),
            vec!["SIWEOIDC_SIGNING_KEY_PEM", "siweoidc_base_url"]
        );
    }

    #[test]
    fn deprecation_reports_legacy_env_and_file() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_PORT", 4108);
            jail.create_file(LEGACY_CONFIG_FILE, "")?;
            let legacy = LegacyNames::detect(&figment());
            assert_eq!(legacy.env_vars, vec!["SIWEOIDC_PORT"]);
            let file = legacy.file.expect("the legacy file must be reported");
            assert_eq!(file.file_name().unwrap(), LEGACY_CONFIG_FILE);
            Ok(())
        });
    }

    #[test]
    fn deprecation_is_silent_when_only_new_names_are_used() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_PORT", 4109);
            jail.create_file(CONFIG_FILE, "[default]\nport = 4110\n")?;
            assert!(LegacyNames::detect(&figment()).is_empty());
            Ok(())
        });
    }

    #[test]
    fn legal_uris_are_unset_by_default() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let config: Config = figment().extract()?;
            assert!(config.op_tos_uri.is_none());
            assert!(config.op_policy_uri.is_none());
            Ok(())
        });
    }

    #[test]
    fn legal_uris_are_read_under_both_prefixes_and_from_the_file() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_OP_TOS_URI", "https://id.example.org/terms");
            jail.set_env("SIWEOIDC_OP_POLICY_URI", "https://id.example.org/privacy");
            let config: Config = figment().extract()?;
            assert_eq!(
                config.op_tos_uri.as_ref().map(Url::as_str),
                Some("https://id.example.org/terms")
            );
            assert_eq!(
                config.op_policy_uri.as_ref().map(Url::as_str),
                Some("https://id.example.org/privacy")
            );

            scrub_config_env(jail);
            jail.create_file(
                CONFIG_FILE,
                "[default]\nop_tos_uri = \"https://id.example.org/file-terms\"\n",
            )?;
            let config: Config = figment().extract()?;
            assert_eq!(
                config.op_tos_uri.as_ref().map(Url::as_str),
                Some("https://id.example.org/file-terms")
            );
            // An empty value unsets it again, as for every optional URL.
            jail.set_env("SIWXOIDC_OP_TOS_URI", "");
            let config: Config = figment().extract()?;
            assert!(config.op_tos_uri.is_none());
            Ok(())
        });
    }

    /// A value that is not an absolute http(s) URL fails extraction, which is
    /// the startup `unwrap` in `axum_lib::main`: the server refuses to start
    /// rather than advertise it. The error names the key.
    #[test]
    fn a_legal_uri_that_is_not_an_absolute_http_url_fails_startup() {
        for bad in [
            "/legal/terms-of-use.html",
            "javascript:alert(1)",
            "mailto:legal@example.org",
            "not a url",
        ] {
            Jail::expect_with(|jail| {
                scrub_config_env(jail);
                jail.set_env("SIWXOIDC_OP_POLICY_URI", bad);
                let err = match figment().extract::<Config>() {
                    Ok(_) => panic!("{bad:?} must be refused"),
                    Err(e) => e.to_string(),
                };
                assert!(
                    err.to_ascii_lowercase().contains("op_policy_uri"),
                    "the error must name the key, got: {err}"
                );
                Ok(())
            });
        }
    }

    /// An empty value switches the lookup off even over a configured one, so
    /// an operator can disable ENS from the environment without editing the
    /// file.
    #[test]
    fn empty_ens_api_url_disables_the_lookup() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.create_file(
                CONFIG_FILE,
                "[default]\nens_api_url = \"https://ens.example.org\"\n",
            )?;
            jail.set_env("SIWXOIDC_ENS_API_URL", "");
            let config: Config = figment().extract()?;
            assert!(config.ens_api_url.is_none());
            Ok(())
        });
    }

    /// ENS is opt-in: a default deployment sends no Ethereum address to a
    /// third-party API. Setting the variable, under either prefix, enables it.
    #[test]
    fn ens_api_url_is_off_by_default_and_enabled_by_setting_it() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let config: Config = figment().extract()?;
            assert!(
                config.ens_api_url.is_none(),
                "a default deployment must make no third-party ENS call"
            );
            jail.set_env("SIWEOIDC_ENS_API_URL", "https://api.ensdata.net");
            let config: Config = figment().extract()?;
            assert_eq!(
                config.ens_api_url.as_ref().map(Url::as_str),
                Some("https://api.ensdata.net/")
            );
            jail.set_env("SIWXOIDC_ENS_API_URL", "https://ens.example.org");
            let config: Config = figment().extract()?;
            assert_eq!(
                config.ens_api_url.as_ref().map(Url::as_str),
                Some("https://ens.example.org/")
            );
            Ok(())
        });
    }

    #[test]
    fn no_absolute_grant_lifetime_is_configured_by_default() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let config = figment().extract::<Config>()?;
            assert_eq!(config.grant_absolute_lifetime_secs, None);
            assert!(config.grant_absolute_lifetime_secs_by_client.is_empty());
            let lifetime = config.grant_lifetime().expect("defaults are valid");
            assert!(!lifetime.is_configured());
            Ok(())
        });
    }

    #[test]
    fn absolute_grant_lifetimes_are_read_under_both_prefixes() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_GRANT_ABSOLUTE_LIFETIME_SECS", 86_400);
            jail.set_env(
                "SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS_BY_CLIENT__ALPHA",
                3_600,
            );
            jail.set_env(
                "SIWEOIDC_GRANT_ABSOLUTE_LIFETIME_SECS_BY_CLIENT__BETA",
                172_800,
            );
            let lifetime = figment().extract::<Config>()?.grant_lifetime().unwrap();
            assert_eq!(lifetime.cap_for("alpha"), Some(3_600));
            assert_eq!(
                lifetime.cap_for("beta"),
                Some(172_800),
                "a per-client value overrides the global one"
            );
            assert_eq!(lifetime.cap_for("gamma"), Some(86_400));
            jail.set_env("SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS", 7_200);
            let config = figment().extract::<Config>()?;
            assert_eq!(
                config.grant_absolute_lifetime_secs,
                Some(7_200),
                "new beats legacy"
            );
            Ok(())
        });
    }

    /// SS4: the three session-end flags are off and the companion settings
    /// have their documented defaults unless an operator sets them.
    #[test]
    fn ss4_flags_are_off_by_default_and_read_from_the_environment() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            for c in [figment().extract::<Config>()?, Config::default()] {
                assert!(!c.revoke_deletes_device);
                assert!(!c.refuse_deleted_device_ids);
                assert!(!c.device_reaper_enabled);
                assert_eq!(c.deleted_device_marker_ttl_secs, 31_536_000);
                assert!(c.device_reaper_spare_users.is_empty());
                assert!(c.device_reaper_dry_run);
                assert_eq!(c.device_reaper_interval_secs, 86_400);
                assert_eq!(c.device_reaper_margin_secs, 604_800);
                assert_eq!(c.device_reaper_min_idle_secs, None);
                assert_eq!(c.device_reaper_report_path, None);
            }
            jail.set_env("SIWXOIDC_REVOKE_DELETES_DEVICE", "true");
            jail.set_env("SIWXOIDC_REFUSE_DELETED_DEVICE_IDS", "true");
            jail.set_env("SIWXOIDC_DEVICE_REAPER_ENABLED", "true");
            jail.set_env("SIWXOIDC_DELETED_DEVICE_MARKER_TTL_SECS", "60");
            jail.set_env("SIWXOIDC_DEVICE_REAPER_SPARE_USERS", r#"["agent"]"#);
            let c = figment().extract::<Config>()?;
            assert!(c.revoke_deletes_device && c.refuse_deleted_device_ids);
            assert!(c.device_reaper_enabled);
            assert_eq!(c.deleted_device_marker_ttl_secs, 60);
            assert_eq!(c.device_reaper_spare_users, vec!["agent".to_string()]);
            jail.set_env("SIWXOIDC_DEVICE_REAPER_DRY_RUN", "false");
            jail.set_env("SIWXOIDC_DEVICE_REAPER_INTERVAL_SECS", "5");
            jail.set_env("SIWXOIDC_DEVICE_REAPER_MARGIN_SECS", "6");
            jail.set_env("SIWXOIDC_DEVICE_REAPER_MIN_IDLE_SECS", "7");
            jail.set_env(
                "SIWXOIDC_DEVICE_REAPER_REPORT_PATH",
                "/var/lib/reaper.jsonl",
            );
            let c = figment().extract::<Config>()?;
            assert!(!c.device_reaper_dry_run);
            assert_eq!(c.device_reaper_interval_secs, 5);
            assert_eq!(c.device_reaper_margin_secs, 6);
            assert_eq!(c.device_reaper_min_idle_secs, Some(7));
            assert_eq!(
                c.device_reaper_report_path.as_deref(),
                Some("/var/lib/reaper.jsonl")
            );
            Ok(())
        });
    }

    /// Reuse enforcement (I5 phase B) is off unless an operator turns it on,
    /// under either prefix; the new prefix beats the legacy one.
    #[test]
    fn reuse_enforcement_is_off_by_default_and_read_under_both_prefixes() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            assert!(!figment().extract::<Config>()?.reuse_revokes_grant);
            assert!(!Config::default().reuse_revokes_grant);
            jail.set_env("SIWEOIDC_REUSE_REVOKES_GRANT", "true");
            assert!(figment().extract::<Config>()?.reuse_revokes_grant);
            jail.set_env("SIWXOIDC_REUSE_REVOKES_GRANT", "false");
            assert!(
                !figment().extract::<Config>()?.reuse_revokes_grant,
                "new beats legacy"
            );
            jail.set_env("SIWEOIDC_REUSE_REVOKES_GRANT", "false");
            jail.set_env("SIWXOIDC_REUSE_REVOKES_GRANT", "true");
            assert!(figment().extract::<Config>()?.reuse_revokes_grant);
            Ok(())
        });
    }

    /// SS4: flag 1 alone recreates a deleted device id when a client proposes
    /// it again (H4b), so flag 1 without flag 2 refuses to start.
    #[test]
    fn config_flag1_without_flag2_refuses_to_start() {
        let flag1_alone = Config {
            revoke_deletes_device: true,
            ..Config::default()
        };
        let err = flag1_alone.check_session_end_flags().unwrap_err();
        assert!(err.contains("SIWXOIDC_REVOKE_DELETES_DEVICE"), "{err}");
        assert!(err.contains("SIWXOIDC_REFUSE_DELETED_DEVICE_IDS"), "{err}");
        for (flag1, flag2) in [(false, false), (false, true), (true, true)] {
            let c = Config {
                revoke_deletes_device: flag1,
                refuse_deleted_device_ids: flag2,
                ..Config::default()
            };
            assert_eq!(c.check_session_end_flags(), Ok(()), "{flag1} {flag2}");
        }
    }

    #[test]
    fn an_absolute_grant_lifetime_shorter_than_a_device_code_is_refused() {
        let global = Config {
            grant_absolute_lifetime_secs: Some(MIN_GRANT_ABSOLUTE_LIFETIME_SECS - 1),
            ..Config::default()
        };
        let err = global.grant_lifetime().unwrap_err();
        assert!(err.contains("grant_absolute_lifetime_secs"), "{err}");
        let per_client = Config {
            grant_absolute_lifetime_secs_by_client: HashMap::from([("a".to_string(), 0)]),
            ..Config::default()
        };
        let err = per_client.grant_lifetime().unwrap_err();
        assert!(
            err.contains("grant_absolute_lifetime_secs_by_client.a"),
            "{err}"
        );
        let shortest = Config {
            grant_absolute_lifetime_secs: Some(MIN_GRANT_ABSOLUTE_LIFETIME_SECS),
            ..Config::default()
        };
        assert_eq!(
            shortest.grant_lifetime().unwrap().cap_for("a"),
            Some(MIN_GRANT_ABSOLUTE_LIFETIME_SECS)
        );
    }

    // -- signing_backend ------------------------------------------------------

    /// A stand-in for a PEM: `signing_backend` judges presence, never content.
    const PEM_FIXTURE: &str = "not-a-secret-test-fixture";

    fn backend_of(jail: &mut Jail) -> Result<SigningBackend, String> {
        let _ = jail;
        figment()
            .extract::<Config>()
            .map_err(|e| e.to_string())?
            .signing_backend()
    }

    #[test]
    fn an_unset_backend_keeps_the_behaviour_from_before_backends() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            assert_eq!(backend_of(jail), Ok(SigningBackend::Ephemeral));
            jail.set_env("SIWXOIDC_SIGNING_KEY_PEM", PEM_FIXTURE);
            assert_eq!(backend_of(jail), Ok(SigningBackend::Pem));
            Ok(())
        });
        assert_eq!(Config::default().signing_backend, None);
        assert_eq!(Config::default().signer_timeout_ms, 2000);
    }

    #[test]
    fn pem_needs_a_pem_and_ephemeral_refuses_one_from_any_layer() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_SIGNING_BACKEND", "pem");
            assert!(backend_of(jail)
                .unwrap_err()
                .contains("needs signing_key_pem"));
            jail.set_env("SIWXOIDC_SIGNING_KEY_PEM", PEM_FIXTURE);
            assert_eq!(backend_of(jail), Ok(SigningBackend::Pem));

            jail.set_env("SIWXOIDC_SIGNING_BACKEND", "ephemeral");
            assert!(backend_of(jail).unwrap_err().contains("ephemeral refuses"));
            Ok(())
        });
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_SIGNING_BACKEND", "ephemeral");
            assert_eq!(backend_of(jail), Ok(SigningBackend::Ephemeral));
            jail.create_file(
                LEGACY_CONFIG_FILE,
                &format!("[default]\nsigning_key_pem = \"{PEM_FIXTURE}\"\n"),
            )?;
            assert!(backend_of(jail).unwrap_err().contains("ephemeral refuses"));
            Ok(())
        });
    }

    #[test]
    fn socket_needs_a_socket_and_a_timeout_and_reads_both() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_SIGNING_BACKEND", "socket");
            assert!(backend_of(jail)
                .unwrap_err()
                .contains("needs signer_socket"));
            jail.set_env("SIWXOIDC_SIGNER_SOCKET", "/run/siwx-signer/signer.sock");
            assert_eq!(
                backend_of(jail),
                Ok(SigningBackend::Socket {
                    path: PathBuf::from("/run/siwx-signer/signer.sock"),
                    timeout: std::time::Duration::from_millis(2000),
                })
            );
            jail.set_env("SIWXOIDC_SIGNER_TIMEOUT_MS", 750);
            assert_eq!(
                backend_of(jail),
                Ok(SigningBackend::Socket {
                    path: PathBuf::from("/run/siwx-signer/signer.sock"),
                    timeout: std::time::Duration::from_millis(750),
                })
            );
            jail.set_env("SIWXOIDC_SIGNER_TIMEOUT_MS", 0);
            assert!(backend_of(jail).unwrap_err().contains("at least 1"));
            Ok(())
        });
        // The legacy prefix names the backend too, as it names every setting.
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWEOIDC_SIGNING_BACKEND", "socket");
            jail.set_env("SIWEOIDC_SIGNER_SOCKET", "/run/siwx-signer/signer.sock");
            assert!(matches!(
                backend_of(jail),
                Ok(SigningBackend::Socket { .. })
            ));
            Ok(())
        });
    }

    /// The socket backend refuses a PEM whichever layer sets it: either env
    /// prefix, either config file.
    #[test]
    fn socket_refuses_a_pem_from_every_layer() {
        /// One layer that can carry `signing_key_pem`.
        enum Layer {
            Env(&'static str),
            File(&'static str),
        }
        let layers = [
            Layer::Env("SIWXOIDC_SIGNING_KEY_PEM"),
            Layer::Env("SIWEOIDC_SIGNING_KEY_PEM"),
            Layer::File(CONFIG_FILE),
            Layer::File(LEGACY_CONFIG_FILE),
        ];
        for (n, layer) in layers.iter().enumerate() {
            Jail::expect_with(|jail| {
                scrub_config_env(jail);
                jail.set_env("SIWXOIDC_SIGNING_BACKEND", "socket");
                jail.set_env("SIWXOIDC_SIGNER_SOCKET", "/run/siwx-signer/signer.sock");
                assert!(backend_of(jail).is_ok(), "layer {n}: fine without a PEM");
                match layer {
                    Layer::Env(name) => jail.set_env(name, PEM_FIXTURE),
                    Layer::File(name) => {
                        jail.create_file(
                            name,
                            &format!("[default]\nsigning_key_pem = \"{PEM_FIXTURE}\"\n"),
                        )?;
                    }
                }
                let err = backend_of(jail).expect_err("a PEM is refused");
                assert!(err.contains("socket refuses"), "layer {n}: {err}");
                assert!(
                    !err.contains(PEM_FIXTURE),
                    "the refusal names no value: {err}"
                );
                Ok(())
            });
        }
    }

    #[test]
    fn a_signer_socket_without_the_socket_backend_is_refused() {
        for backend in [None, Some("pem"), Some("ephemeral")] {
            Jail::expect_with(|jail| {
                scrub_config_env(jail);
                if backend != Some("ephemeral") {
                    jail.set_env("SIWXOIDC_SIGNING_KEY_PEM", PEM_FIXTURE);
                }
                if let Some(backend) = backend {
                    jail.set_env("SIWXOIDC_SIGNING_BACKEND", backend);
                }
                jail.set_env("SIWXOIDC_SIGNER_SOCKET", "/run/siwx-signer/signer.sock");
                let err = backend_of(jail).expect_err("a stray socket is refused");
                assert!(err.contains("signer_socket"), "{backend:?}: {err}");
                Ok(())
            });
        }
    }

    #[test]
    fn an_unknown_backend_is_a_start_error() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_SIGNING_BACKEND", "hsm");
            assert!(figment().extract::<Config>().is_err());
            Ok(())
        });
    }

    // -- Secrets from files -----------------------------------------------------------

    use rand::Rng;
    use siwx_oidc::test_support::{leaked_window, random_secret, redis_url_with_password};

    /// Writes `content` to `name` in the jail's directory and returns the absolute path.
    fn secret_file(jail: &Jail, name: &str, content: &str) -> String {
        let path = jail.directory().join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn the_secret_file_options_are_unset_by_default_and_blank_means_unset() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let mut c = figment().extract::<Config>()?;
            assert_eq!(
                (
                    c.mas_shared_secret_file.clone(),
                    c.redis_password_file.clone()
                ),
                (None, None)
            );
            // A compose `${VAR:-}` default passes an empty string.
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET_FILE", "");
            jail.set_env("SIWXOIDC_REDIS_PASSWORD_FILE", " ");
            c = figment().extract::<Config>()?;
            assert_eq!(
                (
                    c.mas_shared_secret_file.clone(),
                    c.redis_password_file.clone()
                ),
                (None, None)
            );
            // Nothing set: reading changes nothing, and touches no file.
            c.read_secret_files().unwrap();
            assert!(c.mas_shared_secret.is_none());
            assert_eq!(c.redis_url.as_str(), "redis://localhost");
            Ok(())
        });
    }

    #[test]
    fn the_mas_shared_secret_is_read_from_its_file_under_both_prefixes_and_the_toml() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let secret = random_secret(48);
            let path = secret_file(jail, "mas", &format!("{secret}\n"));
            for name in [
                "SIWXOIDC_MAS_SHARED_SECRET_FILE",
                "SIWEOIDC_MAS_SHARED_SECRET_FILE",
            ] {
                jail.set_env(name, &path);
                let mut c = figment().extract::<Config>()?;
                c.read_secret_files().unwrap();
                assert_eq!(
                    c.mas_shared_secret.as_deref(),
                    Some(secret.as_str()),
                    "{name}"
                );
                std::env::remove_var(name);
            }
            jail.create_file(
                "siwx-oidc.toml",
                &format!("[default]\nmas_shared_secret_file = {path:?}\n"),
            )?;
            let mut c = figment().extract::<Config>()?;
            c.read_secret_files().unwrap();
            assert_eq!(
                c.mas_shared_secret.as_deref(),
                Some(secret.as_str()),
                "the toml"
            );
            Ok(())
        });
    }

    #[test]
    fn a_mas_shared_secret_given_inline_and_as_a_file_refuses_to_start() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let (inline, in_file) = (random_secret(40), random_secret(40));
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", &inline);
            jail.set_env(
                "SIWXOIDC_MAS_SHARED_SECRET_FILE",
                secret_file(jail, "mas", &in_file),
            );
            let mut c = figment().extract::<Config>()?;
            let error = c.read_secret_files().unwrap_err();
            assert!(
                error.contains("mas_shared_secret_file") && error.contains("both set"),
                "{error}"
            );
            for secret in [&inline, &in_file] {
                assert_eq!(
                    leaked_window(&error, secret),
                    None,
                    "the error holds a secret"
                );
            }
            // An empty inline value is set too (a compose default is how that happens):
            // the refusal is loud, not a silent pick of one of the two.
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", "");
            let mut c = figment().extract::<Config>()?;
            assert!(c.read_secret_files().unwrap_err().contains("both set"));
            Ok(())
        });
    }

    #[test]
    fn an_unreadable_or_empty_mas_secret_file_refuses_to_start_naming_the_setting_and_the_path() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            for (name, content) in [
                ("missing", None),
                ("empty", Some("")),
                ("newline", Some("\n")),
            ] {
                let path = match content {
                    Some(content) => secret_file(jail, name, content),
                    None => jail.directory().join(name).to_str().unwrap().to_string(),
                };
                jail.set_env("SIWXOIDC_MAS_SHARED_SECRET_FILE", &path);
                let mut c = figment().extract::<Config>()?;
                let error = c.read_secret_files().unwrap_err();
                assert!(
                    error.contains("mas_shared_secret_file") && error.contains(&path),
                    "{name}: {error}"
                );
                assert!(
                    c.mas_shared_secret.is_none(),
                    "{name}: no secret is left half set"
                );
            }
            Ok(())
        });
    }

    #[test]
    fn the_redis_password_is_read_from_its_file_into_the_url() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            // Characters that need encoding, a `%` sequence, and a random tail.
            let password = format!("p%41:/@?#{}", random_secret(32));
            let path = secret_file(jail, "redis", &format!("{password}\r\n"));
            jail.set_env("SIWXOIDC_REDIS_URL", "redis://redis.example.org:6380/3");
            jail.set_env("SIWEOIDC_REDIS_PASSWORD_FILE", &path);
            let mut c = figment().extract::<Config>()?;
            c.read_secret_files().unwrap();
            let client = bb8_redis::redis::Client::open(c.redis_url.as_str()).unwrap();
            let info = client.get_connection_info();
            assert_eq!(info.redis_settings().password(), Some(password.as_str()));
            assert_eq!(info.redis_settings().db(), 3);
            assert_eq!(c.redis_url.host_str(), Some("redis.example.org"));
            assert_eq!(c.redis_url.port(), Some(6380));
            Ok(())
        });
    }

    #[test]
    fn the_redis_password_file_is_refused_where_it_cannot_apply_or_cannot_be_read() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let (in_url, in_file) = (random_secret(40), random_secret(40));
            let path = secret_file(jail, "redis", &in_file);
            jail.set_env("SIWXOIDC_REDIS_PASSWORD_FILE", &path);

            // The URL already carries a password: both ways, one of them is too many.
            jail.set_env(
                "SIWXOIDC_REDIS_URL",
                redis_url_with_password(&in_url, "redis.example.org"),
            );
            let error = figment()
                .extract::<Config>()?
                .read_secret_files()
                .unwrap_err();
            assert!(
                error.contains("redis_password_file") && error.contains("both set"),
                "{error}"
            );
            for secret in [&in_url, &in_file] {
                assert_eq!(
                    leaked_window(&error, secret),
                    None,
                    "the error holds a secret"
                );
            }

            // A URL with no host cannot carry one.
            jail.set_env("SIWXOIDC_REDIS_URL", "redis+unix:///run/redis.sock");
            let error = figment()
                .extract::<Config>()?
                .read_secret_files()
                .unwrap_err();
            assert!(
                error.contains("redis_url") && error.contains("cannot carry a password"),
                "{error}"
            );

            // Unreadable and empty files, with a URL that can carry one.
            jail.set_env("SIWXOIDC_REDIS_URL", "redis://redis.example.org");
            let missing = jail.directory().join("none").to_str().unwrap().to_string();
            let empty = secret_file(jail, "empty", "\n");
            for file in [&missing, &empty] {
                jail.set_env("SIWXOIDC_REDIS_PASSWORD_FILE", file);
                let mut c = figment().extract::<Config>()?;
                let error = c.read_secret_files().unwrap_err();
                assert!(
                    error.contains("redis_password_file") && error.contains(file.as_str()),
                    "{error}"
                );
                assert_eq!(
                    c.redis_url.as_str(),
                    "redis://redis.example.org",
                    "the URL is untouched"
                );
            }
            Ok(())
        });
    }

    /// Url's own `Deserialize` quotes the whole string in its error, and start-up prints
    /// that error. A mistyped port next to an inline password must not print the password.
    #[test]
    fn a_redis_url_that_does_not_parse_is_refused_without_quoting_it() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let password = random_secret(40);
            let bad = redis_url_with_password(&password, "redis.example.org:not-a-port");
            for from_env in [true, false] {
                if from_env {
                    jail.set_env("SIWXOIDC_REDIS_URL", &bad);
                } else {
                    std::env::remove_var("SIWXOIDC_REDIS_URL");
                    jail.create_file(
                        "siwx-oidc.toml",
                        &format!("[default]\nredis_url = {bad:?}\n"),
                    )?;
                }
                let error = figment()
                    .extract::<Config>()
                    .err()
                    .expect("the URL is refused");
                for shown in [error.to_string(), format!("{error:?}")] {
                    assert!(
                        shown.contains("redis_url"),
                        "the refusal names the setting: {shown}"
                    );
                    assert_eq!(
                        leaked_window(&shown, &password),
                        None,
                        "from_env={from_env}: {shown}"
                    );
                }
            }
            Ok(())
        });
    }

    /// A `{:?}` of the configuration in a log line or a panic would print its secrets,
    /// so the type has no `Debug` to call.
    #[test]
    fn the_config_is_not_debug() {
        use std::fmt::Debug;
        use std::marker::PhantomData;
        struct Probe<T>(PhantomData<T>);
        trait Fallback {
            const IS_DEBUG: bool = false;
        }
        impl<T> Fallback for Probe<T> {}
        impl<T: Debug> Probe<T> {
            const IS_DEBUG: bool = true;
        }
        assert!(
            std::hint::black_box(Probe::<String>::IS_DEBUG),
            "the probe sees a type that is Debug"
        );
        assert!(
            !std::hint::black_box(Probe::<Config>::IS_DEBUG),
            "Config must not derive Debug: it holds secrets"
        );
    }

    /// figment reads `1234567890` as a number, and serde's error for the wrong type
    /// quotes it. A secret made of digits is refused without being shown.
    #[test]
    fn a_mas_secret_that_figment_reads_as_a_number_is_refused_without_quoting_it() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            for value in ["1234567890123456", "true", "0.5", "-7"] {
                jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", value);
                let error = figment().extract::<Config>().err().expect("refused");
                for shown in [error.to_string(), format!("{error:?}")] {
                    assert!(
                        shown.to_lowercase().contains("mas_shared_secret"),
                        "names the setting: {shown}"
                    );
                    assert!(
                        !shown.contains(value),
                        "{value}: the error quotes the value: {shown}"
                    );
                }
            }
            // A string, however it is spelt, is still taken as it is.
            for value in ["abc123", "12345678-abcd", "", "not-a-secret-test-fixture"] {
                jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", value);
                let c = figment().extract::<Config>()?;
                assert_eq!(c.mas_shared_secret.as_deref(), Some(value), "{value:?}");
            }
            std::env::remove_var("SIWXOIDC_MAS_SHARED_SECRET");
            assert_eq!(figment().extract::<Config>()?.mas_shared_secret, None);
            Ok(())
        });
    }

    /// O-F1: the compose `${VAR:-}` default hands the server an empty secret. Start-up
    /// refuses it (and a blank one) rather than starting in Matrix mode with a secret that
    /// an empty form field matches. Unset and a real value are untouched.
    #[test]
    fn an_empty_or_blank_inline_mas_secret_is_refused_at_start() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            for (name, value) in [
                ("SIWXOIDC_MAS_SHARED_SECRET", ""),
                ("SIWXOIDC_MAS_SHARED_SECRET", "   "),
                ("SIWEOIDC_MAS_SHARED_SECRET", ""),
            ] {
                jail.set_env(name, value);
                let mut c = figment().extract::<Config>()?;
                let error = c.read_secret_files().unwrap_err();
                assert!(
                    error.contains("mas_shared_secret") && error.contains("empty"),
                    "{name}={value:?}: {error}"
                );
                std::env::remove_var(name);
            }
            // The blank file setting is unset (a compose default), the inline one is not.
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", "");
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET_FILE", "");
            let error = figment()
                .extract::<Config>()?
                .read_secret_files()
                .unwrap_err();
            assert!(error.contains("mas_shared_secret"), "{error}");
            // Unset, and a real value, start.
            std::env::remove_var("SIWXOIDC_MAS_SHARED_SECRET");
            std::env::remove_var("SIWXOIDC_MAS_SHARED_SECRET_FILE");
            figment().extract::<Config>()?.read_secret_files().unwrap();
            jail.set_env("SIWXOIDC_MAS_SHARED_SECRET", "not-a-secret-test-fixture");
            figment().extract::<Config>()?.read_secret_files().unwrap();
            Ok(())
        });
    }

    /// O-F2: the secret pasted into a file setting is not echoed, whether figment reads
    /// it as a number (its type error quotes the value) or as a string (a path that is
    /// not absolute is not shown).
    #[test]
    fn a_secret_pasted_into_a_file_setting_is_refused_without_being_shown() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let digits = rand::thread_rng()
                .gen_range(10u64.pow(17)..10u64.pow(18))
                .to_string();
            for name in [
                "SIWXOIDC_MAS_SHARED_SECRET_FILE",
                "SIWXOIDC_REDIS_PASSWORD_FILE",
            ] {
                jail.set_env(name, &digits);
                let error = figment().extract::<Config>().err().expect("refused");
                for shown in [error.to_string(), format!("{error:?}")] {
                    assert!(
                        shown.to_lowercase().contains("_file"),
                        "{name}: names the setting: {shown}"
                    );
                    assert_eq!(leaked_window(&shown, &digits), None, "{name}: {shown}");
                }
                let pasted = random_secret(40);
                jail.set_env(name, &pasted);
                let mut c = figment().extract::<Config>()?;
                let error = c.read_secret_files().unwrap_err();
                assert!(error.contains("absolute"), "{name}: {error}");
                assert_eq!(leaked_window(&error, &pasted), None, "{name}: {error}");
                std::env::remove_var(name);
            }
            // A TOML number is refused the same way.
            jail.create_file(
                "siwx-oidc.toml",
                &format!("[default]\nmas_shared_secret_file = {digits}\n"),
            )?;
            let error = figment().extract::<Config>().err().expect("refused");
            assert_eq!(leaked_window(&format!("{error:?}"), &digits), None);
            Ok(())
        });
    }

    /// Grok F2: a unix-socket `redis_url` with a host (`localhost`) took the file's
    /// password into its user information, where the client does not look. Refused,
    /// whatever the scheme's spelling or the host.
    #[test]
    fn a_redis_password_file_is_refused_with_a_unix_socket_url() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            let password = random_secret(40);
            jail.set_env(
                "SIWXOIDC_REDIS_PASSWORD_FILE",
                secret_file(jail, "redis", &password),
            );
            for url in [
                "redis+unix:///run/redis.sock",
                "redis+unix://localhost/run/redis.sock",
                "valkey+unix://localhost/run/valkey.sock?db=1",
                "unix://localhost/run/redis.sock",
            ] {
                jail.set_env("SIWXOIDC_REDIS_URL", url);
                let mut c = figment().extract::<Config>()?;
                let error = c.read_secret_files().unwrap_err();
                assert!(
                    error.contains("redis_password_file") && error.contains("unix-socket"),
                    "{url}: {error}"
                );
                assert_eq!(c.redis_url.as_str(), url, "the URL is untouched");
                assert_eq!(leaked_window(&error, &password), None, "{error}");
            }
            Ok(())
        });
    }

    #[test]
    fn account_return_origins_enforces_strict_origin_allowlist() {
        Jail::expect_with(|jail| {
            scrub_config_env(jail);
            jail.set_env("SIWXOIDC_BASE_URL", "https://id.example.org");
            jail.set_env(
                "SIWXOIDC_ACCOUNT_RETURN_ORIGINS",
                r#"["https://element.example.org","https://app.example.org:8443","https://element.example.org"]"#,
            );
            let cfg = figment().extract::<Config>()?;
            assert_eq!(
                cfg.validated_account_return_origins().unwrap(),
                vec![
                    "https://element.example.org".to_string(),
                    "https://app.example.org:8443".to_string(),
                ]
            );

            for bad in [
                "https://element.example.org/",
                "https://a.example/.",
                "https://element.example.org/app",
                "https://element.example.org?next=/",
                "https://element.example.org#frag",
                "https://user:supersecretpass@element.example.org",
                "supersecretscheme:supersecretpass@element.example.org",
                "https://*.example.org",
                "http://element.example.org",
                "http://localhost:8080",
                "javascript:alert(1)",
                "",
            ] {
                let mut c = cfg.clone();
                c.account_return_origins = vec![bad.to_string()];
                let err = c.validated_account_return_origins().expect_err(&format!(
                    "must reject {bad:?} when base_url is https://id.example.org"
                ));
                assert!(err.contains("entry #1"), "missing 1-based index: {err}");
                assert!(
                    !err.contains("supersecretpass")
                        && !err.contains("supersecretscheme")
                        && !err.contains("element.example.org")
                        && !err.contains("a.example"),
                    "validation error leaked raw origin/userinfo: {err}"
                );
            }

            // Localhost http is permitted ONLY when base_url is localhost/127.0.0.1.
            let mut local = cfg;
            local.base_url = Url::parse("http://localhost:18080").unwrap();
            local.account_return_origins = vec![
                "http://localhost:8080".to_string(),
                "http://127.0.0.1:3000".to_string(),
            ];
            assert_eq!(
                local.validated_account_return_origins().unwrap(),
                vec![
                    "http://localhost:8080".to_string(),
                    "http://127.0.0.1:3000".to_string(),
                ]
            );
            local.account_return_origins = vec!["http://element.example.org".to_string()];
            assert!(local.validated_account_return_origins().is_err());
            Ok(())
        });
    }
}
