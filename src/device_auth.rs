use axum::response::Html;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::introspect::generate_opaque_token;
use crate::oidc::CustomError;
use crate::synapse_client::SynapseClient;
use siwx_oidc::credential_store::{did_has_credential_bounded, PasskeyCheck};
use siwx_oidc::db::tokens::digest;
use siwx_oidc::db::*;
use siwx_oidc::redact::fingerprint;

/// CAIP-122 nonce-store category for device-approval nonces (C1). The stored
/// binding is the `user_code` the nonce was minted for.
pub const CAIP122_NONCE_CATEGORY_DEVICE: &str = "device";

/// The Resources audience a device-approval CAIP-122 message must name. Binding
/// the message to this audience (operation binding) prevents a signature minted
/// for another purpose (e.g. login or an account action) from being replayed to
/// approve a device. Built identically at mint time and at validation time.
fn device_approval_resource(config: &Config) -> String {
    format!("{}/device", config.base_url.as_str().trim_end_matches('/'))
}

/// Consonant alphabet for user codes (base-20, no vowels to avoid profanity).
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Length of the user code in characters (excluding the separator).
const USER_CODE_LEN: usize = 6;

/// Generate a 6-character user code from consonants, formatted as XXX-XXX.
///
/// 6 consonants from a 20-character alphabet give log2(20^6) ≈ 25.9 bits of
/// entropy, which is comfortably above the ~20-bit minimum recommended by
/// RFC 8628 §6.1 for the lifetime of a device code (`DEVICE_CODE_LIFETIME`, 1800s).
///
/// The shorter format ensures the code fits in narrow client display widgets
/// (notably the Element X mobile verification screen).
pub fn generate_user_code() -> String {
    let mut rng = rand::thread_rng();
    let chars: Vec<u8> = (0..USER_CODE_LEN)
        .map(|_| USER_CODE_ALPHABET[rng.gen_range(0..USER_CODE_ALPHABET.len())])
        .collect();
    let mid = USER_CODE_LEN / 2;
    let left = std::str::from_utf8(&chars[..mid]).unwrap();
    let right = std::str::from_utf8(&chars[mid..]).unwrap();
    format!("{}-{}", left, right)
}

/// The form of `POST /device_authorization`. Unknown fields are ignored (no
/// `deny_unknown_fields`), as RFC 6749 3.1 asks of an authorization server.
#[derive(Deserialize)]
pub struct DeviceAuthRequest {
    pub client_id: String,
    pub scope: Option<String>,
    /// The account the device asks to be signed in as: `mxid:@localpart:server_name`
    /// (see [`parse_login_hint`]).
    #[serde(default)]
    pub login_hint: Option<String>,
}

/// The prefix of a `login_hint` that names a Matrix account, the form MAS reads.
const LOGIN_HINT_MXID_PREFIX: &str = "mxid:";

/// The longest Matrix user ID the specification allows, in bytes.
const MAX_MXID_LEN: usize = 255;

/// Read the `login_hint` of a device authorization request into the Matrix ID of
/// the account the code is for.
///
/// The accepted form is `mxid:@localpart:server_name`, naming an account on this
/// deployment's homeserver (`matrix_server_name`, the name every MXID here is built
/// with). An absent or empty hint is no hint: RFC 6749 3.1 treats a parameter sent
/// without a value as omitted. Any other value that is not that form, or that names
/// another homeserver, is refused with `invalid_request` before a code exists, so a
/// client learns that its hint was not taken instead of getting a code that any
/// account could approve. Only the syntax and the server are checked here; whether
/// the account exists is not, so this endpoint answers the same for every localpart. A
/// localpart with an uppercase letter is refused too: every localpart this server
/// derives is lowercase, so no account of that name can exist.
pub fn parse_login_hint(
    raw: Option<&str>,
    server_name: Option<&str>,
) -> Result<Option<String>, CustomError> {
    let raw = match raw {
        None | Some("") => return Ok(None),
        Some(raw) => raw,
    };
    let refuse = |why: String| {
        CustomError::BadRequestToken(crate::oidc::TokenError {
            error: openidconnect::core::CoreErrorResponseType::InvalidRequest,
            error_description: format!("login_hint {why}"),
        })
    };
    let malformed = || refuse("must have the form mxid:@localpart:server_name".to_string());
    let mxid = raw
        .strip_prefix(LOGIN_HINT_MXID_PREFIX)
        .ok_or_else(malformed)?;
    if mxid.len() > MAX_MXID_LEN {
        return Err(refuse(format!(
            "names a Matrix ID longer than {MAX_MXID_LEN} bytes"
        )));
    }
    let (localpart, server) = crate::resolve::split_mxid(mxid).map_err(|_| malformed())?;
    // Every localpart this server derives is lowercase, so a hint with an uppercase
    // letter names an account that cannot exist and could never be approved.
    if localpart.chars().any(char::is_uppercase) {
        return Err(refuse(
            "names an account with an uppercase letter; account names here are lowercase"
                .to_string(),
        ));
    }
    let own = server_name.ok_or_else(|| {
        refuse("cannot be checked: this server has no Matrix server name configured".to_string())
    })?;
    if server != own {
        return Err(refuse(format!(
            "names an account on {server}; this server signs in accounts on {own} only"
        )));
    }
    Ok(Some(mxid.to_string()))
}

/// Whether a code that names the account `expected_mxid` would be redeemed for
/// another one, `localpart`. A code that names no account never is; a stored value
/// that is not a Matrix ID matches nothing.
pub fn names_another_account(expected_mxid: Option<&str>, localpart: &str) -> bool {
    expected_mxid.is_some_and(|mxid| {
        crate::resolve::split_mxid(mxid)
            .map(|(expected, _)| expected != localpart)
            .unwrap_or(true)
    })
}

#[derive(Serialize)]
pub struct DeviceAuthResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// RFC 8628 Device Authorization endpoint.
///
/// Validates the client, generates a device code and user code, stores both in
/// Redis, and returns the URIs the device should display to the user.
///
/// Outside delegated-auth mode it refuses before anything is stored, with the
/// same `unsupported_grant_type` the token endpoint gives the grant: a code
/// issued there could be approved by the user but never redeemed. A generic-class
/// client is refused the same way with `unauthorized_client`, because the grant mints
/// a Matrix session ([`crate::oidc::refuse_device_grant_for`]).
pub async fn device_authorization(
    config: &Config,
    db_client: &(dyn DBClient + Sync),
    form: DeviceAuthRequest,
) -> Result<DeviceAuthResponse, CustomError> {
    if !crate::oidc::delegated_auth_enabled(config) {
        return Err(crate::oidc::device_grant_unsupported());
    }

    // 1. Validate client_id
    let client = db_client
        .get_client(form.client_id.clone())
        .await?
        .ok_or_else(|| CustomError::BadRequest("Unknown client_id".to_string()))?;
    crate::oidc::refuse_device_grant_for(&client)?;
    // The account the device asks for, refused before anything is stored when it is
    // malformed or names another homeserver.
    let expected_mxid = parse_login_hint(
        form.login_hint.as_deref(),
        config.matrix_server_name.as_deref(),
    )?;

    // 2. Generate codes
    let device_code = generate_opaque_token("dvc_");
    let user_code = generate_user_code();
    debug!(raw_scope = ?form.scope, "device_authorization: scope from client");
    let scope = form.scope.unwrap_or_else(|| "openid".to_string());
    // A proposed device id outside the accepted charset is refused here, before any
    // code is stored (RFC 6749 5.2 `invalid_scope`), never replaced by a minted id.
    if crate::oidc::scope_device_id(&scope).is_err() {
        return Err(CustomError::BadRequestToken(crate::oidc::TokenError {
            error: openidconnect::core::CoreErrorResponseType::InvalidScope,
            error_description: crate::oidc::INVALID_DEVICE_ID_MSG.to_string(),
        }));
    }

    // 3. Build entry
    let mut entry = DeviceCodeEntry::new(
        &user_code,
        form.client_id,
        scope.clone(),
        chrono::Utc::now().timestamp(),
    );
    let login_hint = expected_mxid.is_some();
    entry.expected_mxid = expected_mxid;

    // 4. Store device code and user_code -> device_code mapping
    db_client
        .set_device_code(&device_code, &entry, DEVICE_CODE_LIFETIME)
        .await?;
    db_client
        .set_user_code_mapping(&user_code, &device_code, DEVICE_CODE_LIFETIME)
        .await?;

    // 5. Build verification URIs
    let base = config.base_url.as_str().trim_end_matches('/');
    let verification_uri = format!("{}/device", base);
    let verification_uri_complete = format!("{}?user_code={}", verification_uri, user_code);

    info!(
        device_code_fp = %fingerprint(&device_code),
        user_code_fp = %fingerprint(&user_code),
        scope = %scope,
        login_hint,
        "device_authorization issued"
    );

    Ok(DeviceAuthResponse {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in: DEVICE_CODE_LIFETIME,
        interval: DEVICE_CODE_INTERVAL,
    })
}

// -- Approval page (GET/POST /device) ----------------------------------------

#[derive(Deserialize)]
pub struct DevicePageQuery {
    pub user_code: Option<String>,
}

/// Sanitize a user-supplied code string for safe HTML interpolation.
///
/// The expected format is `[A-Z0-9-]` (consonant codes from `generate_user_code`
/// or any historic alphanumeric format). Any other character is dropped, and
/// the result is capped at 16 chars to bound memory.
fn sanitize_user_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(16)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Serve the device approval HTML page.
///
/// Visual language mirrors the siwx-oidc landing page (`js/ui/src/App.svelte`):
/// Satoshi from fontshare, `#f5f5f5` background with an ambient orange glow,
/// white card on top, orange gradient primary button, ghost-styled "Deny".
///
/// `legal_footer` is [`crate::oidc::legal_footer_html`] for this deployment
/// (empty when no terms or privacy policy are configured).
#[cfg(test)]
pub fn device_page(query: DevicePageQuery, base_url: &str, legal_footer: &str) -> Html<String> {
    device_page_with_rp(query, base_url, legal_footer, false)
}

/// Serve the device approval HTML page with explicit two-RP toggle (`two_rp`).
pub fn device_page_with_rp(
    query: DevicePageQuery,
    base_url: &str,
    legal_footer: &str,
    two_rp: bool,
) -> Html<String> {
    let user_code = sanitize_user_code(query.user_code.as_deref().unwrap_or(""));
    let base = base_url.trim_end_matches('/');
    let legacy_button = if two_rp {
        r##"<button class="btn btn-secondary" id="btn-passkey-legacy" onclick="approvePasskey(false, true)" style="margin-top:8px;">
          <span>Sign in with a passkey linked to a wallet</span>
        </button>"##
    } else {
        ""
    };
    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link href="https://api.fontshare.com/css?f[]=satoshi@300,400,500,700,900&display=swap" rel="stylesheet">
<style>{css}</style>
</head>
<body data-user-code="{user_code}" data-base="{base}" data-two-rp="{two_rp}">
<div class="login-page">
  <div class="ambient-glow"></div>
  <div class="login-card">
    <div class="card-inner">
      <div class="logo-area">
        <img src="/img/inblockio-logo.png" alt="inblock.io" class="logo logo-single">
      </div>

      <div id="code-section" class="auth-section">
        <h1 class="title">Verify device</h1>
        <p class="subtitle">Enter the code shown on your device to continue.</p>
        <input type="text" id="user_code" class="code-input" placeholder="XXX-XXX"
               value="{user_code}" maxlength="9"
               autocomplete="off" autocapitalize="characters" spellcheck="false">
        <button class="btn btn-primary" id="btn-verify" onclick="lookupCode()">
          <span>Verify code</span>
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="btn-icon btn-icon-right">
            <path fill-rule="evenodd" d="M3 10a.75.75 0 0 1 .75-.75h10.638L10.23 5.29a.75.75 0 1 1 1.04-1.08l5.5 5.25a.75.75 0 0 1 0 1.08l-5.5 5.25a.75.75 0 1 1-1.04-1.08l4.158-3.96H3.75A.75.75 0 0 1 3 10Z" clip-rule="evenodd"/>
          </svg>
        </button>
      </div>

      <div id="auth-section" class="auth-section hidden">
        <h1 class="title">Approve device</h1>
        <p class="subtitle">Confirm this code matches what's shown on your device.</p>
        <div class="code-chip" id="display-code"></div>
        <p id="expected-account" class="account-note hidden"></p>

        <button class="btn btn-primary" id="btn-wallet" onclick="approveWallet()">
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
        </button>

        <div class="divider" id="passkey-divider">
          <div class="divider-line"></div>
          <span class="divider-text">or</span>
          <div class="divider-line"></div>
        </div>

        <p id="passkey-unavailable" class="account-note hidden">This account has no passkey that can approve here. Sign in with your wallet. To use a passkey next time, sign in with your wallet on the login page and choose Link a passkey.</p>
        <p id="account-missing" class="account-note hidden">No active account was found for this request. Check the account on the other device and start again.</p>

        <button class="btn btn-secondary" id="btn-passkey" onclick="approvePasskey()">
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="btn-icon">
            <path fill-rule="evenodd" d="M15.75 1.5a6.75 6.75 0 0 0-6.651 7.906c.067.39-.032.717-.221.906l-6.5 6.499a3 3 0 0 0-.878 2.121v2.818c0 .414.336.75.75.75H6a.75.75 0 0 0 .75-.75v-1.5h1.5A.75.75 0 0 0 9 19.5V18h1.5a.75.75 0 0 0 .53-.22l2.658-2.658c.19-.189.517-.288.906-.22A6.75 6.75 0 1 0 15.75 1.5Zm0 3a.75.75 0 0 0 0 1.5A2.25 2.25 0 0 1 18 8.25a.75.75 0 0 0 1.5 0 3.75 3.75 0 0 0-3.75-3.75Z" clip-rule="evenodd"/>
          </svg>
          <span>Sign with passkey</span>
        </button>

        {legacy_button}

        <p id="passkey-scope" class="hidden" style="font-size:13px;opacity:0.75;margin-top:8px;text-align:center;"></p>

        <div id="passkey-second-assertion" class="hidden" style="margin-top:12px;text-align:center;">
          <p style="font-size:13px;opacity:0.8;margin-bottom:8px;">Confirm your passkey to finish approving this device.</p>
          <button type="button" class="btn btn-primary" id="btn-passkey-continue">
            <span>Continue with passkey</span>
          </button>
        </div>

        <button class="btn btn-ghost btn-deny" onclick="denyDevice()">
          <span>Deny request</span>
        </button>
      </div>

      <div id="terminal-section" class="auth-section hidden">
        <div class="success-badge" id="terminal-badge"></div>
        <h1 class="title" id="terminal-title"></h1>
        <p class="subtitle" id="terminal-subtitle">You can close this page.</p>
      </div>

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
        title = crate::oidc::page_title("Approve device", base_url),
        css = DEVICE_PAGE_CSS,
        js = DEVICE_PAGE_JS,
        user_code = user_code,
        base = base,
        two_rp = two_rp,
        legacy_button = legacy_button,
        legal_footer = legal_footer,
    );
    Html(html)
}

/// CSS for the device approval page. Visual tokens mirror `js/ui/src/App.svelte`.
const DEVICE_PAGE_CSS: &str = r##"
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
.code-input {
  width: 100%;
  height: 56px;
  padding: 0 16px;
  font-family: 'Satoshi', sans-serif;
  font-weight: 700;
  font-size: 22px;
  letter-spacing: 0.2em;
  text-align: center;
  text-transform: uppercase;
  color: var(--text);
  background: rgba(0,0,0,0.025);
  border: 1px solid var(--border);
  border-radius: 12px;
  outline: none;
  margin-bottom: 14px;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}
.code-input::placeholder {
  color: var(--text-mute);
  letter-spacing: 0.2em;
  font-weight: 500;
}
.code-input:focus {
  background: #ffffff;
  border-color: rgba(232,97,26,0.45);
  box-shadow: 0 0 0 3px rgba(232,97,26,0.12);
}
.code-chip {
  font-family: 'Satoshi', sans-serif;
  font-weight: 900;
  font-size: 30px;
  letter-spacing: 0.22em;
  text-align: center;
  color: var(--text);
  background: rgba(232,97,26,0.06);
  border: 1px solid rgba(232,97,26,0.16);
  border-radius: 14px;
  padding: 18px 24px 18px 30px;
  margin: 0 0 24px;
  width: 100%;
  text-transform: uppercase;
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
.btn-ghost {
  background: transparent;
  color: var(--text-dim);
  border: 1px solid var(--border);
}
.btn-ghost:not(:disabled):hover {
  color: rgba(0,0,0,0.65);
  background: rgba(0,0,0,0.02);
  border-color: rgba(0,0,0,0.1);
}
.btn-deny { margin-top: 16px; }
.btn-icon { width: 18px; height: 18px; flex-shrink: 0; }
.btn-icon-right { width: 16px; height: 16px; margin-left: -2px; }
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
.denied-icon { width: 44px; height: 44px; color: rgba(0,0,0,0.35); }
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
.error-msg.is-success {
  background: rgba(232,97,26,0.06);
  border-color: rgba(232,97,26,0.18);
}
.error-msg.is-success span { color: var(--accent-deep); }
.error-msg.is-success .error-icon { color: var(--accent-deep); }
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

.account-note {
  font-size: 14px;
  line-height: 1.5;
  text-align: center;
  margin: 12px 0 16px;
  overflow-wrap: anywhere;
}
"##;

/// JavaScript for the device approval page.
///
/// Reads `user_code` and `base_url` from `<body data-*>` attributes (set by the
/// server) instead of interpolating them into JS string literals, which avoids
/// XSS via crafted query parameters.
const DEVICE_PAGE_JS: &str = r#"
const BASE = document.body.dataset.base;
let currentUserCode = document.body.dataset.userCode || '';

const $ = (id) => document.getElementById(id);
function setDevicePhase(phase) {
  document.body.dataset.uiPhase = phase;
}

document.addEventListener('DOMContentLoaded', () => {
  setDevicePhase('lookup');
  const input = $('user_code');
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); lookupCode(); } });
  input.addEventListener('input', () => hideStatus());
  if (currentUserCode) {
    $('code-section').classList.add('hidden');
    lookupCode();
  } else {
    input.focus();
  }
});

async function lookupCode() {
  const raw = $('user_code').value;
  const code = (raw || currentUserCode || '').trim().toUpperCase();
  if (!code || code.length < 6) {
    showCodeSection();
    showStatus('Enter the code shown on your device.', true);
    return;
  }
  currentUserCode = code;
  setBusy('btn-verify', true);
  try {
    const r = await fetch(BASE + '/device/verify?user_code=' + encodeURIComponent(code));
    if (r.ok) {
      const info = await r.json().catch(() => ({}));
      $('code-section').classList.add('hidden');
      $('auth-section').classList.remove('hidden');
      $('display-code').textContent = code;
      renderExpectedAccount(info);
      setDevicePhase('offer');
      hideStatus();
    } else {
      const t = await r.text();
      showCodeSection();
      showStatus(t || 'Code not found or expired.', true);
    }
  } catch (e) {
    showCodeSection();
    showStatus('Network error. Try again.', true);
  } finally {
    setBusy('btn-verify', false);
  }
}

// A request that names its account (`expected_account`) shows it; only that account
// can approve, which the server checks. Without a passkey for it, the passkey button
// is replaced by a note. The mxid is set via textContent, never innerHTML.
function renderExpectedAccount(info) {
  const el = $('expected-account');
  el.textContent = '';
  if (info && info.expected_account) {
    el.appendChild(document.createTextNode('This request is for '));
    const name = document.createElement('strong');
    name.textContent = info.expected_account;
    el.appendChild(name);
    el.appendChild(document.createTextNode('. Sign in with that account. Approve only if you started this on your own device.'));
    el.classList.remove('hidden');
  } else {
    el.classList.add('hidden');
  }
  const offered = !info || info.passkey_offered !== false;
  $('btn-passkey').classList.toggle('hidden', !offered);
  const legBtn = $('btn-passkey-legacy');
  if (legBtn) legBtn.classList.toggle('hidden', !offered);
  if (!offered) hideSecondAssertion();
  $('passkey-divider').classList.toggle('hidden', !offered);
  // The account missing is a different fact from the account having no passkey.
  const missing = !!info && info.account_missing === true;
  $('passkey-unavailable').classList.toggle('hidden', offered || missing);
  $('account-missing').classList.toggle('hidden', !missing);
}

async function approveWallet() {
  hideStatus();
  setBusy('btn-wallet', true, 'Requesting signature...');
  try {
    if (!window.ethereum) { showStatus('No wallet detected. Install MetaMask or another EIP-1193 wallet.', true); return; }
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    const address = accounts[0];
    const did = 'did:pkh:eip155:1:' + address;
    const domain = new URL(BASE).hostname;
    // C1: fetch a server-issued single-use nonce (+ Expiration Time + Resources)
    // bound to this user_code. The wallet must sign THESE exact values; the server
    // consumes the nonce once, rejecting any replay or signature minted elsewhere.
    const nr = await fetch(BASE + '/device/nonce?user_code=' + encodeURIComponent(currentUserCode));
    if (!nr.ok) { const t = await nr.text(); showStatus(t || 'Could not start approval.', true); return; }
    const np = await nr.json();
    const issuedAt = new Date().toISOString();
    let message = domain + ' wants you to sign in with your Ethereum account:\n' +
      address + '\n\nApprove device login.\n\nURI: ' + BASE + '\nVersion: 1\nChain ID: 1\n' +
      'Nonce: ' + np.nonce + '\nIssued At: ' + issuedAt + '\nExpiration Time: ' + np.expiration_time;
    if (np.resources && np.resources.length) {
      message += '\nResources:';
      for (const r of np.resources) message += '\n- ' + r;
    }
    const signature = await window.ethereum.request({ method: 'personal_sign', params: [message, address] });
    const r = await fetch(BASE + '/device', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_code: currentUserCode, action: 'approve', did, message, signature })
    });
    if (r.ok) {
      const data = await r.json().catch(() => ({}));
      showTerminal(data.status || 'approved', data.warning);
    } else { const t = await r.text(); showStatus(t || 'Approval failed.', true); }
  } catch (e) {
    showStatus('Wallet error: ' + (e.message || e), true);
  } finally {
    setBusy('btn-wallet', false);
  }
}

const TWO_RP = document.body.dataset.twoRp === 'true';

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

async function postDevicePasskeyFinish(sessionId, credential) {
  return fetch(BASE + '/device/passkey/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      user_code: currentUserCode,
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

async function handleDevicePasskeyFinishResponse(finishR, options, sessionId, useLegacy) {
  if (finishR.ok) {
    const data = await finishR.json().catch(() => ({}));
    if (data && data.need_second_assertion === true && data.options) {
      const wrap = $('passkey-second-assertion');
      const btn = $('btn-passkey-continue');
      if (wrap && btn) {
        btn.onclick = () => continueDevicePasskeySecondAssertion(sessionId, data.options, useLegacy);
        wrap.classList.remove('hidden');
      }
      return;
    }
    hideSecondAssertion();
    showTerminal(data.status || 'approved', data.warning);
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
    showStatus(errBody.message || 'This passkey is no longer valid. Remove it from your device settings or use another sign-in method.', true);
  } else {
    const t = await finishR.text();
    showStatus(t || 'Passkey authentication failed.', true);
  }
}

function handleDevicePasskeyCatch(e) {
  // A cancelled / no-credential ceremony (NotAllowedError) is common when the
  // scoped key lives on another device; steer to the escape hatch / wallet rather
  // than a raw error string.
  if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) {
    showStatus('No passkey was used. Try "Use a different passkey" above, approve on another device, or sign with your wallet.', true);
  } else {
    showStatus('Passkey error: ' + (e.message || e), true);
  }
}

async function continueDevicePasskeySecondAssertion(sessionId, rawSecondOptions, useLegacy) {
  hideStatus();
  setBusy('btn-passkey-continue', true, 'Authenticating...');
  try {
    const options = decodeRequestOptions(rawSecondOptions);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    const finishR = await postDevicePasskeyFinish(sessionId, credential);
    await handleDevicePasskeyFinishResponse(finishR, options, sessionId, useLegacy);
  } catch (e) {
    handleDevicePasskeyCatch(e);
  } finally {
    setBusy('btn-passkey-continue', false);
  }
}

async function approvePasskey(forceAll, useLegacy) {
  hideStatus();
  hideSecondAssertion();
  const legacy = !!(useLegacy && TWO_RP);
  const busyId = legacy ? 'btn-passkey-legacy' : 'btn-passkey';
  setBusy(busyId, true, 'Authenticating...');
  try {
    const startR = await fetch(BASE + '/device/passkey/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // `all:true` is the escape hatch: re-run usernameless (offer every key) even
      // when the siwx_user cookie scoped this picker to the approver's account.
      body: JSON.stringify({ user_code: currentUserCode, all: !!forceAll, legacy })
    });
    if (!startR.ok) { showStatus('Failed to start passkey authentication.', true); return; }
    const startData = await startR.json();
    // Identity-scoped picker: when the server recognises the approver's account it
    // returns `detected_mxid` and an allowCredentials limited to that account's keys.
    // Surface "use a different passkey" so approving as another account is possible.
    renderPasskeyScope(forceAll ? null : startData.detected_mxid, legacy);
    const sessionId = startData.session_id || ('device_passkey_' + currentUserCode);
    const options = decodeRequestOptions(startData);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    const finishR = await postDevicePasskeyFinish(sessionId, credential);
    await handleDevicePasskeyFinishResponse(finishR, options, sessionId, legacy);
  } catch (e) {
    handleDevicePasskeyCatch(e);
  } finally {
    setBusy(busyId, false);
  }
}

// Render the "Showing passkeys for @mxid — use a different passkey" hint when the
// picker is identity-scoped (detected_mxid present), or hide it (usernameless). The
// mxid is set via textContent (never innerHTML), and the link is styled inline so it
// does not depend on a page-specific CSS class.
function renderPasskeyScope(mxid, useLegacy) {
  const el = $('passkey-scope');
  if (!el) return;
  el.textContent = '';
  if (!mxid) { el.classList.add('hidden'); return; }
  el.appendChild(document.createTextNode('Showing passkeys for ' + mxid + '. '));
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.id = 'passkey-escape';
  btn.textContent = 'Use a different passkey';
  btn.style.cssText = 'background:none;border:none;padding:0;font:inherit;color:inherit;text-decoration:underline;cursor:pointer;';
  btn.onclick = () => approvePasskey(true, !!useLegacy);
  el.appendChild(btn);
  el.classList.remove('hidden');
}

async function denyDevice() {
  hideStatus();
  try {
    const r = await fetch(BASE + '/device', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_code: currentUserCode, action: 'deny' })
    });
    if (r.ok) { showTerminal('denied'); }
    else { showStatus('Failed to deny the request.', true); }
  } catch (e) {
    showStatus('Network error. Try again.', true);
  }
}

const CHECK_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon"><path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd"/></svg>';
const X_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="denied-icon"><path fill-rule="evenodd" d="M12 2.25c-5.385 0-9.75 4.365-9.75 9.75s4.365 9.75 9.75 9.75 9.75-4.365 9.75-9.75S17.385 2.25 12 2.25Zm-1.72 6.97a.75.75 0 1 0-1.06 1.06L10.94 12l-1.72 1.72a.75.75 0 1 0 1.06 1.06L12 13.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L13.06 12l1.72-1.72a.75.75 0 1 0-1.06-1.06L12 10.94l-1.72-1.72Z" clip-rule="evenodd"/></svg>';

function showTerminal(kind, warning) {
  $('code-section').classList.add('hidden');
  $('auth-section').classList.add('hidden');
  hideStatus();
  const section = $('terminal-section');
  const badge = $('terminal-badge');
  const title = $('terminal-title');
  const subtitle = $('terminal-subtitle');
  if (kind === 'approved') {
    setDevicePhase('approved');
    badge.innerHTML = CHECK_SVG;
    title.textContent = 'Device approved';
  } else {
    setDevicePhase('denied');
    badge.innerHTML = X_SVG;
    title.textContent = 'Device denied';
  }
  if (warning) {
    subtitle.textContent = warning;
    subtitle.style.color = 'var(--accent-deep)';
  } else {
    subtitle.textContent = 'You can close this page.';
  }
  section.classList.remove('hidden');
}

function showCodeSection() {
  setDevicePhase('lookup');
  $('code-section').classList.remove('hidden');
  $('auth-section').classList.add('hidden');
}

function showStatus(msg, isError) {
  const el = $('status');
  $('status-text').textContent = msg;
  el.classList.toggle('is-success', !isError);
  el.classList.remove('hidden');
}

function hideStatus() { $('status').classList.add('hidden'); }

function setBusy(id, busy, label) {
  const el = $(id);
  if (!el) return;
  el.disabled = !!busy;
  const span = el.querySelector('span');
  if (!span) return;
  if (busy) {
    if (label !== undefined) {
      if (!el.dataset.origLabel) el.dataset.origLabel = span.textContent;
      span.textContent = label;
    }
  } else if (el.dataset.origLabel) {
    span.textContent = el.dataset.origLabel;
    delete el.dataset.origLabel;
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
"#;

#[cfg(test)]
fn terminal_page(kind: TerminalKind) -> Html<String> {
    let (title, icon_svg) = match kind {
        TerminalKind::Approved => (
            "Device approved",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon"><path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd"/></svg>"#,
        ),
        TerminalKind::Denied => (
            "Device denied",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="denied-icon"><path fill-rule="evenodd" d="M12 2.25c-5.385 0-9.75 4.365-9.75 9.75s4.365 9.75 9.75 9.75 9.75-4.365 9.75-9.75S17.385 2.25 12 2.25Zm-1.72 6.97a.75.75 0 1 0-1.06 1.06L10.94 12l-1.72 1.72a.75.75 0 1 0 1.06 1.06L12 13.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L13.06 12l1.72-1.72a.75.75 0 1 0-1.06-1.06L12 10.94l-1.72-1.72Z" clip-rule="evenodd"/></svg>"#,
        ),
    };
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · inblock.io</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link href="https://api.fontshare.com/css?f[]=satoshi@300,400,500,700,900&display=swap" rel="stylesheet">
<style>{css}</style>
</head>
<body>
<div class="login-page">
  <div class="ambient-glow"></div>
  <div class="login-card">
    <div class="card-inner">
      <div class="logo-area">
        <img src="/img/inblockio-logo.png" alt="inblock.io" class="logo logo-single">
      </div>
      <div class="auth-section">
        <div class="success-badge">{icon}</div>
        <h1 class="title">{title}</h1>
        <p class="subtitle">You can close this page.</p>
      </div>
    </div>
  </div>
</div>
</body>
</html>"#,
        css = DEVICE_PAGE_CSS,
        title = title,
        icon = icon_svg,
    ))
}

#[derive(Copy, Clone)]
#[cfg(test)]
enum TerminalKind {
    Approved,
    Denied,
}

#[derive(Serialize)]
pub struct DeviceApproveResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

// The approval-time cross-signing pre-flight check (check_cross_signing +
// CROSS_SIGNING_WARNING) was removed 2026-06-18: it queried the published master
// cross-signing key at device-approval time, which races the client's first-time
// bootstrap (keys/device_signing/upload), so it mislabelled a still-publishing or
// in-flux key as "no Secure Backup" (a confirmed false positive). The real MSC4108
// prerequisite (cross-signing PRIVATE keys present on the SENDING device) is not
// observable server-side; Element Web's force-first-device-recovery patch enforces it.

/// Verify that a user code exists and is pending, and return its entry.
pub async fn device_verify(
    db_client: &(dyn DBClient + Sync),
    user_code: &str,
) -> Result<DeviceCodeEntry, CustomError> {
    let (_dc, entry) = db_client
        .get_device_code_by_user_code(user_code)
        .await?
        .ok_or_else(|| CustomError::BadRequest("User code not found or expired".to_string()))?;
    if entry.status != DeviceCodeStatus::Pending {
        return Err(CustomError::BadRequest("Code already used".to_string()));
    }
    Ok(entry)
}

/// What the approval page learns about a pending code (`GET /device/verify`).
#[derive(Debug, Serialize)]
pub struct DeviceVerifyResponse {
    /// The account the request is for (its `login_hint`), absent when it names none.
    /// The requester supplied it, so showing it reveals nothing new.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_account: Option<String>,
    /// Whether the page offers the passkey sign-in. `false` only when the request
    /// names an account that is known to have no stored passkey that signs in as it.
    pub passkey_offered: bool,
    /// Set when `passkey_offered` is `false` because the account does not exist or is
    /// deactivated (what `GET /resolve?mxid=` already tells anyone), so the page does
    /// not say the account "has no passkey". Left out when `false`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub account_missing: bool,
}

/// What the device page shows of the passkey sign-in for a code that names an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasskeyOffer {
    /// The account may have a passkey that signs in as it.
    Offered,
    /// The account exists and has no such passkey.
    NoPasskey,
    /// The account does not exist or is deactivated.
    NoAccount,
}

impl PasskeyOffer {
    fn as_str(self) -> &'static str {
        match self {
            PasskeyOffer::Offered => "offered",
            PasskeyOffer::NoPasskey => "no_passkey",
            PasskeyOffer::NoAccount => "no_account",
        }
    }

    fn parse(stored: &str) -> Option<Self> {
        [Self::Offered, Self::NoPasskey, Self::NoAccount]
            .into_iter()
            .find(|offer| offer.as_str() == stored)
    }

    /// How long the answer is kept for its code. A passkey the person links after the
    /// page said "none" must show on a reload of the same code, so the negative answers
    /// are kept briefly; the credential scan they would repeat is bounded by its own
    /// marker ([`siwx_oidc::credential_store::did_has_credential_bounded`]).
    fn ttl_secs(self) -> u64 {
        match self {
            PasskeyOffer::Offered => DEVICE_CODE_LIFETIME,
            PasskeyOffer::NoPasskey | PasskeyOffer::NoAccount => NEGATIVE_OFFER_TTL_SECS,
        }
    }
}

/// How long a "no passkey" or "no account" answer is reused for the same code (seconds).
const NEGATIVE_OFFER_TTL_SECS: u64 = 60;

/// `GET /device/verify`: the code is pending, and what the page shows for it.
///
/// The route is unauthenticated and the account is the requester's input, so the answer
/// about its passkeys is computed once per code and kept in `device_passkey_offer/…`
/// (not in the code's entry, which an approval rewrites), and the credential scan behind
/// it is bounded per account.
#[cfg(test)]
pub async fn device_lookup(
    redis: &RedisClient,
    synapse: Option<&SynapseClient>,
    server_name: Option<&str>,
    user_code: &str,
) -> Result<DeviceVerifyResponse, CustomError> {
    device_lookup_with_rp(redis, synapse, server_name, user_code, false).await
}

/// [`device_lookup`] with two-RP awareness: when `two_rp` is true, an existing
/// account is never hidden behind `NoPasskey` just because Redis holds no
/// legacy credential (store-free unified passkeys live in the authenticator).
pub async fn device_lookup_with_rp(
    redis: &RedisClient,
    synapse: Option<&SynapseClient>,
    server_name: Option<&str>,
    user_code: &str,
    two_rp: bool,
) -> Result<DeviceVerifyResponse, CustomError> {
    let entry = device_verify(redis, user_code).await?;
    let Some(expected) = entry.expected_mxid else {
        return Ok(DeviceVerifyResponse {
            expected_account: None,
            passkey_offered: true,
            account_missing: false,
        });
    };
    let key = format!(
        "{}/{}{}",
        KV_DEVICE_PASSKEY_OFFER_PREFIX,
        entry.user_code_digest,
        if two_rp { ":two_rp" } else { "" }
    );
    let stored = match redis.get_raw(&key).await {
        Ok(stored) => stored.as_deref().and_then(PasskeyOffer::parse),
        Err(e) => {
            debug!(error = %e, "device verify: could not read the stored passkey answer");
            None
        }
    };
    let offer = match stored {
        Some(PasskeyOffer::NoPasskey) if two_rp => PasskeyOffer::Offered,
        Some(offer) => offer,
        None => {
            match expected_account_passkey_offer(redis, synapse, server_name, &expected, two_rp)
                .await
            {
                Some(offer) => {
                    if let Err(e) = redis
                        .set_ex_raw(&key, offer.as_str(), offer.ttl_secs())
                        .await
                    {
                        debug!(error = %e, "device verify: could not store the passkey answer");
                    }
                    offer
                }
                // Could not tell: the button stays, and nothing is kept.
                None => PasskeyOffer::Offered,
            }
        }
    };
    Ok(DeviceVerifyResponse {
        expected_account: Some(expected),
        passkey_offered: offer == PasskeyOffer::Offered,
        account_missing: offer == PasskeyOffer::NoAccount,
    })
}

/// Whether the account `mxid` may have a stored passkey that signs in as it: one
/// derived from its DID, or one linked to it. The account's DID is the one
/// `GET /resolve?mxid=` already answers publicly (the published, attested
/// `io.inblock.did` field), and the passkeys are the set a scoped picker offers for
/// that DID, read through the bounded
/// [`siwx_oidc::credential_store::did_has_credential_bounded`].
///
/// It decides only whether the page shows the passkey button, never whether an
/// approval is accepted ([`check_expected_account`] does that). So it answers
/// `NoAccount` or `NoPasskey` only when that is known: the account does not exist, or it
/// has an attested DID and (in single-RP mode) no passkey for it. In two-RP mode,
/// store-free unified passkeys live in the authenticator rather than Redis, so an
/// existing account stays `Offered`.
async fn expected_account_passkey_offer(
    redis: &RedisClient,
    synapse: Option<&SynapseClient>,
    server_name: Option<&str>,
    mxid: &str,
    two_rp: bool,
) -> Option<PasskeyOffer> {
    let (Some(synapse), Some(server_name)) = (synapse, server_name) else {
        return None;
    };
    let resolved = crate::resolve::resolve_mxid(mxid, server_name, synapse)
        .await
        .ok()?;
    if !resolved.exists {
        return Some(PasskeyOffer::NoAccount);
    }
    if two_rp {
        return Some(PasskeyOffer::Offered);
    }
    let did = match resolved.did {
        Some(did) if resolved.attested => did,
        _ => return Some(PasskeyOffer::Offered),
    };
    match did_has_credential_bounded(
        redis,
        &did,
        crate::webauthn::derive_did_from_credential_json,
        WEBAUTHN_NO_PASSKEY_TTL_SECS,
    )
    .await
    {
        Ok(PasskeyCheck::Found) => Some(PasskeyOffer::Offered),
        Ok(PasskeyCheck::Absent) => Some(PasskeyOffer::NoPasskey),
        // Another request is scanning for this account, or the scan failed: the button
        // stays and nothing is kept for the code.
        Ok(PasskeyCheck::Unknown) | Err(_) => None,
    }
}

/// Refuse an approval by an identity that does not sign in as the account the
/// device asked for ([`DeviceCodeEntry::expected_mxid`]); a code that names no
/// account passes.
///
/// The proven identity (the wallet DID, or the identity of the passkey, which a
/// link overrides) is resolved to its localpart as the token grant resolves it,
/// with the fallible [`crate::localpart::resolve_identity`]: a fault is a 503 and
/// approves nothing, never a guess. An identity with no account is refused too.
/// The DID method is never the question: any method that signs in as the expected
/// account may approve. A refusal leaves the code pending, so the person can try
/// again with the right account until the code expires.
pub async fn check_expected_account(
    entry: &DeviceCodeEntry,
    did: &str,
    synapse: Option<&SynapseClient>,
) -> Result<(), CustomError> {
    let Some(expected) = entry.expected_mxid.as_deref() else {
        return Ok(());
    };
    let (expected_localpart, server) = crate::resolve::split_mxid(expected)
        .map_err(|_| CustomError::BadRequest("The request names no valid account.".to_string()))?;
    let resolved = crate::localpart::resolve_identity(did, synapse)
        .await
        .map_err(|e| {
            warn!(did = %did, error = %e, "device approval: the expected-account check could not run");
            CustomError::ServiceUnavailable(
                crate::webauthn::IDENTITY_CHECK_UNAVAILABLE_MSG.to_string(),
            )
        })?;
    if resolved.is_new {
        info!(did = %did, "device approval refused: the identity has no account, the request names one");
        return Err(CustomError::BadRequest(format!(
            "This request is for {expected}. The wallet or passkey you used has no account \
             here. Sign in with the account you use on the other device."
        )));
    }
    if resolved.localpart != expected_localpart {
        info!(did = %did, "device approval refused: not the account the request names");
        return Err(CustomError::BadRequest(format!(
            "This request is for {expected}. You signed in as @{}:{server}. Sign in with \
             the account you use on the other device.",
            resolved.localpart
        )));
    }
    Ok(())
}

/// Server-issued single-use nonce for a device approval (C1). The approval page
/// fetches this immediately before asking the wallet to sign, then embeds the
/// returned `nonce` + `expiration_time` + `resources` in the CAIP-122 message.
/// The nonce is bound to this `user_code` and consumed once in `device_approve`.
#[derive(Serialize)]
pub struct DeviceNonceResponse {
    pub nonce: String,
    /// RFC3339 Expiration Time the page must copy into the signed message.
    pub expiration_time: String,
    /// Resource URIs the page must include in the message `Resources:` block.
    pub resources: Vec<String>,
}

pub async fn device_nonce(
    config: &Config,
    db_client: &(dyn DBClient + Sync),
    user_code: &str,
) -> Result<DeviceNonceResponse, CustomError> {
    // Only mint a nonce for a real, still-pending code. The nonce is bound to
    // the user code's digest: the user code is not stored in the clear.
    device_verify(db_client, user_code).await?;
    let nonce = db_client
        .mint_caip122_nonce(CAIP122_NONCE_CATEGORY_DEVICE, &digest(user_code))
        .await?;
    let exp = chrono::Utc::now() + chrono::Duration::seconds(CAIP122_NONCE_TTL_SECS as i64);
    Ok(DeviceNonceResponse {
        nonce,
        expiration_time: exp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        resources: vec![device_approval_resource(config)],
    })
}

#[derive(Deserialize)]
pub struct DeviceApproveRequest {
    pub user_code: String,
    pub action: String,
    pub did: Option<String>,
    pub message: Option<String>,
    pub signature: Option<String>,
}

/// Process a device approval or denial via CAIP-122 wallet signature.
pub async fn device_approve(
    config: &Config,
    db_client: &(dyn DBClient + Sync),
    req: DeviceApproveRequest,
    synapse_client: Option<&SynapseClient>,
) -> Result<DeviceApproveResponse, CustomError> {
    let (device_ref, mut entry) = db_client
        .get_device_code_by_user_code(&req.user_code)
        .await?
        .ok_or_else(|| CustomError::BadRequest("User code not found or expired".to_string()))?;

    if entry.status != DeviceCodeStatus::Pending {
        return Err(CustomError::BadRequest("Code already used".to_string()));
    }

    if req.action == "deny" {
        entry.status = DeviceCodeStatus::Denied;
        let _ = db_client.update_device_code(&device_ref, &entry).await;
        info!(user_code_fp = %fingerprint(&req.user_code), "device denied");
        return Ok(DeviceApproveResponse {
            status: "denied".to_string(),
            warning: None,
        });
    }

    // Approve: verify the wallet signature
    let did = req
        .did
        .as_ref()
        .ok_or_else(|| CustomError::BadRequest("Missing DID".to_string()))?;
    let message = req
        .message
        .as_ref()
        .ok_or_else(|| CustomError::BadRequest("Missing message".to_string()))?;
    let signature = req
        .signature
        .as_ref()
        .ok_or_else(|| CustomError::BadRequest("Missing signature".to_string()))?;

    let sig_hex = signature.strip_prefix("0x").unwrap_or(signature);
    let sig_bytes = hex::decode(sig_hex)
        .map_err(|e| CustomError::BadRequest(format!("Bad signature: {}", e)))?;

    let did_method = aqua_auth::find_did_method(did)
        .ok_or_else(|| CustomError::BadRequest(format!("Unsupported DID: {}", did)))?;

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
        .verify(did, message, &sig_bytes)
        .map_err(|e| CustomError::BadRequest(format!("Verification error: {}", e)))?;
    if !valid {
        return Err(CustomError::Unauthorized(
            "Signature verification failed".to_string(),
        ));
    }

    // M6: a guest DID never approves a device by signature.
    crate::oidc::refuse_guest_did(db_client, did).await?;

    // C1: a bare valid signature is NOT enough. The message must carry the exact
    // server-issued single-use nonce minted for THIS device approval (GET
    // /device/nonce), an unexpired Expiration Time, and the device-approval
    // Resources audience. Consume the nonce (single-use) and confirm it was minted
    // for this very user_code, so a captured/replayed signature — or a signature
    // minted for a different device login — cannot approve this device.
    let msg_nonce = crate::oidc::extract_nonce_pub(message).ok_or_else(|| {
        CustomError::BadRequest("Nonce not found in CAIP-122 message".to_string())
    })?;
    let bound_user_code = db_client
        .try_consume_caip122_nonce(CAIP122_NONCE_CATEGORY_DEVICE, msg_nonce)
        .await?
        .ok_or_else(|| {
            CustomError::Unauthorized(
                "Invalid, expired, or replayed device-approval nonce".to_string(),
            )
        })?;
    // A nonce the previous build minted is bound to the user code in the clear.
    // A digest can never pass that comparison: the user code was looked up
    // above, and no user code is 64 hex characters.
    // TODO(remove the raw comparison one release after Phase 2b).
    if bound_user_code != digest(&req.user_code) && bound_user_code != req.user_code {
        return Err(CustomError::Unauthorized(
            "Device-approval nonce was issued for a different device login".to_string(),
        ));
    }
    let resources = [device_approval_resource(config)];
    crate::oidc::validate_caip122_envelope(
        message,
        &crate::oidc::Caip122Expectation {
            nonce: msg_nonce,
            resources: &resources,
        },
        chrono::Utc::now(),
    )?;

    // A request that names its account is approved only by that account, checked
    // before the new-identity gate so a key with no account hears which account the
    // request is for. The code stays pending on a refusal.
    check_expected_account(&entry, did, synapse_client).await?;
    // QR linking is for an EXISTING account only; new-account creation is reachable
    // ONLY from the login screen. Reject a wallet DID with no Synapse account BEFORE
    // entry.did is set/persisted, so the token grant never provisions one. No-op when
    // the DID already has an account or when no Synapse client is configured.
    crate::webauthn::reject_if_new_identity(synapse_client, did).await?;
    // A deactivated account must not be able to approve a new device login.
    crate::webauthn::reject_if_deactivated(synapse_client, did).await?;

    // Cross-signing readiness is enforced by Element Web's force-first-device-recovery
    // patch. The old approval-time keys/query check raced the client's first-time
    // cross-signing bootstrap and mislabelled a still-publishing master key as "no
    // Secure Backup" (confirmed false positive 2026-06-18), so it is removed.
    let warning: Option<String> = None;

    entry.status = DeviceCodeStatus::Approved;
    entry.did = Some(did.clone());
    // The authentication, from Redis `TIME`: the grant's `auth_time` (I6).
    entry.auth_ms = Some(db_client.server_time_ms().await?);
    // The approval is reported only once it is stored: a code that expired while the
    // checks above ran is not written again, and its device would never be told.
    if !db_client.update_device_code(&device_ref, &entry).await? {
        return Err(CustomError::BadRequest(
            "User code not found or expired".to_string(),
        ));
    }
    info!(user_code_fp = %fingerprint(&req.user_code), did = %did, "device approved");

    Ok(DeviceApproveResponse {
        status: "approved".to_string(),
        warning,
    })
}

/// Process a device approval via passkey (WebAuthn).
/// Called after the passkey ceremony verifies the DID server-side.
pub async fn device_approve_passkey(
    db_client: &(dyn DBClient + Sync),
    user_code: &str,
    verified_did: &str,
    synapse_client: Option<&SynapseClient>,
    matrix_server_name: Option<&str>,
) -> Result<DeviceApproveResponse, CustomError> {
    let (device_ref, mut entry) = db_client
        .get_device_code_by_user_code(user_code)
        .await?
        .ok_or_else(|| CustomError::BadRequest("User code not found or expired".to_string()))?;

    if entry.status != DeviceCodeStatus::Pending {
        return Err(CustomError::BadRequest("Code already used".to_string()));
    }

    // M6: a guest DID never approves a device.
    crate::oidc::refuse_guest_did(db_client, verified_did).await?;

    // As in device_approve: only the account the request names may approve it. The
    // passkey's identity is the one a link makes it, so a linked passkey approves
    // as the account it is linked to.
    check_expected_account(&entry, verified_did, synapse_client).await?;
    // QR linking is for an EXISTING account only; new-account creation is reachable
    // ONLY from the login screen. Reject a passkey DID with no Synapse account BEFORE
    // entry.did is set/persisted, so the token grant never provisions one. No-op when
    // the DID already has an account or when no Synapse client is configured.
    crate::webauthn::reject_if_new_identity(synapse_client, verified_did).await?;
    // A deactivated account must not be able to approve a new device login.
    crate::webauthn::reject_if_deactivated(synapse_client, verified_did).await?;

    // See device_approve: the racy approval-time cross-signing check was removed
    // (false-positive "no Secure Backup" warning). Element Web enforces the real
    // prerequisite via force-first-device-recovery.
    let _ = matrix_server_name; // retained in signature; no longer used for a warning
    let warning: Option<String> = None;

    entry.status = DeviceCodeStatus::Approved;
    entry.did = Some(verified_did.to_string());
    entry.auth_ms = Some(db_client.server_time_ms().await?);
    // The approval is reported only once it is stored: a code that expired while the
    // checks above ran is not written again, and its device would never be told.
    if !db_client.update_device_code(&device_ref, &entry).await? {
        return Err(CustomError::BadRequest(
            "User code not found or expired".to_string(),
        ));
    }
    info!(user_code_fp = %fingerprint(user_code), did = %verified_did, "device approved via passkey");

    Ok(DeviceApproveResponse {
        status: "approved".to_string(),
        warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid_request(outcome: Result<Option<String>, CustomError>) -> String {
        match outcome {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(
                    e.error,
                    openidconnect::core::CoreErrorResponseType::InvalidRequest
                );
                e.error_description
            }
            other => panic!("expected invalid_request, got {other:?}"),
        }
    }

    /// `login_hint` takes the form MAS reads, `mxid:@localpart:server_name`, for an
    /// account on this homeserver only. An absent or empty hint is no hint; every
    /// other value that is not that form is refused with `invalid_request`.
    #[test]
    fn a_login_hint_must_name_an_account_on_this_homeserver() {
        let here = Some("example.org");
        assert_eq!(parse_login_hint(None, here).unwrap(), None);
        assert_eq!(parse_login_hint(Some(""), here).unwrap(), None);
        assert_eq!(
            parse_login_hint(Some("mxid:@alice:example.org"), here).unwrap(),
            Some("@alice:example.org".to_string())
        );
        for malformed in [
            "@alice:example.org",
            "mxid:alice",
            "mxid:@alice",
            "mxid:@:example.org",
            "mxid:@al ice:example.org",
            "email:alice@example.org",
            " mxid:@alice:example.org",
        ] {
            let why = invalid_request(parse_login_hint(Some(malformed), here));
            assert!(
                why.contains("mxid:@localpart:server_name"),
                "{malformed}: {why}"
            );
        }
        let foreign = invalid_request(parse_login_hint(Some("mxid:@alice:other.example"), here));
        assert!(foreign.contains("other.example"), "{foreign}");
        // The server name is everything after the first colon, a port included, and
        // is compared with the configured one exactly.
        assert_eq!(
            parse_login_hint(
                Some("mxid:@q7k2m9x4c8v1b3n5:localhost:30448"),
                Some("localhost:30448")
            )
            .unwrap(),
            Some("@q7k2m9x4c8v1b3n5:localhost:30448".to_string())
        );
        invalid_request(parse_login_hint(
            Some("mxid:@q7k2m9x4c8v1b3n5:localhost:30448"),
            Some("localhost"),
        ));
        invalid_request(parse_login_hint(
            Some("mxid:@q7k2m9x4c8v1b3n5:localhost"),
            Some("localhost:30448"),
        ));
        let long = format!("mxid:@{}:example.org", "a".repeat(250));
        invalid_request(parse_login_hint(Some(&long), here));
        invalid_request(parse_login_hint(Some("mxid:@alice:example.org"), None));
    }

    /// The form reads `login_hint` and, as before it was known, ignores a field it
    /// does not know, so a client may send parameters a build does not read.
    #[test]
    fn the_device_authorization_form_reads_login_hint_and_ignores_unknown_fields() {
        let form: DeviceAuthRequest = serde_urlencoded::from_str(
            "client_id=c&scope=openid&login_hint=mxid%3A%40alice%3Aexample.org&x_unknown=1",
        )
        .unwrap();
        assert_eq!(form.login_hint.as_deref(), Some("mxid:@alice:example.org"));
        let bare: DeviceAuthRequest = serde_urlencoded::from_str("client_id=c").unwrap();
        assert_eq!(bare.login_hint, None);
    }

    /// An entry without an expected account is written in exactly the layout an
    /// older build wrote, and an entry an older build wrote reads as naming none.
    #[test]
    fn a_device_code_entry_keeps_its_layout_without_an_expected_account() {
        let entry = DeviceCodeEntry::new("BCD-FGH", "client".into(), "openid".into(), 1);
        let json = serde_json::to_string(&entry).unwrap();
        assert!(!json.contains("expected_mxid"), "{json}");
        assert_eq!(
            DeviceCodeEntry::from_stored(&json).unwrap().expected_mxid,
            None
        );

        let mut hinted = entry.clone();
        hinted.expected_mxid = Some("@alice:example.org".into());
        let json = serde_json::to_string(&hinted).unwrap();
        assert_eq!(
            DeviceCodeEntry::from_stored(&json)
                .unwrap()
                .expected_mxid
                .as_deref(),
            Some("@alice:example.org")
        );
    }

    #[test]
    fn only_a_code_that_names_an_account_can_name_another_one() {
        assert!(!names_another_account(None, "alice"));
        assert!(!names_another_account(Some("@alice:example.org"), "alice"));
        assert!(names_another_account(Some("@alice:example.org"), "bob"));
        assert!(names_another_account(Some("not-an-mxid"), "alice"));
    }

    /// Every localpart this server derives is lowercase, so a hint naming an uppercase
    /// one can never be approved: it is refused with `invalid_request` before a code
    /// exists, while the same name in lowercase is taken.
    #[test]
    fn a_login_hint_with_an_uppercase_localpart_is_refused() {
        let here = Some("example.org");
        for hint in ["mxid:@Alice:example.org", "mxid:@aliCe:example.org"] {
            let why = invalid_request(parse_login_hint(Some(hint), here));
            assert!(why.contains("uppercase"), "{hint}: {why}");
        }
        assert_eq!(
            parse_login_hint(Some("mxid:@alice:example.org"), here).unwrap(),
            Some("@alice:example.org".to_string())
        );
    }

    /// A homeserver that answers every request 200 (so every localpart is available:
    /// the account does not exist) and counts the requests.
    async fn counting_homeserver() -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        SynapseClient,
    ) {
        use std::sync::{atomic::AtomicUsize, atomic::Ordering, Arc};
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = axum::Router::new().fallback(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::Json(serde_json::json!({}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (
            hits,
            SynapseClient::new(&format!("http://{addr}"), "secret"),
        )
    }

    /// `GET /device/verify` is unauthenticated, so what it learns about a hinted account
    /// is computed once per code: a second look-up of the same code asks the homeserver
    /// nothing, and a missing account is told apart from one with no passkey. Needs Redis.
    #[tokio::test]
    async fn the_passkey_answer_for_a_code_is_computed_once() {
        use std::sync::atomic::Ordering;
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (hits, synapse) = counting_homeserver().await;
        let client_id = device_client(&db).await;
        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: Some("mxid:@nobody-here:example.org".into()),
            },
        )
        .await
        .unwrap();

        let first = device_lookup(&db, Some(&synapse), Some("example.org"), &issued.user_code)
            .await
            .unwrap();
        assert_eq!(
            first.expected_account.as_deref(),
            Some("@nobody-here:example.org")
        );
        assert!(!first.passkey_offered);
        assert!(
            first.account_missing,
            "an account that is not there is said so"
        );
        let asked = hits.load(Ordering::SeqCst);
        assert!(asked >= 1, "the first look-up asked the homeserver");

        for _ in 0..3 {
            let again = device_lookup(&db, Some(&synapse), Some("example.org"), &issued.user_code)
                .await
                .unwrap();
            assert!(!again.passkey_offered && again.account_missing);
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            asked,
            "the stored answer is reused; the homeserver is not asked again"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedDeviceCodePendingHint,
            "rust:device_auth",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    /// When the server cannot tell (no homeserver here), the passkey button stays and
    /// nothing is stored for the code, so a later look-up asks again. Needs Redis.
    #[tokio::test]
    async fn a_passkey_answer_the_server_cannot_give_is_not_kept() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = device_client(&db).await;
        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: Some("mxid:@alice:example.org".into()),
            },
        )
        .await
        .unwrap();
        let looked = device_lookup(&db, None, Some("example.org"), &issued.user_code)
            .await
            .unwrap();
        assert!(looked.passkey_offered && !looked.account_missing);
        let (_, entry) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        let key = format!(
            "{}/{}",
            KV_DEVICE_PASSKEY_OFFER_PREFIX, entry.user_code_digest
        );
        assert!(db.get_raw(&key).await.unwrap().is_none());
    }

    /// A hinted account whose passkey scan is running in another request cannot be
    /// told yet: the button stays and nothing is kept for the code, so the next look-up
    /// asks again; once the scan has answered "none", the same look-up says so and keeps
    /// the answer. Needs Redis.
    #[tokio::test]
    async fn a_look_up_during_another_requests_scan_keeps_the_button_and_stores_nothing() {
        use crate::localpart::resolve_identity_tests::spawn_mock_synapse_with_did_fields;
        use std::collections::{HashMap, HashSet};
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let did = format!("did:key:zScanningHint{}", uuid::Uuid::new_v4().simple());
        let localpart = siwx_oidc::mxid::localpart_for(&did);
        let mxid = format!("@{localpart}:example.org");
        let (synapse, handle) = spawn_mock_synapse_with_did_fields(
            HashSet::from([localpart]),
            HashMap::from([(
                mxid.clone(),
                serde_json::json!({ "did": did, "proof": "eyJhbGciOiJFUzI1NiJ9.e30.sig" }),
            )]),
        )
        .await;
        let marker_key = format!("{}/{}", KV_WEBAUTHN_NO_PASSKEY_PREFIX, digest(&did));
        let client_id = device_client(&db).await;
        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: Some(format!("mxid:{mxid}")),
            },
        )
        .await
        .unwrap();
        let (_, entry) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        let offer_key = format!(
            "{}/{}",
            KV_DEVICE_PASSKEY_OFFER_PREFIX, entry.user_code_digest
        );

        // Another request is scanning for this account.
        db.set_ex_raw(&marker_key, "scanning", 30).await.unwrap();
        let during = device_lookup(&db, Some(&synapse), Some("example.org"), &issued.user_code)
            .await
            .unwrap();
        assert_eq!(during.expected_account.as_deref(), Some(mxid.as_str()));
        assert!(
            during.passkey_offered && !during.account_missing,
            "cannot tell yet: the passkey button stays"
        );
        assert!(
            db.get_raw(&offer_key).await.unwrap().is_none(),
            "an answer the server could not give is not kept for the code"
        );

        // The scan finished and found nothing.
        db.set_ex_raw(&marker_key, "1", 60).await.unwrap();
        let after = device_lookup(&db, Some(&synapse), Some("example.org"), &issued.user_code)
            .await
            .unwrap();
        assert!(!after.passkey_offered && !after.account_missing);
        assert_eq!(
            db.get_raw(&offer_key).await.unwrap().as_deref(),
            Some("no_passkey")
        );

        db.del_raw(&marker_key).await.unwrap();
        db.del_raw(&offer_key).await.unwrap();
        handle.abort();
    }

    async fn device_client(db: &RedisClient) -> String {
        use openidconnect::RedirectUrl;
        let client_id = format!("device-hint-{}", uuid::Uuid::new_v4().simple());
        db.set_client(
            client_id.clone(),
            ClientEntry::new(
                "secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new("https://example.com".into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            ),
        )
        .await
        .unwrap();
        client_id
    }

    fn hint_config() -> Config {
        Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            matrix_server_name: Some("example.org".to_string()),
            ..Config::default()
        }
    }

    /// A code whose request names an account is approved only by an identity that
    /// signs in as that account. Another account is refused with a message naming
    /// both, and the code stays pending with no identity on it, so the right account
    /// can still approve it. Without a homeserver an identity resolves to its legacy
    /// localpart, which is what the hint names here. Needs Redis.
    #[tokio::test]
    async fn a_hinted_code_is_approved_only_by_the_account_it_names() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = device_client(&db).await;
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let alice = format!("did:key:zAlice{nonce}");
        let bob = format!("did:key:zBob{nonce}");
        let alice_mxid = format!("@{}:example.org", siwx_oidc::mxid::legacy_localpart(&alice));
        let bob_mxid = format!("@{}:example.org", siwx_oidc::mxid::legacy_localpart(&bob));

        let refused = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id: client_id.clone(),
                scope: None,
                login_hint: Some("mxid:@alice:elsewhere.example".into()),
            },
        )
        .await;
        assert!(
            matches!(refused, Err(CustomError::BadRequestToken(ref e)) if e.error == openidconnect::core::CoreErrorResponseType::InvalidRequest),
            "a foreign hint is refused before a code exists"
        );

        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: Some(format!("mxid:{alice_mxid}")),
            },
        )
        .await
        .unwrap();
        let (_, stored) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.expected_mxid.as_deref(), Some(alice_mxid.as_str()));

        let wrong = device_approve_passkey(&db, &issued.user_code, &bob, None, None).await;
        match wrong {
            Err(CustomError::BadRequest(msg)) => {
                assert!(
                    msg.contains(&format!("This request is for {alice_mxid}.")),
                    "{msg}"
                );
                assert!(
                    msg.contains(&format!("You signed in as {bob_mxid}.")),
                    "{msg}"
                );
            }
            other => panic!(
                "another account must be refused, got {:?}",
                other.map(|r| r.status)
            ),
        }
        let (_, after) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.status,
            DeviceCodeStatus::Pending,
            "the code stays pending"
        );
        assert_eq!(after.did, None, "no identity is recorded on a refusal");
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedDeviceCodeWrongAccount,
            "rust:device_auth",
            siwx_oidc::state::MarkerMode::Asserted,
        );

        let right = device_approve_passkey(&db, &issued.user_code, &alice, None, None)
            .await
            .unwrap_or_else(|e| panic!("the named account must approve: {e:?}"));
        assert_eq!(right.status, "approved");
        let (_, approved) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(approved.status, DeviceCodeStatus::Approved);
        assert_eq!(approved.did.as_deref(), Some(alice.as_str()));
    }

    /// Without a hint, any identity approves, as before. Needs Redis.
    #[tokio::test]
    async fn a_code_without_a_hint_is_approved_by_any_account_as_before() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = device_client(&db).await;
        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: None,
            },
        )
        .await
        .unwrap();
        let (_, stored) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.expected_mxid, None);
        let did = format!("did:key:zAny{}", uuid::Uuid::new_v4().simple());
        let approved = device_approve_passkey(&db, &issued.user_code, &did, None, None)
            .await
            .unwrap();
        assert_eq!(approved.status, "approved");
    }

    /// The page shows the account a request names and hides the passkey button
    /// when the server says the account has none; it never writes the name as HTML.
    #[test]
    fn the_device_page_can_show_the_expected_account() {
        let html = device_page(
            DevicePageQuery {
                user_code: Some("JKQ-WZL".to_string()),
            },
            "https://id.example.org",
            "",
        )
        .0;
        for id in [
            r#"id="expected-account""#,
            r#"id="passkey-unavailable""#,
            r#"id="account-missing""#,
            r#"id="passkey-divider""#,
        ] {
            assert!(html.contains(id), "missing {id}");
        }
        assert!(html.contains("renderExpectedAccount(info)"));
        assert!(html.contains("info.account_missing === true"));
        assert!(html.contains("name.textContent = info.expected_account"));
        // A link that names a victim looks more trustworthy, so the page says who may approve.
        assert!(html.contains("Approve only if you started this on your own device."));
    }

    /// The device page carries the operator's legal links and no others, and
    /// its title names the issuer host rather than a brand.
    #[test]
    fn device_page_footer_and_title_follow_the_deployment() {
        let query = || DevicePageQuery {
            user_code: Some("JKQ-WZL".to_string()),
        };
        let bare = device_page(query(), "https://id.example.org", "").0;
        assert!(!bare.contains("/legal/"), "no default legal links");
        assert!(
            !bare.contains(r#"class="footer""#),
            "no footer without legal links"
        );
        assert!(bare.contains("<title>Approve device · id.example.org</title>"));

        let policy = url::Url::parse("https://legal.example.org/privacy").unwrap();
        let footer = crate::oidc::legal_footer_html(None, Some(&policy));
        let linked = device_page(query(), "https://id.example.org", &footer).0;
        assert!(
            linked.contains(r#"<a href="https://legal.example.org/privacy">Privacy Policy</a>"#)
        );
    }

    /// A standalone deployment cannot redeem a device code (the token endpoint
    /// refuses the grant), so a code issued there would let a user approve a
    /// login that never completes. The endpoint refuses first, with the token
    /// endpoint's own answer; with a MAS shared secret the same request is
    /// served. Needs Redis for the served half.
    #[tokio::test]
    async fn device_authorization_is_refused_outside_delegated_auth_mode() {
        use openidconnect::core::CoreErrorResponseType;
        use openidconnect::RedirectUrl;

        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = format!("device-auth-{}", uuid::Uuid::new_v4().simple());
        db.set_client(
            client_id.clone(),
            ClientEntry::new(
                "secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new("https://example.com".into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            ),
        )
        .await
        .unwrap();
        let form = || DeviceAuthRequest {
            client_id: client_id.clone(),
            scope: None,
            login_hint: None,
        };

        let refused = device_authorization(&Config::default(), &db, form()).await;
        match refused {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::UnsupportedGrantType)
            }
            other => panic!(
                "standalone must refuse with unsupported_grant_type, got {:?}",
                other.map(|r| r.user_code)
            ),
        }

        let delegated = Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            ..Config::default()
        };
        let issued = device_authorization(&delegated, &db, form())
            .await
            .unwrap_or_else(|e| panic!("delegated-auth mode must issue a code: {e:?}"));
        assert!(issued.device_code.starts_with("dvc_"));
    }

    /// The device flow handles three secrets: the device code (what the device
    /// polls with), the user code (what the person types) and, in the page link,
    /// the same user code. Issuing and denying log at `info!`; the logs may name
    /// each only by fingerprint, so a reader of the logs cannot approve a device
    /// or poll for its tokens. Needs Redis.
    #[tokio::test]
    async fn the_device_flow_logs_fingerprints_never_its_codes() {
        use openidconnect::RedirectUrl;
        use siwx_oidc::redact::fingerprint;

        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = format!("device-log-{}", uuid::Uuid::new_v4().simple());
        db.set_client(
            client_id.clone(),
            ClientEntry::new(
                "secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new("https://example.com".into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            ),
        )
        .await
        .unwrap();
        let delegated = Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            ..Config::default()
        };

        let logs = siwx_oidc::test_support::LogCapture::start();
        let issued = device_authorization(
            &delegated,
            &db,
            DeviceAuthRequest {
                client_id,
                scope: Some("openid".to_string()),
                login_hint: None,
            },
        )
        .await
        .unwrap();
        device_approve(
            &delegated,
            &db,
            DeviceApproveRequest {
                user_code: issued.user_code.clone(),
                action: "deny".to_string(),
                did: None,
                message: None,
                signature: None,
            },
            None,
        )
        .await
        .unwrap();
        let output = logs.output();

        for (what, value) in [
            ("device code", issued.device_code.as_str()),
            ("user code", issued.user_code.as_str()),
        ] {
            assert!(
                !output.contains(value),
                "the {what} appears in the logs in the clear:\n{}",
                output
                    .lines()
                    .filter(|l| l.contains(value))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            assert!(
                output.contains(&fingerprint(value)),
                "the logs never name the fingerprint of the {what}; captured:\n{output}"
            );
        }
        assert!(
            !output.contains(&issued.device_code[..8]),
            "no part of the device code is logged either:\n{output}"
        );
    }

    #[test]
    fn device_page_renders_landing_page_brand() {
        let html = device_page(
            DevicePageQuery {
                user_code: Some("JKQ-WZL".to_string()),
            },
            "https://siwx-oidc.example.com",
            "",
        )
        .0;
        // Brand markers from the landing page (App.svelte).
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
        // Endpoint URLs must remain unchanged so existing flow works.
        assert!(html.contains("/device/verify?user_code="));
        assert!(html.contains("/device/passkey/start"));
        assert!(html.contains("/device/passkey/finish"));
        // User code and base must be injected via data-* (not JS literals).
        assert!(html.contains(r#"data-user-code="JKQ-WZL""#));
        assert!(html.contains(r#"data-base="https://siwx-oidc.example.com""#));
        // Placeholder reflects the new format.
        assert!(html.contains(r#"placeholder="XXX-XXX""#));
    }

    #[test]
    fn device_page_sanitizes_malicious_user_code() {
        let html = device_page(
            DevicePageQuery {
                user_code: Some("\"><script>alert(1)</script>".to_string()),
            },
            "https://siwx-oidc.example.com",
            "",
        )
        .0;
        // Raw script tag must not appear in the rendered HTML.
        assert!(!html.contains("<script>alert"));
        // The injected data attribute must contain only the sanitized residue
        // (alphanumeric + hyphen, uppercased, capped at 16 chars).
        assert!(html.contains(r#"data-user-code="SCRIPTALERT1SCRI""#));
    }

    /// Opt-in: write rendered HTML to /tmp for browser inspection.
    /// Run with: `WRITE_DEVICE_PREVIEWS=1 cargo test device_auth::tests::write_previews -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn write_previews() {
        if std::env::var("WRITE_DEVICE_PREVIEWS").is_err() {
            return;
        }
        let cases: [(&str, Option<String>); 2] = [
            ("verify-empty", None),
            ("verify-prefilled", Some("JKQ-WZL".to_string())),
        ];
        for (name, code) in cases {
            let html = device_page(
                DevicePageQuery { user_code: code },
                "https://siwx-oidc.example.com",
                "",
            )
            .0;
            let path = format!("/tmp/device-{name}.html");
            std::fs::write(&path, html).unwrap();
            println!("wrote {path}");
        }
        std::fs::write(
            "/tmp/device-approved.html",
            terminal_page(TerminalKind::Approved).0,
        )
        .unwrap();
        std::fs::write(
            "/tmp/device-denied.html",
            terminal_page(TerminalKind::Denied).0,
        )
        .unwrap();
        println!("wrote /tmp/device-approved.html and /tmp/device-denied.html");
    }

    #[test]
    fn terminal_pages_use_landing_brand() {
        let approved = terminal_page(TerminalKind::Approved).0;
        assert!(approved.contains("Device approved"));
        assert!(approved.contains("api.fontshare.com/css?f[]=satoshi"));
        assert!(approved.contains("inblockio-logo.png"));

        let denied = terminal_page(TerminalKind::Denied).0;
        assert!(denied.contains("Device denied"));
        assert!(denied.contains("--accent: #E8611A"));
    }

    #[test]
    fn sanitize_user_code_strips_unsafe_chars() {
        assert_eq!(sanitize_user_code(""), "");
        assert_eq!(sanitize_user_code("abc-def"), "ABC-DEF");
        assert_eq!(sanitize_user_code("JKQ-WZL"), "JKQ-WZL");
        // HTML/JS injection chars must be removed.
        assert_eq!(sanitize_user_code("\"><script>"), "SCRIPT");
        assert_eq!(sanitize_user_code("';alert(1);//"), "ALERT1");
        // Length is capped at 16.
        assert_eq!(sanitize_user_code(&"A".repeat(100)).len(), 16);
    }

    #[test]
    fn user_code_format() {
        for _ in 0..1000 {
            let code = generate_user_code();
            assert_eq!(code.len(), 7, "expected 7 chars (XXX-XXX), got {code:?}");
            assert_eq!(
                code.as_bytes()[3],
                b'-',
                "separator must be at index 3: {code:?}"
            );
            let body = code.replace('-', "");
            assert_eq!(body.len(), USER_CODE_LEN);
            for b in body.as_bytes() {
                assert!(
                    USER_CODE_ALPHABET.contains(b),
                    "char {:?} not in consonant alphabet (code {code:?})",
                    *b as char
                );
            }
        }
    }

    #[test]
    fn device_page_two_rp_gating_and_grok_d2_guards() {
        let q = || DevicePageQuery {
            user_code: Some("ABC-DEF".to_string()),
        };
        let single = device_page_with_rp(q(), "https://siwx.example.com", "", false).0;
        assert!(single.contains(r#"data-two-rp="false""#));
        assert!(!single.contains(r#"id="btn-passkey-legacy""#));

        let two_rp = device_page_with_rp(q(), "https://siwx.example.com", "", true).0;
        assert!(two_rp.contains(r#"data-two-rp="true""#));
        assert!(two_rp.contains(r#"id="btn-passkey-legacy""#));
        assert!(two_rp.contains(r#"id="btn-passkey-continue""#));
        assert!(two_rp.contains("data.need_second_assertion === true"));
        assert!(two_rp.contains("options.publicKey.rpId === window.location.hostname"));
        assert!(two_rp.contains("approvePasskey(true, !!useLegacy)"));
    }

    #[tokio::test]
    async fn device_lookup_with_rp_keeps_passkey_offered_in_two_rp_mode_without_redis_credentials()
    {
        use crate::localpart::resolve_identity_tests::spawn_mock_synapse_with_did_fields;
        use std::collections::{HashMap, HashSet};

        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let did = format!("did:key:zTwoRpDevice{}", uuid::Uuid::new_v4().simple());
        let localpart = siwx_oidc::mxid::localpart_for(&did);
        let mxid = format!("@{localpart}:example.org");
        let (synapse, handle) = spawn_mock_synapse_with_did_fields(
            HashSet::from([localpart]),
            HashMap::from([(
                mxid.clone(),
                serde_json::json!({ "did": did, "proof": "eyJhbGciOiJFUzI1NiJ9.e30.sig" }),
            )]),
        )
        .await;
        let client_id = device_client(&db).await;
        let issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id: client_id.clone(),
                scope: None,
                login_hint: Some(format!("mxid:{mxid}")),
            },
        )
        .await
        .unwrap();

        let two_rp = device_lookup_with_rp(
            &db,
            Some(&synapse),
            Some("example.org"),
            &issued.user_code,
            true,
        )
        .await
        .unwrap();
        assert_eq!(two_rp.expected_account.as_deref(), Some(mxid.as_str()));
        assert!(
            two_rp.passkey_offered,
            "two-RP mode must keep passkey offered even with zero stored Redis credentials"
        );
        assert!(!two_rp.account_missing);
        let (_, two_rp_entry) = db
            .get_device_code_by_user_code(&issued.user_code)
            .await
            .unwrap()
            .unwrap();
        let legacy_offer_key = format!(
            "{}/{}",
            KV_DEVICE_PASSKEY_OFFER_PREFIX, two_rp_entry.user_code_digest
        );
        assert!(
            db.get_raw(&legacy_offer_key).await.unwrap().is_none(),
            "two-RP lookup must not populate the single-RP cache key"
        );

        // Missing account still reports account_missing = true even in two-RP mode.
        let missing_issued = device_authorization(
            &hint_config(),
            &db,
            DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: Some("mxid:@missing-two-rp:example.org".into()),
            },
        )
        .await
        .unwrap();
        let missing = device_lookup_with_rp(
            &db,
            Some(&synapse),
            Some("example.org"),
            &missing_issued.user_code,
            true,
        )
        .await
        .unwrap();
        assert!(!missing.passkey_offered);
        assert!(missing.account_missing);

        handle.abort();
    }
}
