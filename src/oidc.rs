// Portions of this file are derived from siwe-oidc (https://github.com/spruceid/siwe-oidc),
// Copyright Spruce Systems, Inc. and contributors, used under the Apache License 2.0.
// Modified by inblock.io assets GmbH. See NOTICE.

use alloy_primitives::Address;
use anyhow::{anyhow, Result};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::Json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use cookie::{Cookie, SameSite};
use headers::{self, authorization::Bearer};
use openidconnect::{
    core::{
        CoreAuthErrorResponseType, CoreAuthPrompt, CoreClaimName, CoreClientAuthMethod,
        CoreErrorResponseType, CoreGenderClaim, CoreGrantType, CoreJsonWebKey, CoreJsonWebKeySet,
        CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata,
        CoreRegisterErrorResponseType, CoreResponseType, CoreSubjectIdentifierType, CoreTokenType,
    },
    registration::EmptyAdditionalClientRegistrationResponse,
    url::Url,
    AccessToken, AdditionalClaims, Audience, AuthUrl, ClientConfigUrl, ClientId, ClientSecret,
    EmptyAdditionalProviderMetadata, EmptyExtraTokenFields, EndUserName, EndUserUsername, IdToken,
    IdTokenClaims, IdTokenFields, IssuerUrl, JsonWebKeySetUrl, LocalizedClaim, Nonce, OpPolicyUrl,
    OpTosUrl, RedirectUrl, RefreshToken, RegistrationAccessToken, RegistrationUrl, RequestUrl,
    ResponseTypes, Scope, StandardClaims, StandardTokenResponse, SubjectIdentifier, TokenUrl,
    UserInfoClaims, UserInfoJsonWebToken, UserInfoUrl,
};
use rand::{distributions::Alphanumeric, thread_rng, Rng};
use serde::{Deserialize, Serialize};
use std::time;
use thiserror::Error;
use tracing::{debug, error, info, warn};
use urlencoding::decode;
use uuid::Uuid;

use aqua_auth::find_did_method;
use siwx_oidc::access_token::{self, AccessTokenClaims};
use siwx_oidc::client_policy;
use siwx_oidc::db::grant::{
    EndedGrant, GrantKind, InvalidReason, NewGrant, RefreshPeek, RotateOutcome, RotateRequest,
};
use siwx_oidc::db::*;
use siwx_oidc::resource;
use subtle::ConstantTimeEq;

use crate::did_assertion::DidPublication;
use crate::synapse_client::{DeviceUpsert, PublishOutcome, SynapseClient};

/// Constant-time string comparison to prevent timing attacks on secrets.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Extend a dynamic client's lifetime after a successful use. Best-effort: an error is
/// logged and never changes the answer the caller gets.
pub(crate) async fn touch_client_after_use(db_client: &DBClientType, client_id: &str) {
    if let Err(e) = db_client.touch_client(client_id).await {
        log_failed_touch(client_id, &e);
    }
}

/// A failed touch leaves the client's lifetime as it was, so a dynamic client can expire
/// while sessions still use it. That is an unexpected-but-handled condition: `warn`.
fn log_failed_touch(client_id: &str, error: &anyhow::Error) {
    warn!(
        client_id = %client_id,
        error = %error,
        "touch_client failed (best-effort); the client's lifetime was not extended"
    );
}

// ---------------------------------------------------------------------------
// ES256 signing key (replaces RSA signing, so this provider performs no RSA
// private-key operation — the surface of the RUSTSEC-2023-0071 Marvin attack;
// see security/vex/siwx-oidc.openvex.json)
// ---------------------------------------------------------------------------

lazy_static::lazy_static! {
    static ref SCOPES: Vec<Scope> = vec![
        Scope::new("openid".to_string()),
        Scope::new("profile".to_string()),
        // A refresh token for a generic client is issued only when this was
        // requested and the registration allows the refresh grant (I10).
        Scope::new("offline_access".to_string()),
        // Stable Matrix scopes (MSC2967 graduated)
        Scope::new("urn:matrix:client:api:*".to_string()),
        Scope::new("urn:matrix:client:device:*".to_string()),
        // MSC2967 unstable prefixes (still used by Element X)
        Scope::new("urn:matrix:org.matrix.msc2967.client:api:*".to_string()),
        Scope::new("urn:matrix:org.matrix.msc2967.client:device:*".to_string()),
    ];
}
const SIGNING_ALG: [CoreJwsSigningAlgorithm; 1] = [CoreJwsSigningAlgorithm::EcdsaP256Sha256];
pub const METADATA_PATH: &str = "/.well-known/openid-configuration";
pub const JWK_PATH: &str = "/jwk";
pub const TOKEN_PATH: &str = "/token";
pub const AUTHORIZE_PATH: &str = "/authorize";
pub const REGISTER_PATH: &str = "/register";
pub const CLIENT_PATH: &str = "/client";
pub const USERINFO_PATH: &str = "/userinfo";
pub const SIGNIN_PATH: &str = "/sign_in";
/// OpenID Connect RP-Initiated Logout 1.0 `end_session_endpoint`.
pub const END_SESSION_PATH: &str = "/end_session";
pub const SIWX_COOKIE_KEY: &str = "siwx";
/// RFC 8628 grant type of the device-code grant (`POST /token`).
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The token store. Concrete because the grant record (`siwx_oidc::db::grant`)
/// is implemented on `RedisClient` itself, outside the `DBClient` trait.
type DBClientType = RedisClient;

use siwx_oidc::signing::{fingerprint_of_public, sign_jwt, verification_jwk, Purpose, SignError};
pub use siwx_oidc::signing::{EcdsaSigningKey, ProviderSigner};

/// A failed signature at a request (the token endpoint, signed userinfo).
///
/// A signer fault that asking again can cure (the signer down, slow, failing
/// on its own side, or answering with a foreign `kid` or a signature that does
/// not verify) is a retryable 503: no token is issued and nothing is answered
/// that was not signed. A refusal of the message itself (`shape`, and the
/// protocol refusals) fails the same way on every retry, so it is a 500
/// `server_error` without `Retry-After`. An assembly fault (openidconnect
/// could not build the token) stays what it always was. The log names the
/// purpose and the failure, never the bytes to be signed.
fn signing_failed(purpose: Purpose) -> impl Fn(SignError) -> CustomError {
    move |e| {
        warn!(purpose = %purpose, error = %e, "signing failed");
        match e {
            _ if e.is_retryable() => {
                CustomError::ServiceUnavailable("The signing service is unavailable.".to_string())
            }
            SignError::Refused(_) => CustomError::Coded {
                status: 500,
                code: "server_error",
            },
            _ => CustomError::Other(anyhow!("Error signing response.")),
        }
    }
}

/// Discard a grant a token request issued and then answered nothing for (its
/// ID token could not be signed): its tokens were never handed out, so no
/// logout is queued. A failure is logged; the grant then expires unused.
async fn discard_unanswered_grant(
    db_client: &DBClientType,
    issued: &siwx_oidc::db::grant::IssuedGrant,
    username: &str,
    device_id: &str,
) {
    if let Err(e) = db_client
        .discard_unanswered_grant(issued, username, device_id)
        .await
    {
        warn!(
            grant = issued.grant_id.fingerprint(),
            error = %e,
            "could not discard the grant of an unanswered token request; it expires unused"
        );
    }
}

// -- ID tokens ---------------------------------------------------------------

/// The claims this provider adds to an ID token: the session id of the grant
/// the token was issued with (I8; OpenID Connect Front-/Back-Channel Logout
/// and RP-Initiated Logout name a session by it). Omitted, never `null`, when
/// a grant has none (a `service` grant never comes with an ID token).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct SidClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// `io.inblock.guest: true` for a guest (S4b). Absent, never `false`, for everyone
    /// else: a relying party that tests for the key sees no difference on a normal account.
    #[serde(
        rename = "io.inblock.guest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub guest: Option<bool>,
}

/// The guest claim for the subject of a token: `Some(true)` when guest mode is on, the
/// token belongs to the guest client and the localpart has a live guest record, else
/// `None`. One Redis read, and none at all for any other client or with guest mode off.
pub(crate) async fn guest_claim(
    config: &crate::config::Config,
    db_client: &DBClientType,
    client_id: &str,
    localpart: &str,
) -> Result<Option<bool>, CustomError> {
    if !config.guest_enabled || config.guest_client_id.as_deref() != Some(client_id) {
        return Ok(None);
    }
    Ok(db_client.guest_flag(localpart).await?.then_some(true))
}

impl AdditionalClaims for SidClaims {}

/// The ID token claim set: the OIDC Core claims plus [`SidClaims`].
pub type SiwxIdTokenClaims = IdTokenClaims<SidClaims, CoreGenderClaim>;
/// A signed ID token of [`SiwxIdTokenClaims`].
pub type SiwxIdToken =
    IdToken<SidClaims, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>;
/// The token response fields carrying a [`SiwxIdToken`].
pub type SiwxIdTokenFields = IdTokenFields<
    SidClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;
/// `POST /token`'s response: `CoreTokenResponse` with [`SidClaims`] in the ID
/// token. The JSON shape is unchanged apart from the `sid` claim inside it.
pub type SiwxTokenResponse = StandardTokenResponse<SiwxIdTokenFields, CoreTokenType>;

// -- Error types -----------------------------------------------------------

#[derive(Serialize, Debug)]
pub struct TokenError {
    pub error: CoreErrorResponseType,
    pub error_description: String,
}

#[derive(Debug, Error)]
pub enum CustomError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0:?}")]
    BadRequestRegister(RegisterError),
    #[error("{0:?}")]
    BadRequestToken(TokenError),
    #[error("{0}")]
    Unauthorized(String),
    /// A bearer token that cannot be used: unknown, expired, a refresh token presented as a
    /// bearer token, or the token of a client that no longer exists. Renders as HTTP 401 with
    /// `WWW-Authenticate: Bearer error="invalid_token"` (RFC 6750 section 3.1).
    ///
    /// Not a 400: a 400 reads as a fault in the caller's own request, which a resource server
    /// may treat as temporary and retry, for a credential that can never work again. The
    /// payload is the message for the log and the body; it never carries the token.
    #[error("{0}")]
    InvalidToken(String),
    /// A presented passkey credential is not registered on this server (a stale or
    /// revoked key chosen from the platform picker). Renders as HTTP 401 with a
    /// machine-readable JSON discriminator so the client can prune it via
    /// `signalUnknownCredential`. Carries the base64url credential id. This is an
    /// EXPECTED user condition, not an internal error: it is logged as
    /// `unknown_credential`, never `internal_error`.
    #[error("unknown_credential: {0}")]
    UnknownCredential(String),
    /// A passkey registration was refused because its credential id is already
    /// registered; nothing was written. Renders as HTTP 400 with the fixed body
    /// `{"error":"registration failed"}`, which names no reason and echoes no id.
    #[error("registration refused")]
    RegistrationRefused,
    /// The endpoint no longer exists for any request (HTTP 410).
    #[error("Gone")]
    Gone,
    #[error("Not found")]
    NotFound,
    #[error("{0:?}")]
    Redirect(String),
    /// The login session `/sign_in` completes is gone: it lives [`SESSION_LIFETIME`], and its
    /// cookie as long, so a sign-in that took longer finds neither. Renders as the 400
    /// timed-out page ([`sign_in_timed_out_page`]); the `/sign_in` handler first tries the
    /// error redirect to the client ([`expired_sign_in`]).
    #[error("login session expired")]
    LoginSessionExpired,
    /// A dependency this request could not proceed without — Synapse — was
    /// unreachable or refused our credentials, so a check that must not be
    /// skipped could not be completed. Renders as **503**.
    ///
    /// # Why not a 4xx, and why not a 500
    ///
    /// Not a 4xx: the caller did nothing wrong, and a 4xx tells them to change a
    /// request that was already correct. That is not a cosmetic distinction —
    /// the first user of this variant
    /// ([`crate::webauthn::reject_if_new_identity`]) spent its 400 telling a
    /// legitimate user to create an account they may well already have, and the
    /// second ([`crate::webauthn::reject_if_deactivated`]) spent its **401**
    /// telling every user on an unhealthy homeserver that their account had been
    /// deactivated. Both were safe and both were false.
    ///
    /// Not [`CustomError::Other`]'s 500 either: this is a KNOWN, classified,
    /// handled, fail-closed condition, and the flows that raise it are
    /// documented to degrade rather than 500. A 500 would claim an unhandled
    /// internal error and would put a diagnosed fault in the same bucket as an
    /// undiagnosed one, which is precisely the signal an operator needs kept
    /// separate.
    ///
    /// 503 is the honest answer — server-side, transient, retryable — and it is
    /// the one that stays legible in a proxy access log, where nobody is reading
    /// the message body.
    ///
    /// The payload is the USER-FACING message only. The underlying cause is
    /// logged at the point of failure and must never be put on the wire.
    #[error("{0}")]
    ServiceUnavailable(String),
    /// A refusal with a fixed machine-readable body `{"error": code}` and its own
    /// status. The guest paths use it: the 503 seam of the guest `sign_in` branch and
    /// the refusal of a guest DID at a signature site (M6).
    #[error("{code}")]
    Coded { status: u16, code: &'static str },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<crate::webauthn::VerifyError> for CustomError {
    fn from(e: crate::webauthn::VerifyError) -> Self {
        match e {
            // The single typed case: surface it so handlers return a structured 401.
            crate::webauthn::VerifyError::UnknownCredential(cred_id) => {
                CustomError::UnknownCredential(cred_id)
            }
            // Every other verification failure keeps its existing 500/Other behavior.
            crate::webauthn::VerifyError::Other(inner) => CustomError::Other(inner),
        }
    }
}

impl From<crate::webauthn::RegisterFinishError> for CustomError {
    fn from(e: crate::webauthn::RegisterFinishError) -> Self {
        match e {
            crate::webauthn::RegisterFinishError::Retired => CustomError::Gone,
            crate::webauthn::RegisterFinishError::AlreadyRegistered => {
                CustomError::RegistrationRefused
            }
            // Every other registration failure keeps its existing 500/Other behavior.
            crate::webauthn::RegisterFinishError::Other(inner) => CustomError::Other(inner),
        }
    }
}

// -- JWK / metadata helpers ------------------------------------------------

/// PEM armour of the only key form [`parse_retired_verification_keys`] accepts.
const PUBLIC_PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PUBLIC_PEM_END: &str = "-----END PUBLIC KEY-----";

/// Parse `SIWEOIDC_RETIRED_SIGNING_KEYS_PEM` into verification JWKs.
///
/// # Why retired keys have to stay published at all (2026-09-10 audit, D2)
///
/// A DID assertion is written into a user's Synapse profile **durably and with
/// no `exp`** — deliberately, because the DID↔mxid binding it attests is
/// permanent (see [`crate::did_assertion`]). But its only verification anchor
/// is this provider's JWKS, and until now that JWKS contained exactly one key:
/// the live one. So rotating `SIWEOIDC_SIGNING_KEY_PEM` did not merely
/// invalidate sessions (which is fine — clients re-authenticate); it made every
/// proof ever written **permanently unverifiable** for anyone who does not sign
/// in again to have it re-asserted. The key-derived `kid` makes that state
/// diagnosable ("unknown kid" rather than "bad signature") but not recoverable.
///
/// This is not hypothetical: dev's signing key was exposed on 2026-09-09, and
/// rotation is the correct response to an exposure. The point of this config is
/// that responding correctly to an incident must not also destroy the evidence
/// trail every consumer relies on.
///
/// # PUBLIC keys only — and this REJECTS a private PEM on purpose
///
/// A retired key needs to *verify*, never to *sign*; signing always uses the
/// live key alone (see [`jwks`]). Accepting the private form would therefore
/// grant a capability nothing needs, and — the decisive argument — the
/// motivating case is a key that was **compromised**. The lazy path for an
/// operator holding a compromised private PEM is to paste it straight into the
/// retired list, where it would live on indefinitely in the process
/// environment, where a bare `printenv` in the container prints it whole
/// (multiline PEM values included). A config that
/// makes "keep the compromised secret around forever" the path of least
/// resistance is a bad config. So a private PEM is a hard error with the
/// one-line fix in the message:
///
/// ```text
/// openssl pkey -in old-signing-key.pem -pubout
/// ```
///
/// # Format
///
/// One or more SPKI `-----BEGIN PUBLIC KEY-----` blocks concatenated, in any
/// order, with arbitrary text between them (so a comment naming each retired
/// key and the date it was retired is fine, and encouraged). Each must be a
/// P-256 key, because ES256 is the only algorithm this provider has ever
/// signed with.
///
/// # Fails LOUD
///
/// Any unparseable input is an `Err`, and the caller ([`crate::axum_lib`])
/// turns it into a startup panic. Skipping a bad entry with a `warn!` would
/// produce a server that boots fine and silently cannot verify the exact
/// artifacts this feature exists to keep verifiable — the failure would surface
/// months later, in someone else's consumer, as an unexplained "unknown kid".
pub fn parse_retired_verification_keys(pem_bundle: &str) -> Result<Vec<CoreJsonWebKey>> {
    use p256::pkcs8::DecodePublicKey;

    if pem_bundle.contains("PRIVATE KEY") {
        return Err(anyhow!(
            "SIWXOIDC_RETIRED_SIGNING_KEYS_PEM contains a PRIVATE key. Retired keys are published for VERIFICATION only and must be the public half — a retired key never signs anything, and keeping a rotated-out (often compromised) private key in the process environment is exactly the exposure that motivates rotation. Convert it with: openssl pkey -in <old-key>.pem -pubout"
        ));
    }

    let mut keys = Vec::new();
    let mut rest = pem_bundle;
    while let Some(begin) = rest.find(PUBLIC_PEM_BEGIN) {
        let after_begin = &rest[begin..];
        let end = after_begin.find(PUBLIC_PEM_END).ok_or_else(|| {
            anyhow!(
                "SIWXOIDC_RETIRED_SIGNING_KEYS_PEM has a '{PUBLIC_PEM_BEGIN}' with no matching '{PUBLIC_PEM_END}' — the PEM block is truncated"
            )
        })? + PUBLIC_PEM_END.len();
        let block = &after_begin[..end];

        let public_key = p256::PublicKey::from_public_key_pem(block).map_err(|e| {
            anyhow!(
                "SIWXOIDC_RETIRED_SIGNING_KEYS_PEM entry {} is not a valid P-256 SPKI public key: {e}. ES256 is the only algorithm this provider has ever signed with, so a retired key of any other curve could not have produced a proof to verify.",
                keys.len() + 1
            )
        })?;
        let verifying_key = p256::ecdsa::VerifyingKey::from(&public_key);
        let kid = fingerprint_of_public(&verifying_key);
        keys.push(verification_jwk(&verifying_key, &kid));

        rest = &after_begin[end..];
    }

    if keys.is_empty() {
        return Err(anyhow!(
            "SIWXOIDC_RETIRED_SIGNING_KEYS_PEM is set but contains no '{PUBLIC_PEM_BEGIN}' block. Unset it, or supply the public half of each retired signing key (openssl pkey -in <old-key>.pem -pubout)."
        ));
    }
    Ok(keys)
}

/// The published JWKS: the LIVE signing key first, then any retired
/// verification keys.
///
/// # Signing is unaffected
///
/// `retired` are JWKs — public material with no signing capability by
/// construction. There is no code path by which a retired key can sign
/// anything; only the live signer ([`ProviderSigner`]) signs. Publishing a key
/// is *permission to verify*, never permission to issue.
///
/// # Order and de-duplication
///
/// The live key is first so a verifier that (wrongly) trial-verifies in
/// document order hits the common case immediately. Entries are de-duplicated
/// by `kid`, which makes the operationally likely mistake harmless: an operator
/// rotating keys naturally appends the OLD key to the retired list and, at some
/// point, forgets to remove one — or leaves the still-live key in it. A JWKS
/// with the same `kid` twice is legal but invites a verifier to pick the first
/// match and stop, so collapsing them is strictly better than publishing both.
///
/// # This does NOT make rotation free
///
/// Retired keys keep OLD proofs verifiable. They do nothing for a key that was
/// compromised *before* it was retired: an attacker holding the private half
/// can mint assertions that verify against the retired JWK exactly as well as
/// genuine ones. Retiring a compromised key is therefore a trade — recoverable
/// history against a live forgery window — and the reason [`crate::did_assertion`]
/// stamps `iat`. If a key is known to have been abused, DROP it from this list
/// and accept that its proofs die; re-assertion happens on the next sign-in.
/// Do not document this feature as "rotation is now safe".
pub fn jwks(
    signing_key: &dyn ProviderSigner,
    retired: &[CoreJsonWebKey],
) -> Result<CoreJsonWebKeySet, CustomError> {
    use openidconnect::JsonWebKey;

    let live = signing_key.verification_jwk();
    let live_kid = live.key_id().map(|k| k.as_str().to_string());
    let mut seen: Vec<String> = live_kid.into_iter().collect();
    let mut keys = vec![live];

    for jwk in retired {
        let kid = jwk.key_id().map(|k| k.as_str().to_string());
        match kid {
            // A retired JWK always has a derived kid (verification_jwk sets it
            // unconditionally); the `None` arm exists only because the JWK type
            // permits it, and is kept rather than published so a hand-built
            // key-id-less entry cannot silently defeat the de-duplication.
            Some(kid) if !seen.contains(&kid) => {
                seen.push(kid);
                keys.push(jwk.clone());
            }
            Some(_) => {}
            None => keys.push(jwk.clone()),
        }
    }

    Ok(CoreJsonWebKeySet::new(keys))
}

/// The scopes discovery lists. The mail scope appears only where the mailbox claim it
/// unlocks can be issued, that is, when a mail domain is configured.
fn scopes_supported(config: &crate::config::Config) -> Vec<Scope> {
    let mut scopes = SCOPES.clone();
    if config.mail_domain.is_some() {
        scopes.push(Scope::new(client_policy::MAIL_SCOPE.to_string()));
    }
    // The scopes of the configured resources, which a request bound to one is
    // granted. Start-up validated the map; a map that does not parse here lists
    // nothing rather than failing discovery.
    if let Ok(resources) = resource::Registry::parse(&config.resources) {
        for scope in resources.scopes() {
            if !scopes.iter().any(|s| s.as_str() == scope) {
                scopes.push(Scope::new(scope));
            }
        }
    }
    scopes
}

/// The claims discovery lists. The two provider-specific ones appear only where userinfo can
/// carry them: the Matrix ID needs a server name, the mailbox address a mail domain.
fn claims_supported(config: &crate::config::Config) -> Vec<CoreClaimName> {
    let mut claims: Vec<CoreClaimName> = [
        "sub",
        "aud",
        "exp",
        "iat",
        "iss",
        "preferred_username",
        "name",
        "picture",
    ]
    .into_iter()
    .map(|claim| CoreClaimName::new(claim.to_string()))
    .collect();
    if config.matrix_server_name.is_some() {
        claims.push(CoreClaimName::new("io.inblock.mxid".to_string()));
    }
    if config.mail_domain.is_some() {
        claims.push(CoreClaimName::new(client_policy::MAILBOX_CLAIM.to_string()));
    }
    claims
}

pub fn metadata(config: &crate::config::Config) -> Result<CoreProviderMetadata, CustomError> {
    let base_url = &config.base_url;
    let pm = CoreProviderMetadata::new(
        IssuerUrl::from_url(base_url.clone()),
        AuthUrl::from_url(
            base_url
                .join(AUTHORIZE_PATH)
                .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
        ),
        JsonWebKeySetUrl::from_url(
            base_url
                .join(JWK_PATH)
                .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
        ),
        // Exactly what `authorize` accepts: the authorization-code flow.
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        // The `sub` is the user's DID, the same for every client
        // (docs/identity-model.md), which is what `public` means.
        vec![CoreSubjectIdentifierType::Public],
        SIGNING_ALG.to_vec(),
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(TokenUrl::from_url(
        base_url
            .join(TOKEN_PATH)
            .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
    )))
    .set_userinfo_endpoint(Some(UserInfoUrl::from_url(
        base_url
            .join(USERINFO_PATH)
            .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
    )))
    .set_userinfo_signing_alg_values_supported(Some(SIGNING_ALG.to_vec()))
    .set_scopes_supported(Some(scopes_supported(config)))
    .set_claims_supported(Some(claims_supported(config)))
    .set_registration_endpoint(Some(RegistrationUrl::from_url(
        base_url
            .join(REGISTER_PATH)
            .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
    )))
    .set_token_endpoint_auth_methods_supported(Some(vec![
        CoreClientAuthMethod::ClientSecretBasic,
        CoreClientAuthMethod::ClientSecretPost,
    ]))
    // Only what the operator configured. The terms and privacy policy are the
    // deployment's own documents, so there is no default to fall back to, and
    // an unset key omits the field (openidconnect skips `None`).
    .set_op_policy_uri(config.op_policy_uri.clone().map(OpPolicyUrl::from_url))
    .set_op_tos_uri(config.op_tos_uri.clone().map(OpTosUrl::from_url));

    Ok(pm)
}

// -- Shared bits of the server-rendered pages (/account, /device) ----------

/// Escape a value for an HTML text node or a double-quoted attribute.
fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The `<title>` of a server-rendered page: `{title} · {issuer host}`, or
/// `title` alone when the base URL has no host. Never a fixed brand: the page
/// belongs to whoever runs this deployment.
pub fn page_title(title: &str, base_url: &str) -> String {
    match Url::parse(base_url).ok().as_ref().and_then(Url::host_str) {
        Some(host) => escape_html(&format!("{title} · {host}")),
        None => escape_html(title),
    }
}

/// The legal footer of the server-rendered pages, linking exactly the terms
/// and privacy policy the operator configured (`op_tos_uri`, `op_policy_uri`,
/// the values discovery advertises). Empty when neither is set: a deployment
/// must not point its users at documents it did not write. The login page
/// (`js/ui/src/App.svelte`) builds the same footer from discovery.
pub fn legal_footer_html(tos: Option<&Url>, policy: Option<&Url>) -> String {
    let links: Vec<String> = [(tos, "Terms of Use"), (policy, "Privacy Policy")]
        .into_iter()
        .filter_map(|(url, label)| {
            url.map(|u| format!(r#"<a href="{}">{label}</a>"#, escape_html(u.as_str())))
        })
        .collect();
    if links.is_empty() {
        return String::new();
    }
    format!(
        r#"<div class="footer">
        <p>By continuing you agree to the
          {}.
        </p>
      </div>"#,
        links.join(" and\n          ")
    )
}

/// Whether this deployment runs in delegated-auth mode: a MAS shared secret is
/// configured, so Synapse can delegate authentication to this provider.
///
/// Token introspection and the RFC 8628 device-code grant work only in this
/// mode: `introspect::introspect` answers 404 without the secret, and both
/// `/device_authorization` and [`token_device_code`] refuse the grant with
/// [`device_grant_unsupported`]. Discovery reads the same predicate
/// ([`provider_metadata_value`]), so it never advertises an endpoint or grant
/// this deployment would refuse.
pub fn delegated_auth_enabled(config: &crate::config::Config) -> bool {
    config.mas_shared_secret.is_some()
}

/// The refusal of the RFC 8628 device-code grant outside delegated-auth mode:
/// a 400 with an RFC 6749 §5.2 body, `unsupported_grant_type`, which RFC 8628
/// §3.2 prescribes for `/device_authorization` errors as well. One value for
/// both endpoints, so a client sees the same answer at either.
pub fn device_grant_unsupported() -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::UnsupportedGrantType,
        error_description: "device_code grant requires MSC3861 mode.".to_string(),
    })
}

/// The refusal of the RFC 8628 device-code grant for a generic-class client: that grant
/// mints a Matrix session (a device, the Matrix scope), which a generic-class client
/// never gets. `unauthorized_client` (RFC 6749 §5.2: the client may not use this grant
/// type). Asked at `/device_authorization` and again before a device code is redeemed, so
/// a code issued while the client was Matrix-class cannot be exchanged for a Matrix
/// session after it became generic.
pub fn refuse_device_grant_for(client: &ClientEntry) -> Result<(), CustomError> {
    match client.class {
        ClientClass::Matrix => Ok(()),
        ClientClass::Generic => Err(CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::UnauthorizedClient,
            error_description: "This client may not use the device-code grant.".to_string(),
        })),
    }
}

/// Build the full OIDC provider-metadata document served at [`METADATA_PATH`],
/// including the non-standard Matrix/MSC extensions that the `openidconnect`
/// crate cannot represent natively (introspection, device authorization,
/// revocation, prompt values, and MSC4191 account management).
///
/// It advertises only what this deployment serves. Introspection and the
/// device-code grant (with its `device_authorization_endpoint`) appear only in
/// delegated-auth mode ([`delegated_auth_enabled`]). `matrix_ready` says a
/// Synapse client AND a Matrix server name are configured; without both,
/// `GET /resolve` answers 503 and every account action a 400, so neither
/// `io.inblock.resolve_endpoint` nor MSC4191 account management is advertised.
///
/// `config.account_management_uri` is the MSC4191 account-management URL; when
/// `None` it defaults to `{base_url}/account`. The advertised
/// `account_management_actions_supported` list is sourced from
/// [`crate::account::SUPPORTED_ACTIONS`] so discovery and dispatch never drift.
pub fn provider_metadata_value(
    config: &crate::config::Config,
    matrix_ready: bool,
) -> Result<serde_json::Value, CustomError> {
    let base_url = &config.base_url;
    let pm = metadata(config)?;
    let mut value =
        serde_json::to_value(pm).map_err(|e| anyhow!("Failed to serialize metadata: {}", e))?;
    let base = base_url.as_str().trim_end_matches('/');
    value["code_challenge_methods_supported"] = serde_json::json!(["S256"]);
    // matrix-js-sdk v42 (Element Web >= 1.12.24) `isValidAuthMetadata` hard-
    // requires BOTH modes here, else it silently falls back to legacy SSO
    // (404 under MSC3861). Only advertised because /sign_in honors fragment —
    // advertising without honoring would be strictly worse for v42 clients.
    value["response_modes_supported"] = serde_json::json!(["query", "fragment"]);
    let mut grant_types = vec!["authorization_code", "refresh_token"];
    // A standalone deployment would answer these with a 404 (introspection) or
    // `unsupported_grant_type` (the device-code poll), after the user had
    // already approved the device. Not advertising them is the honest answer.
    if delegated_auth_enabled(config) {
        value["introspection_endpoint"] = serde_json::json!(format!("{}/oauth2/introspect", base));
        value["introspection_endpoint_auth_methods_supported"] =
            serde_json::json!(["client_secret_post", "bearer"]);
        grant_types.push(DEVICE_CODE_GRANT_TYPE);
        value["device_authorization_endpoint"] =
            serde_json::json!(format!("{}/device_authorization", base));
    }
    value["grant_types_supported"] = serde_json::json!(grant_types);
    value["revocation_endpoint"] = serde_json::json!(format!("{}/oauth2/revoke", base));
    // RP-initiated logout ends the grant an ID token's `sid` names, in both modes.
    value["end_session_endpoint"] = serde_json::json!(format!("{base}{END_SESSION_PATH}"));
    // Back-channel logout is sent for `oidc` grants only, and only generic mode
    // issues them: in Matrix mode every grant is a Matrix device grant.
    if !delegated_auth_enabled(config) {
        value["backchannel_logout_supported"] = serde_json::json!(true);
        value["backchannel_logout_session_supported"] = serde_json::json!(true);
    }
    value["token_endpoint_auth_methods_supported"] =
        serde_json::json!(["client_secret_basic", "client_secret_post", "none"]);
    value["prompt_values_supported"] = serde_json::json!(["login", "create"]);
    // Both advertised ONLY when this deployment can answer them: a client that
    // finds a key will use it, and a route that answers 503 (`/resolve`) or an
    // account page whose every action answers 400 turns discovery into a
    // guaranteed failed request.
    if matrix_ready {
        // MSC4191: account management discovery (stable v1.18).
        let account_uri = config
            .account_management_uri
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_else(|| format!("{}/account", base));
        value["account_management_uri"] = serde_json::json!(account_uri);
        value["account_management_actions_supported"] =
            serde_json::json!(crate::account::SUPPORTED_ACTIONS);
        value[RESOLVE_ENDPOINT_METADATA_KEY] = serde_json::json!(format!("{}/resolve", base));
    }
    Ok(value)
}

/// The provider-metadata key advertising `GET /resolve` (see `resolve.rs`).
///
/// # Why in the OIDC discovery document
///
/// A client that wants to resolve a DID on some homeserver needs to find THAT
/// homeserver's resolver, and the one document every OAuth-aware Matrix client
/// already fetches for a homeserver is `/_matrix/client/v1/auth_metadata` —
/// which Synapse (MAS-mode delegation) serves by forwarding this document with
/// unknown keys intact (`synapse/api/auth/mas.py::ServerMetadata`,
/// `extra="allow"`; `account_management_uri` reaches clients the same way,
/// verified live). So advertising it here needs no Synapse, well-known or
/// Caddy change, and it works for any homeserver delegating auth to a
/// siwx-oidc that sets this, including a federated peer's.
///
/// RFC 8414 §2 permits additional metadata parameters; the reverse-DNS name
/// keeps it out of any registered namespace. It is a DISCOVERY HINT like the
/// endpoint it names: a consumer still verifies the account it is pointed at
/// (the published `io.inblock.did` field), and nothing is authorized by it.
///
/// Contract: the Element Web `resolve-did-search` patch reads this exact key.
pub const RESOLVE_ENDPOINT_METADATA_KEY: &str = "io.inblock.resolve_endpoint";

// -- ENS resolution -------------------------------------------------------
//
// Opt-in: with neither eth_provider nor ens_api_url configured (the default)
// no lookup happens and no address leaves the server.
//
// Order: when eth_provider is set, the on-chain legacy ENS registry is asked
// first (classic reverse records only; no NameWrapper). The HTTP API
// (ens_api_url, e.g. api.ensdata.net; handles CCIP Read / NameWrapper /
// offchain names server-side) is used when there is no eth_provider or the
// on-chain lookup finds nothing.

/// Resolve ENS primary name via HTTP API.
/// API must accept GET /{address} and return JSON with `ens_primary` field.
async fn resolve_name_http(api_url: &Url, address_string: &str) -> Option<String> {
    let url = format!(
        "{}/{}",
        api_url.as_str().trim_end_matches('/'),
        address_string
    );
    let client = reqwest::Client::new();
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(json) = resp.json::<serde_json::Value>().await {
                if let Some(name) = json.get("ens_primary").and_then(|v| v.as_str()) {
                    if !name.is_empty() {
                        info!("ENS resolved (HTTP API): {} -> {}", address_string, name);
                        return Some(name.to_string());
                    }
                }
            }
            None
        }
        Ok(resp) => {
            debug!(
                "ENS API returned status {} for {}",
                resp.status(),
                address_string
            );
            None
        }
        Err(e) => {
            debug!("ENS API request failed for {}: {}", address_string, e);
            None
        }
    }
}

/// Resolve ENS primary name via on-chain legacy ENS registry.
async fn resolve_name_onchain(eth_provider: &Url, address: &Address) -> Option<String> {
    use alloy::ens::ProviderEnsExt;
    let provider = alloy::providers::ProviderBuilder::new().connect_http(eth_provider.clone());
    match provider.lookup_address(address).await {
        Ok(n) => {
            info!("ENS resolved (on-chain): {} -> {}", address, n);
            Some(n)
        }
        Err(e) => {
            debug!("ENS on-chain lookup failed for {}: {}", address, e);
            None
        }
    }
}

async fn resolve_name(
    ens_api_url: Option<&Url>,
    eth_provider: Option<&Url>,
    address: &Address,
) -> Option<String> {
    let address_string = address.to_checksum(None);

    // eth_provider overrides: use on-chain ENS registry directly.
    if let Some(provider) = eth_provider {
        if let Some(name) = resolve_name_onchain(provider, address).await {
            return Some(name);
        }
    }

    // HTTP API, when configured (handles CCIP Read / NameWrapper / offchain names).
    if let Some(api_url) = ens_api_url {
        if let Some(name) = resolve_name_http(api_url, &address_string).await {
            return Some(name);
        }
    }

    None
}

/// The claims about `did` that every ID token and userinfo response carries.
///
/// `class` is the class of the client the claims are for. A generic-class client gets no
/// ENS lookup: its claims need no display name, and the lookup would send the user's
/// address to a third party on every exchange and every userinfo call.
async fn resolve_claims(
    config: &crate::config::Config,
    did: &str,
    class: ClientClass,
) -> StandardClaims<CoreGenderClaim> {
    // canonical_subject is the OIDC sub claim — full DID string for did:pkh.
    let subject = find_did_method(did)
        .and_then(|m| m.canonical_subject(did).ok())
        .unwrap_or_else(|| did.to_string());

    // address_for_message is used for ENS resolution input.
    let address_str = find_did_method(did)
        .and_then(|m| m.address_for_message(did).ok())
        .unwrap_or_else(|| did.to_string());

    let looks_up_ens = match class {
        ClientClass::Matrix => true,
        ClientClass::Generic => false,
    };
    // ENS resolution only for eip155 DIDs.
    let ens_name = if looks_up_ens && did.starts_with("did:pkh:eip155:") {
        if let Ok(addr) = address_str.parse::<Address>() {
            resolve_name(
                config.ens_api_url.as_ref(),
                config.eth_provider.as_ref(),
                &addr,
            )
            .await
        } else {
            None
        }
    } else {
        None
    };

    // preferred_username is ALWAYS the full DID (the Matrix localpart travels in
    // introspection's `username`, never here). name is the ENS name when
    // available (an OIDC claim only; the Matrix displayname is the alias seeded
    // at first sign-in).
    let mut claims = StandardClaims::new(SubjectIdentifier::new(subject))
        .set_preferred_username(Some(EndUserUsername::new(did.to_string())));
    if let Some(name) = ens_name {
        let mut m = LocalizedClaim::new();
        m.insert(None, EndUserName::new(name));
        claims = claims.set_name(Some(m));
    }
    claims
}

// -- Token endpoint --------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct TokenForm {
    pub code: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub grant_type: CoreGrantType,
    /// PKCE code verifier (required if code_challenge was sent in /authorize).
    pub code_verifier: Option<String>,
    /// Refresh token (required when grant_type=refresh_token).
    pub refresh_token: Option<String>,
    /// Device code (required when grant_type=device_code).
    pub device_code: Option<String>,
    /// The resource the token is for (RFC 8707). On a code exchange it must be
    /// the resource the code's request named; absent, the code's resource is
    /// issued for.
    pub resource: Option<String>,
}

/// What the HTTP request says about the calling client outside the form: the
/// `Authorization` header, which carries a client secret as `Basic` (with the
/// client id as the user name, RFC 6749 §2.3.1) or, for some clients, as `Bearer`.
#[derive(Default)]
pub struct ClientCredentials {
    /// The user name of an `Authorization: Basic` header: the client id.
    pub basic_client_id: Option<String>,
    /// The secret from the `Authorization` header (the Basic password or the
    /// Bearer token). It wins over `client_secret` in the form.
    pub secret: Option<String>,
}

pub async fn token(
    form: TokenForm,
    credentials: ClientCredentials,
    signing_key: &dyn ProviderSigner,
    config: &crate::config::Config,
    db_client: &DBClientType,
    synapse_client: Option<&SynapseClient>,
) -> Result<SiwxTokenResponse, CustomError> {
    match form.grant_type {
        CoreGrantType::AuthorizationCode => {
            token_authorization_code(form, credentials, signing_key, config, db_client).await
        }
        CoreGrantType::RefreshToken => {
            token_refresh(form, credentials, signing_key, config, db_client).await
        }
        CoreGrantType::DeviceCode => {
            token_device_code(form, signing_key, config, db_client, synapse_client).await
        }
        _ => Err(CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::UnsupportedGrantType,
            error_description: "Supported grant_types: authorization_code, refresh_token, urn:ietf:params:oauth:grant-type:device_code."
                .to_string(),
        })),
    }
}

/// The client a request names, from the form and from an HTTP Basic header.
/// They name the same client or only one of them is present: a request that
/// names two different clients is malformed (RFC 6749 §2.3 allows one
/// authentication method per request).
fn named_client_id(
    form: &TokenForm,
    credentials: &ClientCredentials,
) -> Result<Option<String>, CustomError> {
    match (
        form.client_id.as_deref(),
        credentials.basic_client_id.as_deref(),
    ) {
        (Some(in_form), Some(in_header)) if !constant_time_eq(in_form, in_header) => {
            Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::InvalidRequest,
                error_description:
                    "client_id differs between the request body and the Authorization header."
                        .to_string(),
            }))
        }
        (Some(client_id), _) | (None, Some(client_id)) => Ok(Some(client_id.to_string())),
        (None, None) => Ok(None),
    }
}

// Client authentication at `POST /token`, for the two grants bound to a client:
// the authorization code (`authenticate_code_client`, strict) and the refresh
// token (`authenticate_refresh_client`, which tolerates a registration that has
// expired). Both apply the same three steps through the same helpers, so they
// cannot drift:
//
// 1. The client the request names (`named_client_id`, form or Basic header)
//    must be the client the grant was issued to: `invalid_grant` otherwise. A
//    request that names none is fine here (`check_named_client`).
// 2. A secret the request presents is checked against the registration
//    (`invalid_client`: "Bad secret."), whether the client is confidential or
//    not (`check_client_secret`).
// 3. A request that presents none must come from a public client
//    (`invalid_client`: "Secret required."); which clients are confidential is
//    decided in one place, `client_is_confidential`, which also sets the flag a
//    grant records at issuance for the endpoint that cannot authenticate a
//    client (`POST /_matrix/client/v3/refresh`).

/// Step 1: the client the request names, if any, is the grant's client.
/// `credential` names the grant in the error text.
fn check_named_client(
    bound_client_id: &str,
    named_client_id: Option<&str>,
    credential: &str,
) -> Result<(), CustomError> {
    match named_client_id {
        Some(named) if !bound_client_id.is_empty() && !constant_time_eq(named, bound_client_id) => {
            Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::InvalidGrant,
                error_description: format!("client_id does not match the {credential}."),
            }))
        }
        _ => Ok(()),
    }
}

/// Steps 2 and 3 against the client's registration: a presented secret must
/// match it, and a request without one must come from a public client.
fn check_client_secret(
    client_entry: &ClientEntry,
    presented_secret: Option<&str>,
    config: &crate::config::Config,
) -> Result<(), CustomError> {
    match presented_secret {
        Some(secret) if !client_entry.secret_matches(secret) => {
            Err(CustomError::Unauthorized("Bad secret.".to_string()))
        }
        Some(_) => Ok(()),
        None if client_is_confidential(Some(client_entry), config.require_secret) => {
            Err(CustomError::Unauthorized("Secret required.".to_string()))
        }
        None => Ok(()),
    }
}

/// Authenticate the client of an authorization code: the three steps above,
/// and the registration must exist (a code was issued minutes ago to a
/// registered client, so its absence is a fault: `invalid_client`). Returns
/// the registration.
async fn authenticate_code_client(
    bound_client_id: &str,
    named_client_id: Option<&str>,
    presented_secret: Option<&str>,
    config: &crate::config::Config,
    db_client: &DBClientType,
) -> Result<ClientEntry, CustomError> {
    check_named_client(bound_client_id, named_client_id, "authorization code")?;
    let client_entry = db_client
        .get_client(bound_client_id.to_string())
        .await?
        .ok_or_else(|| CustomError::Unauthorized("Unrecognised client id.".to_string()))?;
    check_client_secret(&client_entry, presented_secret, config)?;
    Ok(client_entry)
}

/// Authenticate the client of a refresh token: the three steps above, except
/// that a registration that is gone is tolerated when the request presents no
/// secret. A refresh token outlives its client's registration (30 days against
/// 90), and refusing every such token would sign out every session older than a
/// registration. Nothing is lost against the status quo: a secret cannot be
/// checked against a registration that is gone, and a request that presents
/// one is still refused (`invalid_client`).
///
/// This runs before the rotation script, as RFC 6749 orders it (client
/// authentication first, §3.2.1 and §6). A consequence, kept on purpose: a
/// superseded refresh token presented with a wrong secret is answered
/// `invalid_client`, not like an unknown token. Telling the two apart needs a
/// real token of the grant and reveals nothing about the token's state.
async fn authenticate_refresh_client(
    bound_client_id: &str,
    named_client_id: Option<&str>,
    presented_secret: Option<&str>,
    config: &crate::config::Config,
    db_client: &DBClientType,
) -> Result<(), CustomError> {
    check_named_client(bound_client_id, named_client_id, "refresh token")?;
    match db_client.get_client(bound_client_id.to_string()).await? {
        Some(client_entry) => check_client_secret(&client_entry, presented_secret, config),
        None if presented_secret.is_none() => Ok(()),
        None => Err(CustomError::Unauthorized(
            "Unrecognised client id.".to_string(),
        )),
    }
}

/// Whether a client must authenticate with a secret: a registered
/// `token_endpoint_auth_method` other than `none`, or none registered while
/// `require_secret`. A client with no registration counts as public. The one
/// rule behind step 3 above and behind the `confidential` flag a grant records
/// at issuance, so `POST /_matrix/client/v3/refresh`, which cannot
/// authenticate a client, refuses exactly the grants whose client
/// `POST /token` would ask for a secret.
pub(crate) fn client_is_confidential(client: Option<&ClientEntry>, require_secret: bool) -> bool {
    match client.map(|c| c.metadata.token_endpoint_auth_method()) {
        None => false,
        Some(Some(CoreClientAuthMethod::None)) => false,
        Some(Some(_)) => true,
        Some(None) => require_secret,
    }
}

async fn token_refresh(
    form: TokenForm,
    credentials: ClientCredentials,
    signing_key: &dyn ProviderSigner,
    config: &crate::config::Config,
    db_client: &DBClientType,
) -> Result<SiwxTokenResponse, CustomError> {
    let named_client = named_client_id(&form, &credentials)?;
    let presented_secret = credentials.secret.or(form.client_secret);
    let rt = form.refresh_token.ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidRequest,
            error_description: "refresh_token parameter is required.".to_string(),
        })
    })?;

    // What the token names: the grant its handle names (or that a legacy token
    // was lifted into), or a legacy refresh token (`token/{raw}`, written
    // before the grant record) not lifted yet. An access or admin token,
    // garbage, and a token of a grant that is gone are all answered exactly
    // like an unknown token.
    let (bound_client, legacy, peeked_grant) = match db_client.peek_refresh_token(&rt).await? {
        RefreshPeek::Grant(grant) => (grant.client_id.clone(), None, Some(grant)),
        RefreshPeek::Legacy(legacy) => (legacy.meta.client_id.clone(), Some(legacy), None),
        RefreshPeek::Unknown => return Err(unknown_refresh_token()),
    };

    // A refresh token belongs to the client it was issued to (I7): before the
    // rotation script runs, the request must be that client, and a
    // confidential client must authenticate. `POST /_matrix/client/v3/refresh`
    // carries no client identity, so it refuses a confidential client's grant
    // instead (`compat::refresh`).
    authenticate_refresh_client(
        &bound_client,
        named_client.as_deref(),
        presented_secret.as_deref(),
        config,
        db_client,
    )
    .await?;

    // S5: a guest's refresh is refused at its deadline, while its record is `reaping`,
    // when the kill switch is on, and for a device the record does not list. A Redis
    // read error is a 503 for the client to retry: the guard never passes on an error.
    if let Some(grant) = &peeked_grant {
        match crate::guest::handoff::guest_refresh_allowed(
            config.guest_client_id.as_deref(),
            db_client,
            grant,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return Err(guest_session_ended()),
            Err(e) => {
                warn!(error = %e, "guest refresh guard: record read failed");
                return Err(CustomError::ServiceUnavailable(
                    "The session store is unavailable; retry.".to_string(),
                ));
            }
        }
    }

    // RFC 8707: the settings as they are now decide whether a resource's grant goes
    // on, and BEFORE the rotation, so a refusal leaves the refresh token as it is and
    // a mistake in the settings ends no connection for good. Not `invalid_grant`.
    let mut names_account = false;
    if let Some(grant) = &peeked_grant {
        if let Some(uri) = grant.resource.as_deref() {
            let resources = configured_resources(config)?;
            let Some(receiver) = resources.find(uri) else {
                return Err(resource_not_issuable());
            };
            if !receiver.allows(&grant.client_id) {
                return Err(CustomError::BadRequestToken(TokenError {
                    error: CoreErrorResponseType::UnauthorizedClient,
                    error_description: APP_NOT_ALLOWED_MSG.to_string(),
                }));
            }
            names_account = receiver.existing_only;
        }
    }

    // The one rotation script (I3) decides everything else atomically: rotate,
    // replay the unused successor of a lost response (I4), or refuse. The
    // script checks the named client again; it can only agree here. A legacy
    // refresh token is lifted into a grant instead (design 5.8): answered with
    // a pair in the current format, so no user signs in again; its grant
    // records the client's confidentiality by the rule every issuance uses.
    let request = RotateRequest {
        presented: &rt,
        client_id: named_client.as_deref(),
        refuse_confidential: false,
    };
    let outcome = match &legacy {
        Some(legacy) => {
            let client = db_client.get_client(legacy.meta.client_id.clone()).await?;
            let confidential = client_is_confidential(client.as_ref(), config.require_secret);
            db_client
                .lift_legacy_refresh_token(&request, legacy, confidential)
                .await?
        }
        None => db_client.rotate_refresh_token(&request).await?,
    };
    let (pair, expires_in, at) = match outcome {
        RotateOutcome::Rotated(pair) | RotateOutcome::Replayed(pair) => {
            let expires_in = pair.expires_in(ACCESS_TOKEN_TTL);
            (pair.pair, expires_in, pair.at)
        }
        // Reuse (I5, phase A): recorded, and answered like an unknown token.
        RotateOutcome::Reuse(event) => {
            event.emit();
            return Err(unknown_refresh_token());
        }
        RotateOutcome::Invalid(InvalidReason::Revoked) => {
            return Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::InvalidGrant,
                error_description: "Session has been revoked.".to_string(),
            }));
        }
        RotateOutcome::Invalid(_) | RotateOutcome::ConfidentialClient => {
            return Err(unknown_refresh_token());
        }
        // The same answer `check_named_client` gives a request that names
        // another client.
        RotateOutcome::ClientMismatch => {
            return Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::InvalidGrant,
                error_description: "client_id does not match the refresh token.".to_string(),
            }));
        }
    };

    // A grant for a resource (RFC 8707) is answered with a fresh RFC 9068 JWT for
    // it, over the instants the store decided; the opaque token the script wrote
    // stays the grant's entry and is never handed out. A replayed pair gets a
    // token of its own (a new `jti`), good for the same remaining lifetime. A
    // signature that cannot be had is the retryable refusal every signing gives:
    // the rotation stands, and the replay grace answers the retry.
    let access_token = match peeked_grant
        .as_ref()
        .and_then(|grant| grant.resource.as_deref().map(|uri| (grant, uri)))
    {
        Some((grant, uri)) => {
            let account = names_account
                .then(|| mxid_claim(config, &grant.username))
                .flatten();
            let claims = AccessTokenClaims {
                issuer: config.base_url.as_str(),
                subject: &grant.did,
                resource: uri,
                client_id: &grant.client_id,
                scope: &grant.scope,
                iat: at,
                exp: pair.access_exp,
                matrix_account: account.as_deref(),
            };
            access_token::mint(signing_key, &claims)
                .await
                .map_err(signing_failed(Purpose::AccessToken))?
        }
        None => pair.access_token,
    };
    let mut response = SiwxTokenResponse::new(
        AccessToken::new(access_token),
        CoreTokenType::Bearer,
        SiwxIdTokenFields::new(None, EmptyExtraTokenFields {}),
    );
    response.set_expires_in(Some(&time::Duration::from_secs(expires_in)));
    response.set_refresh_token(Some(RefreshToken::new(pair.refresh_token)));
    // An accepted rotation or replay is a use of the client the grant belongs to.
    touch_client_after_use(db_client, &bound_client).await;
    Ok(response)
}

/// 400 `invalid_grant` for a guest whose session is over (S5): the portal signs out and
/// goes to `/guest/ended`.
fn guest_session_ended() -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::InvalidGrant,
        error_description: "The guest session has ended.".to_string(),
    })
}

/// The answer to a refresh token that is unknown, expired, of another kind, or
/// reused: one answer, so a refusal reveals nothing about which it was.
fn unknown_refresh_token() -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::InvalidGrant,
        error_description: "Unknown or expired refresh token.".to_string(),
    })
}

fn device_code_error(error: &str, description: &str) -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::Extension(error.to_string()),
        error_description: description.to_string(),
    })
}

async fn token_device_code(
    form: TokenForm,
    signing_key: &dyn ProviderSigner,
    config: &crate::config::Config,
    db_client: &DBClientType,
    synapse_client: Option<&SynapseClient>,
) -> Result<SiwxTokenResponse, CustomError> {
    if !delegated_auth_enabled(config) {
        return Err(device_grant_unsupported());
    }

    let dc = form.device_code.ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidRequest,
            error_description: "device_code parameter is required.".to_string(),
        })
    })?;
    let client_id = form.client_id.ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidRequest,
            error_description: "client_id parameter is required.".to_string(),
        })
    })?;

    let (device_ref, mut entry) = db_client
        .get_device_code(&dc)
        .await?
        .ok_or_else(|| device_code_error("expired_token", "Device code expired or not found."))?;

    if entry.client_id != client_id {
        return Err(CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidGrant,
            error_description: "client_id mismatch.".to_string(),
        }));
    }

    // This grant mints a Matrix session, so a generic-class client never redeems one, not
    // even a code issued before the client changed class. Read before anything is recorded
    // or claimed, so a refusal leaves the code as it was, and read with `?`, so a store
    // fault is a fault and never a client served without its class. A client that is gone
    // (an expired dynamic registration) was never generic and is still served, named after
    // its id.
    let client = db_client.get_client(client_id.clone()).await?;
    if let Some(client) = &client {
        refuse_device_grant_for(client)?;
    }

    // Rate limiting: reject if polling faster than the interval.
    let now_ts = Utc::now().timestamp();
    if let Some(last) = entry.last_poll {
        if now_ts - last < DEVICE_CODE_INTERVAL as i64 {
            entry.last_poll = Some(now_ts);
            let _ = db_client.update_device_code(&device_ref, &entry).await;
            return Err(device_code_error(
                "slow_down",
                "Polling too fast. Increase interval.",
            ));
        }
    }
    entry.last_poll = Some(now_ts);
    // A code that expired since it was read is answered as expired, never from the
    // copy read before. A failed write only loses the poll's rate-limit bookkeeping.
    if let Ok(false) = db_client.update_device_code(&device_ref, &entry).await {
        return Err(device_code_error(
            "expired_token",
            "Device code expired or not found.",
        ));
    }

    match entry.status {
        DeviceCodeStatus::Pending => Err(device_code_error(
            "authorization_pending",
            "User has not yet approved.",
        )),
        DeviceCodeStatus::Denied => {
            let _ = db_client.delete_device_code(&device_ref).await;
            let _ = db_client.delete_user_code_mapping(&entry).await;
            Err(device_code_error(
                "access_denied",
                "User denied the request.",
            ))
        }
        DeviceCodeStatus::Approved => {
            let did = entry
                .did
                .as_ref()
                .ok_or_else(|| device_code_error("server_error", "Approved but no DID."))?
                .clone();

            // The device-id checks only read, so they run before the code is claimed: a
            // refusal or a failed check (a Redis error) leaves the code unconsumed.
            let proposed_device_id = scope_device_id(&entry.scope).map_err(|InvalidDeviceId| {
                device_code_error("invalid_scope", INVALID_DEVICE_ID_MSG)
            })?;
            // GP-CLM-26, as in `sign_in`: a claimed guest's pre-claim device ids stay
            // refused. The check sits before any Synapse call. A Redis error fails closed
            // (no session is provisioned).
            if let Some(ref proposed) = proposed_device_id {
                match db_client.device_is_pre_claim_for_did(&did, proposed).await {
                    Ok(false) => {}
                    Ok(true) => {
                        warn!(did = %did, "device_code grant: refused a pre-claim device id (GP-CLM-26)");
                        return Err(device_code_error(
                            "invalid_scope",
                            PRE_CLAIM_DEVICE_REFUSED_MSG,
                        ));
                    }
                    Err(e) => {
                        warn!(error = %e, "device_code grant: pre-claim device check failed");
                        return Err(device_code_error(
                            "server_error",
                            "The device could not be checked. Try again.",
                        ));
                    }
                }
            }
            // SS4 flag 2 (8.1): a deleted device id is refused as at `sign_in`, as the
            // token endpoint's `invalid_scope`, and the code is denied, so the verification
            // page no longer reads approved and the next poll gets `access_denied`, never a
            // token. Only reads before this point, so a failed check consumes nothing.
            if let (true, Some(proposed)) = (
                config.refuse_deleted_device_ids,
                proposed_device_id.as_deref(),
            ) {
                match device_id_was_deleted(db_client, &did, proposed).await {
                    Ok(false) => {}
                    Ok(true) => {
                        warn!(
                            security_event = "deleted_device_refused",
                            channel = "device_code",
                            client_id = %client_id,
                            device_fp = %siwx_oidc::redact::fingerprint(proposed),
                            "device_code grant: refused a deleted device id"
                        );
                        entry.status = DeviceCodeStatus::Denied;
                        if let Err(e) = db_client.update_device_code(&device_ref, &entry).await {
                            // The code stays approved, and every later poll is refused
                            // here again while the marker lives: still never a token.
                            warn!(error = %e, "device_code grant: could not deny the refused code");
                        }
                        return Err(device_code_error(
                            "invalid_scope",
                            DELETED_DEVICE_REFUSED_MSG,
                        ));
                    }
                    Err(e) => {
                        warn!(error = %e, "device_code grant: deleted device check failed");
                        return Err(device_code_error(
                            "server_error",
                            "The device could not be checked. Try again.",
                        ));
                    }
                }
            }
            // Atomically claim this approved device_code BEFORE issuing any token
            // (S3-1 / H9). Without this, two concurrent polls both pass the
            // `status == Approved` check and each mint a token pair (+ a phantom
            // device). The SETNX-style claim ensures exactly one poll issues
            // tokens; concurrent losers fall back to authorization_pending (the
            // winner deletes the device_code at the end, so a subsequent poll then
            // gets expired_token — same as a normal completed flow).
            if !db_client.try_claim_device_code(&dc).await? {
                debug!(device_code_fp = %siwx_oidc::redact::fingerprint(&dc), "device_code already claimed by a concurrent poll");
                return Err(device_code_error(
                    "authorization_pending",
                    "Device code is being processed.",
                ));
            }
            debug!(
                scope = %entry.scope,
                extracted_device_id = ?proposed_device_id,
                "device_code grant: scope extraction"
            );

            match proposed_device_id {
                Some(ref proposed) => {
                    info!(proposed_device_id = %proposed, "using client-proposed device_id from scope")
                }
                None => warn!(
                    scope = %entry.scope,
                    "no device_id found in scope, generating one"
                ),
            }

            let modern_lp = siwx_oidc::mxid::localpart_for(&did);
            match db_client.begin_member_provision_guard(&modern_lp).await {
                Ok(true) => {}
                Ok(false) => {
                    warn!(
                        did = %did,
                        "device_code grant: provisioning blocked by active link-guest provisioning lock"
                    );
                    if let Err(e) = db_client.release_device_code_claim(&dc).await {
                        warn!(error = %e, "device_code grant: could not release the claim");
                    }
                    return Err(CustomError::ServiceUnavailable(
                        MEMBER_PROVISION_GUARD_CONTENDED_MSG.to_string(),
                    ));
                }
                Err(e) => {
                    warn!(
                        did = %did,
                        error = %e,
                        "device_code grant: failed to acquire member provisioning guard"
                    );
                    if let Err(re) = db_client.release_device_code_claim(&dc).await {
                        warn!(error = %re, "device_code grant: could not release the claim");
                    }
                    return Err(CustomError::ServiceUnavailable(
                        MEMBER_PROVISION_GUARD_UNAVAILABLE_MSG.to_string(),
                    ));
                }
            }

            let guarded_provision = async {
                // Resolve ONCE (grandfathering decision) and reuse it for both
                // provisioning and TokenMetadata.username, exactly like sign_in.
                // Best-effort: a Synapse hiccup degrades to the legacy localpart
                // (never modern — see resolve_identity_or_legacy's fail-safe
                // direction), matching the pre-existing degraded-provisioning path.
                let resolved =
                    crate::localpart::resolve_identity_or_legacy(&did, synapse_client).await;
                // A code that names its account (`login_hint`) is redeemed only for that
                // account. The approval checked it with the fallible resolver; this one
                // degrades to the legacy localpart on a fault, which for an account on the
                // modern localpart names another account. A mismatch issues nothing: on a
                // degraded answer the claim is released and a later poll tries again,
                // otherwise the code is refused and deleted.
                if crate::device_auth::names_another_account(
                    entry.expected_mxid.as_deref(),
                    &resolved.localpart,
                ) {
                    if let Err(e) = db_client.release_device_code_claim(&dc).await {
                        warn!(error = %e, "device_code grant: could not release the claim");
                    }
                    if resolved.degraded {
                        return Err(device_code_error(
                            "temporarily_unavailable",
                            DEVICE_PROVISIONING_UNAVAILABLE_MSG,
                        ));
                    }
                    warn!(did = %did, "device_code grant: the approving identity is not the account the request names");
                    let _ = db_client.delete_device_code(&device_ref).await;
                    let _ = db_client.delete_user_code_mapping(&entry).await;
                    return Err(device_code_error(
                        "access_denied",
                        "The request was approved by an account other than the one it names.",
                    ));
                }
                // Same DID publication as the wallet/passkey login path: the QR
                // flow provisions a real session for a real identity, so it must
                // publish (and re-assert) the same attested field. Both call sites
                // route through `provision_synapse_device_with`, which publishes through
                // `provision_synapse_account`, so there is no other place this could
                // be forgotten.
                let publication = DidPublication {
                    key: signing_key,
                    issuer: config.base_url.as_str(),
                };
                // Named after the client that started the grant, like sign_in.
                let device_name = device_display_name(&client_id, client.as_ref());
                // The client's proposal goes in as is, so provisioning mints the id
                // when there is none and can tell a minted id (new, so it is named)
                // from a client-supplied one (maybe renamed by the user, so named
                // only when confirmed new). Without a Synapse client nothing is
                // provisioned and the id is minted here, for the token scope alone.
                // SS4 flag 2 (8.27): no grant without a Synapse device, as at `sign_in`. A failed
                // upsert answers `temporarily_unavailable` before the cross-signing reset window
                // is armed and issues nothing; the claim is released, so the still-approved code
                // is redeemed by a later poll once the homeserver is back (the code expires as
                // usual otherwise). Flag 2 off keeps today's warning.
                let provision_result = provision_synapse_device_with(
                    &did,
                    &resolved,
                    synapse_client,
                    &device_name,
                    proposed_device_id.as_deref(),
                    config.matrix_server_name.as_deref(),
                    Some(&publication),
                    config.refuse_deleted_device_ids,
                )
                .await;
                Ok((resolved, provision_result))
            }
            .await;

            if let Err(e) = db_client.end_member_provision_guard(&modern_lp).await {
                warn!(
                    did = %did,
                    error = %e,
                    "device_code grant: failed to release member provisioning guard (expires on its own)"
                );
            }

            let (resolved, provision_result) = guarded_provision?;
            let (dev_id, created_device) = match provision_result {
                Ok(Some(device)) => (device.id, device.created),
                Ok(None) => (resolve_device_id(proposed_device_id.as_deref()), false),
                Err(()) => {
                    if let Err(e) = db_client.release_device_code_claim(&dc).await {
                        // The claim then lapses with the code: later polls read
                        // `authorization_pending`, then `expired_token`. Never a token.
                        warn!(error = %e, "device_code grant: could not release the claim");
                    }
                    return Err(device_code_error(
                        "temporarily_unavailable",
                        DEVICE_PROVISIONING_UNAVAILABLE_MSG,
                    ));
                }
            };

            let now = Utc::now();
            let username = resolved.localpart;
            let scope = format!(
                "openid urn:matrix:client:api:* urn:matrix:client:device:{}",
                dev_id
            );

            // The device grant is a Matrix session by construction, and a generic-class
            // client was refused above.
            let claims = resolve_claims(config, &did, ClientClass::Matrix).await;
            let display_name = claims
                .name()
                .and_then(|n| n.get(None))
                .map(|n| n.to_string())
                .unwrap_or_else(|| did.clone());

            // One Matrix-device grant per approved device code (I2).
            let grant_username = username.clone();
            let issued = db_client
                .issue_grant(&NewGrant {
                    kind: GrantKind::MatrixDevice,
                    username,
                    did: did.clone(),
                    client_id: client_id.clone(),
                    confidential_client: client_is_confidential(
                        client.as_ref(),
                        config.require_secret,
                    ),
                    device_id: dev_id.clone(),
                    scope: scope.clone(),
                    name: display_name,
                    // The approval, recorded from Redis `TIME`; an entry an
                    // older build approved counts from this poll.
                    auth_ms: entry.auth_ms,
                    access_ttl: ACCESS_TOKEN_TTL,
                    refresh_inactivity_secs: Some(REFRESH_TOKEN_TTL),
                    absolute_deadline: None,
                    resource: None,
                })
                .await
                .map_err(|e| {
                    if e.is::<siwx_oidc::db::grant::IssueRevoked>() {
                        // As in the code exchange: approved before its user, client or
                        // device was revoked. A refusal for good, never the retryable 503.
                        CustomError::BadRequestToken(TokenError {
                            error: CoreErrorResponseType::InvalidGrant,
                            error_description: "The approval has been revoked.".to_string(),
                        })
                    } else {
                        CustomError::from(e)
                    }
                })?;
            touch_client_after_use(db_client, &client_id).await;
            let access_token = issued.access_token.clone();

            let core_id_token = SiwxIdTokenClaims::new(
                IssuerUrl::from_url(config.base_url.clone()),
                vec![Audience::new(client_id)],
                now + Duration::seconds(config.id_token_ttl_secs as i64),
                now,
                claims,
                SidClaims {
                    sid: issued.sid.clone(),
                    guest: None,
                },
            );

            let id_token_access = AccessToken::new(access_token.clone());
            let signed = sign_jwt(signing_key, Purpose::IdToken, |key| {
                SiwxIdToken::new(
                    core_id_token,
                    key,
                    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
                    Some(&id_token_access),
                    None,
                )
            })
            .await;
            let id_token = match signed {
                Ok(id_token) => id_token,
                Err(e) => {
                    // Nothing is answered, so nothing stays behind that nobody
                    // holds: the grant goes, a device this poll created goes,
                    // and the claim is released last, so the still-approved code
                    // (not deleted) is redeemed by the poll the 503 invites.
                    discard_unanswered_grant(db_client, &issued, &grant_username, &dev_id).await;
                    if let (true, Some(synapse)) = (created_device, synapse_client) {
                        let server_name = config.matrix_server_name.as_deref().unwrap_or_default();
                        if let Err(e) = synapse
                            .delete_device(&grant_username, &dev_id, server_name)
                            .await
                        {
                            warn!(
                                device_fp = %siwx_oidc::redact::fingerprint(&dev_id),
                                error = %e,
                                "device_code grant: could not delete the device of an unanswered poll"
                            );
                        }
                    }
                    if let Err(e) = db_client.release_device_code_claim(&dc).await {
                        warn!(error = %e, "device_code grant: could not release the claim");
                    }
                    return Err(signing_failed(Purpose::IdToken)(e));
                }
            };
            let refresh_token = issued.refresh_token.ok_or_else(|| {
                anyhow!("device_code grant: issue_grant returned no refresh token")
            })?;

            // Cleanup
            let _ = db_client.delete_device_code(&device_ref).await;
            let _ = db_client.delete_user_code_mapping(&entry).await;

            info!(did = %did, device_id = %dev_id, "device_code grant: tokens issued");

            let mut response = SiwxTokenResponse::new(
                AccessToken::new(access_token),
                CoreTokenType::Bearer,
                SiwxIdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
            );
            response.set_expires_in(Some(&time::Duration::from_secs(ACCESS_TOKEN_TTL)));
            response.set_refresh_token(Some(RefreshToken::new(refresh_token)));
            response.set_scopes(Some(
                scope
                    .split_whitespace()
                    .map(|s| Scope::new(s.to_string()))
                    .collect(),
            ));
            Ok(response)
        }
    }
}

/// The scopes generic mode can grant, in the order they are issued.
const GENERIC_GRANTABLE_SCOPES: [&str; 3] = ["openid", "profile", "offline_access"];

/// What a code exchange issues, when the grant is not a Matrix session, for the
/// scope the authorization request asked for: [`generic_grant`] in generic mode,
/// [`class_grant`] for a generic-class client.
#[derive(Debug, PartialEq, Eq)]
struct GenericGrant {
    /// The scope recorded on the tokens: the requested scopes among
    /// [`GENERIC_GRANTABLE_SCOPES`] that the registration allows, in that order.
    scope: String,
    /// Whether a refresh token is issued.
    refresh_token: bool,
    /// Whether the token response must name the scope, because it differs from
    /// the request (RFC 6749 §5.1).
    report_scope: bool,
}

/// The grant for a generic-mode (no MAS shared secret) code exchange (I10):
/// least privilege for a relying party that is not a Matrix client.
///
/// - The scope granted is what was requested, limited to `openid`, `profile`
///   and `offline_access`. Matrix scopes mean nothing here and are not granted.
///   If nothing grantable was requested the grant is `openid`: the exchange
///   issues an ID token regardless, so that is what is being granted
///   (provisional).
/// - `offline_access`, and with it a refresh token, is granted only when the
///   client's registration allows the refresh grant. A registration that lists
///   no `grant_types` is not a restriction (provisional): refusing it would
///   withhold refresh tokens from clients that registered before this rule
///   existed and never listed any.
/// - `requested == None` is a code written by a build from before the scope
///   travelled with it. Such a code lives 300 s, and for that window it is
///   exchanged as it always was: `openid profile` and a refresh token.
fn generic_grant(requested: Option<&str>, registration: &ClientEntry) -> GenericGrant {
    let Some(requested) = requested else {
        return GenericGrant {
            scope: "openid profile".to_string(),
            refresh_token: true,
            report_scope: false,
        };
    };
    let asked: Vec<&str> = requested.split_whitespace().collect();
    let may_refresh = client_policy::registration_may_refresh(&registration.metadata);
    let granted: Vec<&str> = GENERIC_GRANTABLE_SCOPES
        .iter()
        .copied()
        .filter(|scope| asked.contains(scope))
        .filter(|scope| *scope != "offline_access" || may_refresh)
        .collect();
    let scope = if granted.is_empty() {
        "openid".to_string()
    } else {
        granted.join(" ")
    };
    GenericGrant::recording(scope, requested)
}

/// The grant for a generic-class client's code exchange in delegated-auth mode: what
/// [`client_policy::grant_for`] allows for the scope the request bound, under the same
/// refresh rule as [`generic_grant`] (I10): `offline_access`, and with it a refresh token,
/// only when the client's registration allows the refresh grant. `None` when the request
/// grants no `openid`.
fn class_grant(requested: &str, client: &ClientEntry) -> Option<GenericGrant> {
    let granted = client_policy::grant_for(client, requested)?;
    let may_refresh = client_policy::registration_may_refresh(&client.metadata);
    let scope = granted
        .split(' ')
        .filter(|scope| may_refresh || *scope != "offline_access")
        .collect::<Vec<_>>()
        .join(" ");
    Some(GenericGrant::recording(scope, requested))
}

impl GenericGrant {
    /// The grant that records `scope` for a request that asked for `requested`. The one
    /// place the two rules that follow from a granted scope are written: a refresh token
    /// goes with `offline_access` and with nothing else (I10), and the response names the
    /// scope when it is not the set that was asked for.
    fn recording(scope: String, requested: &str) -> Self {
        let refresh_token = client_policy::has_scope(&scope, "offline_access");
        let report_scope = {
            let mut requested_set: Vec<&str> = requested.split_whitespace().collect();
            requested_set.sort_unstable();
            requested_set.dedup();
            let mut granted_set: Vec<&str> = scope.split(' ').collect();
            granted_set.sort_unstable();
            requested_set != granted_set
        };
        GenericGrant {
            scope,
            refresh_token,
            report_scope,
        }
    }
}

/// What a code exchange issues: the kind of grant and what goes with it.
#[derive(Debug, PartialEq, Eq)]
struct Issuance {
    kind: GrantKind,
    /// The Matrix device the grant belongs to; empty for a grant with none.
    device_id: String,
    /// The scope recorded on the grant and its tokens.
    scope: String,
    /// Whether a refresh token is issued.
    refresh_token: bool,
    /// Whether the token response must name the scope, because it differs from the
    /// request (RFC 6749 §5.1).
    report_scope: bool,
    /// The resource the grant is for (RFC 8707): its access tokens are JWTs with this
    /// `aud`, and no ID token goes with them. `None` for every other grant.
    resource: Option<String>,
}

impl Issuance {
    /// An `oidc` grant for `device_id` (empty: none) with the scope decisions of `grant`.
    fn oidc(device_id: String, grant: GenericGrant) -> Self {
        Issuance {
            kind: GrantKind::Oidc,
            device_id,
            scope: grant.scope,
            refresh_token: grant.refresh_token,
            report_scope: grant.report_scope,
            resource: None,
        }
    }
}

/// The refusal of a code exchange for a resource the provider no longer issues tokens
/// for, or whose request would now be granted none of its scopes.
fn resource_not_issuable() -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::Extension(INVALID_TARGET.to_string()),
        error_description: UNKNOWN_RESOURCE_MSG.to_string(),
    })
}

/// The refusal for every code the exchange will not honour for the client that presents it.
fn code_not_issued_for_client() -> CustomError {
    CustomError::BadRequestToken(TokenError {
        error: CoreErrorResponseType::InvalidGrant,
        error_description: "This code was not issued for this client.".to_string(),
    })
}

/// What a code exchange issues, decided by the deployment mode, the class of the client
/// the code was issued to (the sign-in branch it took) and the class of the client
/// presenting it now. One table, no fall-through:
///
/// | delegated auth | issued to | client now | issues |
/// |---|---|---|---|
/// | yes | Matrix  | Matrix  | a `matrix_device` grant: the Matrix scope for the device `sign_in` provisioned, and always a refresh token, because Synapse and the Matrix clients depend on exactly that |
/// | yes | generic | generic | an `oidc` grant with no device: what [`client_policy::grant_for`] allows for the bound scope, and a refresh token only for a granted `offline_access` (I10) |
/// | no  | Matrix  | Matrix  | an `oidc` grant as [`generic_grant`] decides (I10) |
/// | no  | generic | generic | refused: start-up refuses such a client, which has no Synapse to supply its localpart; this is the same refusal for an entry that did not come through start-up |
/// | any | one class | the other | refused: the client changed class after `sign_in` ran, and a grant must never come from the other branch (a Matrix session for a mail client, or a deviceless grant for a Matrix one) |
///
/// A code written before the class was recorded came from the only sign-in branch there
/// was, the Matrix one.
fn exchange_issuance(
    delegated_auth: bool,
    client: &ClientEntry,
    code: &CodeEntry,
) -> Result<Issuance, CustomError> {
    let issued_to = code.client_class.unwrap_or(ClientClass::Matrix);
    match (delegated_auth, issued_to, client.class) {
        (true, ClientClass::Matrix, ClientClass::Matrix) => {
            let device_id = code.device_id.clone().unwrap_or_default();
            Ok(Issuance {
                kind: GrantKind::MatrixDevice,
                scope: format!(
                    "openid urn:matrix:client:api:* urn:matrix:client:device:{device_id}"
                ),
                device_id,
                refresh_token: true,
                report_scope: false,
                resource: None,
            })
        }
        (false, ClientClass::Matrix, ClientClass::Matrix) => Ok(Issuance::oidc(
            code.device_id.clone().unwrap_or_default(),
            generic_grant(code.scope.as_deref(), client),
        )),
        (true, ClientClass::Generic, ClientClass::Generic) => {
            let grant = class_grant(code.scope.as_deref().unwrap_or(""), client)
                .ok_or_else(code_not_issued_for_client)?;
            Ok(Issuance::oidc(String::new(), grant))
        }
        (false, ClientClass::Generic, ClientClass::Generic)
        | (_, ClientClass::Matrix, ClientClass::Generic)
        | (_, ClientClass::Generic, ClientClass::Matrix) => Err(code_not_issued_for_client()),
    }
}

/// [`exchange_issuance`], with the row for a code bound to a resource (RFC 8707) in
/// front of the table: an `oidc` grant with no device for that resource, with the
/// scopes [`resource::Registry::grant`] decides from the bound scope and the client's
/// registration, whatever the deployment mode and the client's class (which must still
/// be the class the code was issued to). A resource the configuration no longer names,
/// or a request that would now be granted none of its scopes, is `invalid_target`.
fn exchange_issuance_bound(
    delegated_auth: bool,
    client: &ClientEntry,
    code: &CodeEntry,
    resources: &resource::Registry,
) -> Result<Issuance, CustomError> {
    let Some(uri) = code.resource.as_deref() else {
        return exchange_issuance(delegated_auth, client, code);
    };
    if code.client_class.unwrap_or(ClientClass::Matrix) != client.class {
        return Err(code_not_issued_for_client());
    }
    // The resource's `apps` as the settings are now, not as they were at the sign-in.
    if resources
        .find(uri)
        .is_some_and(|r| !r.allows(&code.client_id))
    {
        return Err(resource_not_issuable());
    }
    let may_refresh = client_policy::registration_may_refresh(&client.metadata);
    let grant = resources
        .grant(uri, code.scope.as_deref().unwrap_or(""), may_refresh)
        .ok_or_else(resource_not_issuable)?;
    Ok(Issuance {
        kind: GrantKind::Oidc,
        device_id: String::new(),
        scope: grant.scope,
        refresh_token: grant.refresh_token,
        report_scope: grant.report_scope,
        resource: Some(uri.to_string()),
    })
}

async fn token_authorization_code(
    form: TokenForm,
    credentials: ClientCredentials,
    signing_key: &dyn ProviderSigner,
    config: &crate::config::Config,
    db_client: &DBClientType,
) -> Result<SiwxTokenResponse, CustomError> {
    // A malformed request is refused before the code is touched.
    let named_client = named_client_id(&form, &credentials)?;
    let presented_secret = credentials.secret.or(form.client_secret);
    let code = form.code.ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidRequest,
            error_description: "code parameter is required.".to_string(),
        })
    })?;

    let unknown_code = || {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidGrant,
            error_description: "Unknown or already-exchanged code.".to_string(),
        })
    };

    // Every check below runs against the code's entry while the code stays in
    // the store, and the code is consumed only once they all passed. A request
    // that fails one (a wrong client, secret or verifier) must not spend the
    // code: whoever learns a code without its client's credentials could
    // otherwise deny that client its sign-in.
    let code_entry = db_client.peek_code(&code).await?.ok_or_else(unknown_code)?;

    // Bind the code to the client it was issued to, and authenticate that
    // client, through the helpers the refresh grant uses too. A correct client
    // presents the same `client_id` at /authorize and /token; a code carries its
    // client_id (always set by `sign_in`), and the rest of the function runs
    // against the code's client, never the request's. This stops a leaked
    // confidential client's code from being redeemed by a different (public)
    // client.
    let client_id = if !code_entry.client_id.is_empty() {
        code_entry.client_id.clone()
    } else {
        named_client.clone().unwrap_or_default()
    };
    let client_entry = authenticate_code_client(
        &client_id,
        named_client.as_deref(),
        presented_secret.as_deref(),
        config,
        db_client,
    )
    .await?;

    // PKCE: every code carries the challenge `/authorize` bound to its session,
    // and the verifier must match it. A code without a challenge (only an older
    // build wrote those) is refused.
    let challenge = code_entry.code_challenge.as_ref().ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidGrant,
            error_description:
                "This authorization code carries no PKCE challenge; restart the sign-in."
                    .to_string(),
        })
    })?;
    let verifier = form.code_verifier.as_ref().ok_or_else(|| {
        CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidGrant,
            error_description: "code_verifier required (PKCE).".to_string(),
        })
    })?;
    let method = code_entry
        .code_challenge_method
        .as_deref()
        .unwrap_or("S256");
    // C2 Step 4b: reject the `plain` PKCE method. Discovery advertises S256
    // only (`code_challenge_methods_supported = ["S256"]`); no compliant
    // client sends `plain`, and the downgrade weakens the PKCE binding.
    let computed = match method {
        "S256" => {
            use sha2::{Digest, Sha256};
            let hash = Sha256::digest(verifier.as_bytes());
            URL_SAFE_NO_PAD.encode(hash)
        }
        _ => {
            return Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::InvalidGrant,
                error_description: "Unsupported code_challenge_method (only S256 is allowed)."
                    .to_string(),
            }));
        }
    };
    if !constant_time_eq(&computed, challenge) {
        return Err(CustomError::BadRequestToken(TokenError {
            error: CoreErrorResponseType::InvalidGrant,
            error_description: "code_verifier mismatch.".to_string(),
        }));
    }

    // RFC 8707 section 2.2: a token request that names a resource names the one
    // the code's request named; naming another, or one for a code that named
    // none, is `invalid_target`. Absent, the code's resource is issued for.
    if let Some(asked) = form.resource.as_deref() {
        if code_entry.resource.as_deref() != Some(asked) {
            return Err(CustomError::BadRequestToken(TokenError {
                error: CoreErrorResponseType::Extension(INVALID_TARGET.to_string()),
                error_description: "This code was not issued for that resource.".to_string(),
            }));
        }
    }
    let resources = resource::Registry::parse(&config.resources)
        .map_err(|e| anyhow!("the configured resources do not parse: {e}"))?;
    // Decided before any claim is looked up, so a refusal costs no ENS call.
    let issuance = exchange_issuance_bound(
        delegated_auth_enabled(config),
        &client_entry,
        &code_entry,
        &resources,
    )?;

    // Every check passed: consume the code. This atomic read-and-delete stays
    // the one step that decides who redeems it, so of concurrent requests that
    // all passed the checks exactly one gets the entry and the others are
    // refused like a replay. The entry is the one the checks read: only
    // `sign_in` writes a code's entry, and `restore_code` puts back that same
    // entry.
    let consumed = db_client
        .try_consume_code(code.clone())
        .await?
        .ok_or_else(unknown_code)?;

    let now = Utc::now();
    // This request is DIFFERENT from the sign_in that provisioned the account,
    // so the resolved localpart travels via `CodeEntry.localpart` (set at
    // sign_in) rather than being recomputed here. `None` means the entry was
    // written by a pre-migration build with no such field — every account
    // that predates this field is, by definition, a legacy account, so
    // `legacy_localpart` is the correct (not merely best-effort) fallback.
    let username = code_entry
        .localpart
        .clone()
        .unwrap_or_else(|| crate::localpart::legacy_localpart(&code_entry.did));
    let claims = resolve_claims(config, &code_entry.did, client_entry.class).await;
    let guest = guest_claim(config, db_client, &client_id, &username).await?;
    // S5: a guest's grant ends at its deadline (`absolute_exp`), so no refresh outlives
    // the record even with the reaper stopped. Only the guest client's grants.
    let absolute_deadline = if config.guest_client_id.as_deref() == Some(client_id.as_str()) {
        db_client.guest_grant_deadline(&username).await?
    } else {
        None
    };
    let display_name = claims
        .name()
        .and_then(|n| n.get(None))
        .map(|n| n.to_string())
        .unwrap_or_else(|| code_entry.did.clone());

    // One grant per code exchange (I2): its first access token, its refresh
    // token when one is issued, and its index entries, written in one step.
    let grant_username = username.clone();
    let grant_device_id = issuance.device_id.clone();
    let issued = db_client
        .issue_grant(&NewGrant {
            kind: issuance.kind,
            username,
            did: code_entry.did.clone(),
            client_id: client_id.clone(),
            confidential_client: client_is_confidential(Some(&client_entry), config.require_secret),
            device_id: issuance.device_id,
            scope: issuance.scope.clone(),
            name: display_name,
            auth_ms: Some(code_entry.auth_time.timestamp_millis()),
            access_ttl: ACCESS_TOKEN_TTL,
            refresh_inactivity_secs: issuance.refresh_token.then_some(REFRESH_TOKEN_TTL),
            resource: issuance.resource.clone(),
            absolute_deadline,
        })
        .await
        .map_err(|e| {
            if e.is::<siwx_oidc::db::grant::IssueRevoked>() {
                // M0a: the code was minted before its user, client or device was revoked.
                CustomError::BadRequestToken(TokenError {
                    error: CoreErrorResponseType::InvalidGrant,
                    error_description: "Unknown or already-exchanged code.".to_string(),
                })
            } else {
                CustomError::from(e)
            }
        })?;
    touch_client_after_use(db_client, &client_id).await;

    // What the client is handed. A grant for a resource (RFC 8707) is answered
    // with an RFC 9068 JWT for that resource and no ID token: the token is for
    // the resource server, which verifies it offline against `/jwk`, and the
    // grant's opaque access token is never handed out. Every other grant is
    // answered as before: the opaque token and an ID token. Either signature
    // that cannot be had unwinds the exchange below.
    let signed: Result<(AccessToken, Option<SiwxIdToken>), (Purpose, SignError)> =
        match issuance.resource.as_deref() {
            Some(resource) => {
                let account = resources
                    .find(resource)
                    .filter(|r| r.existing_only)
                    .and_then(|_| mxid_claim(config, &grant_username));
                let claims = AccessTokenClaims {
                    issuer: config.base_url.as_str(),
                    subject: &code_entry.did,
                    resource,
                    client_id: &client_id,
                    scope: &issuance.scope,
                    iat: issued.iat,
                    exp: issued.access_exp,
                    matrix_account: account.as_deref(),
                };
                match access_token::mint(signing_key, &claims).await {
                    Ok(jwt) => Ok((AccessToken::new(jwt), None)),
                    Err(e) => Err((Purpose::AccessToken, e)),
                }
            }
            None => {
                let access_token = AccessToken::new(issued.access_token.clone());
                let core_id_token = SiwxIdTokenClaims::new(
                    IssuerUrl::from_url(config.base_url.clone()),
                    vec![Audience::new(client_id.clone())],
                    now + Duration::seconds(config.id_token_ttl_secs as i64),
                    now,
                    claims,
                    SidClaims {
                        sid: issued.sid.clone(),
                        guest,
                    },
                )
                .set_nonce(code_entry.nonce)
                .set_auth_time(Some(code_entry.auth_time));
                match sign_jwt(signing_key, Purpose::IdToken, |key| {
                    SiwxIdToken::new(
                        core_id_token,
                        key,
                        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
                        Some(&access_token),
                        None,
                    )
                })
                .await
                {
                    Ok(id_token) => Ok((access_token, Some(id_token))),
                    Err(e) => Err((Purpose::IdToken, e)),
                }
            }
        };
    let (access_token, id_token) = match signed {
        Ok(pair) => pair,
        Err((purpose, e)) => {
            // Nothing is answered, so nothing stays behind that nobody holds:
            // the grant goes (no logout: no relying party got its `sid`), then
            // the code comes back, so the retry a 503 invites redeems it.
            discard_unanswered_grant(db_client, &issued, &grant_username, &grant_device_id).await;
            match db_client.restore_code(&code, &consumed).await {
                Ok(true) => {}
                Ok(false) => debug!(
                    code_fp = %siwx_oidc::redact::fingerprint(&code),
                    "code exchange: the code was not put back (expired)"
                ),
                Err(e) => warn!(
                    code_fp = %siwx_oidc::redact::fingerprint(&code),
                    error = %e,
                    "code exchange: could not put the code back after a signing failure"
                ),
            }
            return Err(signing_failed(purpose)(e));
        }
    };
    let refresh_token = issued.refresh_token.map(RefreshToken::new);

    let expires_in_secs = ACCESS_TOKEN_TTL;

    let mut response = SiwxTokenResponse::new(
        access_token,
        CoreTokenType::Bearer,
        SiwxIdTokenFields::new(id_token, EmptyExtraTokenFields {}),
    );
    response.set_expires_in(Some(&time::Duration::from_secs(expires_in_secs)));
    response.set_refresh_token(refresh_token);
    // RFC 6749 §5.1: the response says the granted scope when it differs from
    // the request. A Matrix session never differs: it records a fixed scope the
    // client did not choose, and has never put one here.
    if issuance.report_scope {
        response.set_scopes(Some(
            issuance
                .scope
                .split_whitespace()
                .map(|s| Scope::new(s.to_string()))
                .collect(),
        ));
    }
    Ok(response)
}

// -- Authorize endpoint ----------------------------------------------------

#[derive(Deserialize)]
pub struct AuthorizeParams {
    pub client_id: String,
    pub redirect_uri: RedirectUrl,
    pub scope: Scope,
    pub response_type: Option<CoreResponseType>,
    pub state: Option<String>,
    pub nonce: Option<Nonce>,
    pub prompt: Option<CoreAuthPrompt>,
    pub request_uri: Option<RequestUrl>,
    pub request: Option<String>,
    /// PKCE code_challenge.
    pub code_challenge: Option<String>,
    /// PKCE code_challenge_method. Only "S256" is accepted; "plain" is
    /// rejected at /authorize.
    pub code_challenge_method: Option<String>,
    /// OAuth response_mode ("query" or "fragment"). matrix-js-sdk v42
    /// (Element Web >= 1.12.24) sends `fragment` and reads the authorization
    /// response ONLY from the URL fragment.
    pub response_mode: Option<String>,
    /// The resource the client wants a token for (RFC 8707), one of the
    /// configured `resources` by its exact URI. The request is then bound to
    /// it: granted the resource's scopes only, and answered with an RFC 9068
    /// JWT access token whose `aud` is the resource.
    pub resource: Option<String>,
}

/// M6: refuse a DID that has a guest record. Called after a signature has verified, at
/// Path B of `sign_in`, account re-auth, device approval and the `siwx` cookie check of
/// `link_start`. The one carve-out is `/guest/continue` for a live record, which does not
/// come through here. A guest DID without a record (guest mode never on) is unchanged.
/// A store failure refuses too: fail closed.
pub async fn refuse_guest_did(
    db_client: &(dyn DBClient + Sync),
    did: &str,
) -> Result<(), CustomError> {
    match db_client.guest_did_has_record(did).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(CustomError::Coded {
            status: 403,
            code: "guest_identity",
        }),
        Err(e) => {
            warn!(error = %e, "guest record lookup failed, refusing the signature");
            Err(CustomError::ServiceUnavailable(
                "The session store is unavailable; retry.".to_string(),
            ))
        }
    }
}

/// The guest branch of `/authorize` binds the request to a login session that carries
/// `guest_id`, with the marker already stripped from `scope`. Same session id, secret,
/// nonce and cookie as [`authorize`]; no login page follows, `/guest/continue` does.
pub async fn start_guest_session(
    params: &AuthorizeParams,
    state: &str,
    scope: String,
    guest_id: String,
    db_client: &DBClientType,
) -> Result<Box<Cookie<'static>>, CustomError> {
    let code_challenge = params
        .code_challenge
        .clone()
        .ok_or_else(|| CustomError::BadRequest("code_challenge is required.".to_string()))?;
    let nonce: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    let secret: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    let session_id = Uuid::new_v4();
    db_client
        .set_session(
            session_id.to_string(),
            SessionEntry {
                siwe_nonce: nonce,
                secret,
                signin_count: 0,
                verified_did: None,
                request: Some(AuthorizationRequest {
                    client_id: params.client_id.clone(),
                    redirect_uri: params.redirect_uri.as_str().to_string(),
                    state: state.to_string(),
                    response_mode: params.response_mode.clone(),
                    code_challenge,
                    scope: Some(scope),
                    nonce: params.nonce.clone(),
                    resource: None,
                }),
                guest_id: Some(guest_id),
            },
        )
        .await?;
    let is_https = params.redirect_uri.url().scheme() == "https";
    Ok(Box::new(
        Cookie::build((SESSION_COOKIE_NAME, session_id.to_string()))
            .same_site(SameSite::Strict)
            .http_only(true)
            .secure(is_https)
            .max_age(cookie::time::Duration::seconds(
                SESSION_LIFETIME.try_into().unwrap(),
            ))
            .build(),
    ))
}

/// [`authorize_bound`] with no configured resource: a request that names a
/// `resource` is refused as `invalid_target`. The handler passes the configured
/// registry; the tests of everything but resources use this.
#[cfg(test)]
pub async fn authorize(
    params: AuthorizeParams,
    db_client: &DBClientType,
) -> Result<(String, Box<Cookie<'_>>), CustomError> {
    authorize_bound(params, db_client, &resource::Registry::default()).await
}

/// The error a request that names a resource this provider does not issue
/// tokens for gets, on the redirect URI (RFC 8707 section 2).
const INVALID_TARGET: &str = "invalid_target";
const UNKNOWN_RESOURCE_MSG: &str = "This provider issues no tokens for that resource.";
const RESOURCE_SCOPE_REQUIRED_MSG: &str =
    "A request for a resource must ask for at least one of the resource's scopes.";
/// `unauthorized_client`: the resource's `apps` does not name the client.
const APP_NOT_ALLOWED_MSG: &str = "This app may not ask for tokens for that resource.";
/// The `error` and `error_description` of a sign-in for a resource with
/// `account: "existing"` whose key has no account.
const NO_ACCOUNT: &str = "no_account";
const NO_ACCOUNT_MSG: &str = "This key has no account here, and none is made for this app.";
/// A resource with a `sentence`, and a session the sign-in page was not told it.
const NOT_TOLD_MSG: &str =
    "The sign-in page could not show what you agree to. Start the sign-in again.";

/// Set by `GET /sign_in/request` with a resource's sentence, read by `/sign_in`.
const TOLD_COOKIE_NAME: &str = "siwx_told";

/// The value of [`TOLD_COOKIE_NAME`]: it fits one login session and needs no write
/// to the store.
fn told_value(session_secret: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("siwx-told-v1:{session_secret}")))
}

/// The configured resources, which start-up validated.
fn configured_resources(config: &crate::config::Config) -> Result<resource::Registry, CustomError> {
    resource::Registry::parse(&config.resources)
        .map_err(|e| anyhow!("the configured resources do not parse: {e}").into())
}

/// What the sign-in page is told about the request it completes.
#[derive(Debug, Serialize)]
pub struct SignInRequestInfo {
    /// The client's registered name, else the host of its return address, else its id.
    pub app: String,
    /// `None` for a request bound to no resource.
    pub receiver: Option<ReceiverInfo>,
}

#[derive(Debug, Serialize)]
pub struct ReceiverInfo {
    /// The resource's `sentence` with `{app}` filled in.
    pub sentence: Option<String>,
    /// `"existing"` or `None`.
    pub account: Option<&'static str>,
}

/// `GET /sign_in/request`: the app and, for a request bound to a resource, its
/// sentence and account rule, from the request `/authorize` bound to the login
/// session. With a sentence the answer sets the cookie that shows the page was
/// told it. Writes nothing.
pub async fn sign_in_request(
    cookies: Option<&headers::Cookie>,
    db_client: &DBClientType,
    config: &crate::config::Config,
) -> Result<(HeaderMap, Json<SignInRequestInfo>), CustomError> {
    let Some(session_id) = cookies.and_then(|c| c.get(SESSION_COOKIE_NAME)) else {
        return Err(CustomError::LoginSessionExpired);
    };
    let Some(session) = db_client.get_session(session_id.to_string()).await? else {
        return Err(CustomError::LoginSessionExpired);
    };
    let request = bound_request(&session)?;
    let client = db_client.get_client(request.client_id.clone()).await?;
    // Without a registered name the person knows the app by where it sends them back.
    let host = Url::parse(&request.redirect_uri)
        .ok()
        .and_then(|u| u.host().map(|h| h.to_string()));
    let app = device_display_name(
        host.as_deref().unwrap_or(&request.client_id),
        client.as_ref(),
    );

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let receiver = match request.resource.as_deref() {
        None => None,
        Some(uri) => {
            let resources = configured_resources(config)?;
            let entry = resources.find(uri);
            let sentence = entry
                .and_then(|r| r.sentence.as_deref())
                .map(|s| s.replace("{app}", &app));
            if sentence.is_some() {
                let secure = if config.base_url.scheme() == "https" {
                    "; Secure"
                } else {
                    ""
                };
                let cookie = format!(
                    "{TOLD_COOKIE_NAME}={}; Max-Age={SESSION_LIFETIME}; Path={SIGNIN_PATH}; \
                     HttpOnly; SameSite=Strict{secure}",
                    told_value(&session.secret)
                );
                headers.insert(
                    header::SET_COOKIE,
                    cookie
                        .parse()
                        .map_err(|e| anyhow!("the cookie is no header value: {e}"))?,
                );
            }
            Some(ReceiverInfo {
                sentence,
                account: entry.is_some_and(|r| r.existing_only).then_some("existing"),
            })
        }
    };
    Ok((headers, Json(SignInRequestInfo { app, receiver })))
}

/// An error answered before the rest of an authorization request is read: `pairs` go into
/// the query of the (validated) redirect URI; for a request that names a `resource` and asks
/// for `response_mode=fragment`, into its fragment.
fn early_authorization_error(params: &AuthorizeParams, pairs: &[(&str, &str)]) -> CustomError {
    let mut url = params.redirect_uri.url().clone();
    if params.resource.is_some() && params.response_mode.as_deref() == Some("fragment") {
        let fragment = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        url.set_fragment(Some(&fragment));
    } else {
        url.query_pairs_mut().extend_pairs(pairs);
    }
    CustomError::Redirect(url.to_string())
}

pub async fn authorize_bound(
    params: AuthorizeParams,
    db_client: &DBClientType,
    resources: &resource::Registry,
) -> Result<(String, Box<Cookie<'static>>), CustomError> {
    let client_entry = db_client
        .get_client(params.client_id.clone())
        .await
        .map_err(|e| anyhow!("Failed to get kv: {}", e))?;

    let nonce: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();

    let Some(client_entry) = client_entry else {
        return Err(CustomError::Unauthorized(
            "Unrecognised client id.".to_string(),
        ));
    };
    if !redirect_uri_is_registered(&client_entry, &params.redirect_uri) {
        return Err(CustomError::Redirect(
            "/error?message=unregistered_redirect_uri".to_string(),
        ));
    }

    let state = if let Some(s) = params.state.clone() {
        s
    } else if params.request_uri.is_some() {
        return Err(early_authorization_error(
            &params,
            &[(
                "error",
                CoreAuthErrorResponseType::RequestUriNotSupported.as_ref(),
            )],
        ));
    } else if params.request.is_some() {
        return Err(early_authorization_error(
            &params,
            &[(
                "error",
                CoreAuthErrorResponseType::RequestNotSupported.as_ref(),
            )],
        ));
    } else {
        return Err(early_authorization_error(
            &params,
            &[
                ("error", CoreAuthErrorResponseType::InvalidRequest.as_ref()),
                ("error_description", "Missing state"),
            ],
        ));
    };

    if let Some(CoreAuthPrompt::None) = params.prompt {
        return Err(early_authorization_error(
            &params,
            &[
                ("state", &state),
                (
                    "error",
                    CoreAuthErrorResponseType::InteractionRequired.as_ref(),
                ),
            ],
        ));
    }

    let Some(response_type) = params.response_type.as_ref() else {
        return Err(early_authorization_error(
            &params,
            &[
                ("state", &state),
                ("error", CoreAuthErrorResponseType::InvalidRequest.as_ref()),
                ("error_description", "Missing response_type"),
            ],
        ));
    };
    // Only the authorization-code flow is implemented, and discovery advertises
    // only `code`. Any other response type goes back to the (validated)
    // redirect URI as `unsupported_response_type` (RFC 6749 §4.1.2.1), and no
    // login session is started.
    if !matches!(response_type, CoreResponseType::Code) {
        return Err(early_authorization_error(
            &params,
            &[
                ("state", &state),
                (
                    "error",
                    CoreAuthErrorResponseType::UnsupportedResponseType.as_ref(),
                ),
                ("error_description", "Only response_type=code is supported."),
            ],
        ));
    }

    // RFC 8707: a request that names a resource is bound to it for the whole
    // flow. The resource must be configured (`invalid_target` otherwise), and
    // the request must ask for at least one of its scopes, since the token
    // is for the resource and nothing else is granted (`invalid_scope`). The
    // grant itself is recomputed at the exchange from the same inputs
    // (`exchange_issuance_bound`); this check spares the user a sign-in that
    // could only fail. `openid` is not required: no ID token is issued.
    let bound_resource = match params.resource.as_deref() {
        None => None,
        Some(uri) => {
            let refuse = |error, description| {
                authorization_error_redirect(
                    &params.redirect_uri,
                    params.response_mode.as_deref(),
                    error,
                    description,
                    Some(&state),
                )
            };
            let Some(receiver) = resources.find(uri) else {
                return Err(refuse(
                    CoreAuthErrorResponseType::Extension(INVALID_TARGET.to_string()),
                    UNKNOWN_RESOURCE_MSG,
                ));
            };
            if !receiver.allows(&params.client_id) {
                return Err(refuse(
                    CoreAuthErrorResponseType::UnauthorizedClient,
                    APP_NOT_ALLOWED_MSG,
                ));
            }
            let may_refresh = client_policy::registration_may_refresh(&client_entry.metadata);
            if resources
                .grant(uri, params.scope.as_str(), may_refresh)
                .is_none()
            {
                return Err(refuse(
                    CoreAuthErrorResponseType::InvalidScope,
                    RESOURCE_SCOPE_REQUIRED_MSG,
                ));
            }
            Some(uri.to_string())
        }
    };

    let scope_str = params.scope.as_str().trim();
    let scopes: Vec<&str> = scope_str.split(' ').filter(|s| !s.is_empty()).collect();
    let has_openid = scopes.contains(&"openid");
    let has_matrix_scope = scopes.iter().any(|s| s.starts_with("urn:matrix:"));
    if bound_resource.is_none() && !has_openid && !has_matrix_scope {
        return Err(
            anyhow!("The 'openid' scope or a Matrix scope (urn:matrix:*) is required.").into(),
        );
    }
    // A generic-class client is granted only the scopes it may have, and the code exchange
    // computes that grant from the scope bound below with the same `grant_for`. Refusing a
    // request that would grant no `openid` here, before a session exists, spares the user
    // a sign-in that could only fail. The string checked is the one the session carries,
    // untrimmed, so every later reader sees the same words. A Matrix-class client's scope
    // is not decided by `grant_for`, so it is not asked.
    // A request bound to a resource is granted by the resource's scopes
    // (checked above), whatever the client's class.
    let scope_is_grantable = bound_resource.is_some()
        || match client_entry.class {
            ClientClass::Matrix => true,
            ClientClass::Generic => {
                client_policy::grant_for(&client_entry, params.scope.as_str()).is_some()
            }
        };
    if !scope_is_grantable {
        let mut url = params.redirect_uri.url().clone();
        url.query_pairs_mut().append_pair("state", &state);
        url.query_pairs_mut()
            .append_pair("error", CoreAuthErrorResponseType::InvalidScope.as_ref());
        url.query_pairs_mut()
            .append_pair("error_description", GENERIC_OPENID_REQUIRED_MSG);
        return Err(CustomError::Redirect(url.to_string()));
    }

    // A proposed device id outside the accepted charset is refused as an invalid scope,
    // before a session exists; it is never replaced by a minted id (`device_id_is_valid`).
    if scope_device_id(params.scope.as_str()).is_err() {
        if bound_resource.is_some() {
            return Err(authorization_error_redirect(
                &params.redirect_uri,
                params.response_mode.as_deref(),
                CoreAuthErrorResponseType::InvalidScope,
                INVALID_DEVICE_ID_MSG,
                Some(&state),
            ));
        }
        let mut url = params.redirect_uri.url().clone();
        url.query_pairs_mut().append_pair("state", &state);
        url.query_pairs_mut()
            .append_pair("error", CoreAuthErrorResponseType::InvalidScope.as_ref());
        url.query_pairs_mut()
            .append_pair("error_description", INVALID_DEVICE_ID_MSG);
        return Err(CustomError::Redirect(url.to_string()));
    }

    // Validate response_mode strictly (invalid_request semantics): discovery
    // advertises exactly {"query","fragment"}, so anything else is a 400 rather
    // than a silently-ignored param the client then waits on.
    if let Some(rm) = &params.response_mode {
        if rm != "query" && rm != "fragment" {
            return Err(CustomError::BadRequest(format!(
                "Unsupported response_mode '{rm}' (only 'query' and 'fragment' are supported)."
            )));
        }
    }
    // C2 Step 4b: reject `code_challenge_method=plain` up front. Discovery
    // advertises S256 only. A missing method defaults to S256.
    if let Some(ccm) = &params.code_challenge_method {
        if ccm != "S256" {
            return Err(CustomError::BadRequest(
                "Unsupported code_challenge_method (only S256 is allowed).".to_string(),
            ));
        }
    }
    // C2 Step 4a: require S256 PKCE on every authorization request (the code
    // flow is the only one). PKCE binds a redeemed code to the client that
    // started the request. Every real client already sends S256 (Element X per
    // the Matrix OAuth 2.0 profile, the in-house `siwx-oidc-auth` lib, and all
    // e2e flows). Scope: ALL clients — every registered `ClientEntry` carries a
    // server-issued secret regardless of `token_endpoint_auth_method`, so there
    // is no client class that legitimately omits PKCE to exempt. The
    // device-code grant (RFC 8628) does NOT pass through /authorize.
    let Some(code_challenge) = params.code_challenge.clone() else {
        return Err(CustomError::BadRequest(
            "code_challenge is required (S256 PKCE) for the authorization-code flow.".to_string(),
        ));
    };

    // Bind the request validated above to the login session. `sign_in` issues
    // the code for exactly this request (client, redirect URI, state, response
    // mode, PKCE challenge) and never for parameters it receives on the front
    // channel, which may repeat it but not change it.
    let session_id = Uuid::new_v4();
    let session_secret: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    db_client
        .set_session(
            session_id.to_string(),
            SessionEntry {
                siwe_nonce: nonce.clone(),
                secret: session_secret.clone(),
                signin_count: 0,
                verified_did: None,
                request: Some(AuthorizationRequest {
                    client_id: params.client_id.clone(),
                    redirect_uri: params.redirect_uri.as_str().to_string(),
                    state: state.clone(),
                    response_mode: params.response_mode.clone(),
                    code_challenge: code_challenge.clone(),
                    scope: Some(params.scope.as_str().to_string()),
                    nonce: params.nonce.clone(),
                    resource: bound_resource,
                }),
                guest_id: None,
            },
        )
        .await?;
    // The request passed every check above, so the client is registered and the sign-in
    // that follows may outlast the last of its lifetime.
    touch_client_after_use(db_client, &params.client_id).await;
    let is_https = params.redirect_uri.url().scheme() == "https";
    let session_cookie = Cookie::build((SESSION_COOKIE_NAME, session_id.to_string()))
        .same_site(SameSite::Strict)
        .http_only(true)
        .secure(is_https)
        .max_age(cookie::time::Duration::seconds(
            SESSION_LIFETIME.try_into().unwrap(),
        ))
        .build();

    let domain = redirect_uri_domain(&params.redirect_uri);
    // The login page reads these values to build its CAIP-122 message (which
    // binds `redirect_uri` in its `Resources:`) and its link to /sign_in. Each
    // value is percent-encoded so the page reads it back exactly: a redirect
    // URI with several query parameters, or a state with `&` or `+`, would
    // otherwise be cut or altered. /sign_in takes the request from the session;
    // it reads them only when the session has expired (`expired_sign_in`).
    let mut page = url::form_urlencoded::Serializer::new(String::new());
    page.append_pair("nonce", &nonce)
        .append_pair("domain", &domain)
        .append_pair("redirect_uri", params.redirect_uri.as_str())
        .append_pair("state", &state)
        .append_pair("client_id", &params.client_id);
    if let Some(n) = &params.nonce {
        page.append_pair("oidc_nonce", n.secret());
    }
    page.append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");
    // Absent/"query" appends nothing.
    if params.response_mode.as_deref() == Some("fragment") {
        page.append_pair("response_mode", "fragment");
    }
    Ok((format!("/?{}", page.finish()), Box::new(session_cookie)))
}

// -- SiwX sign-in ----------------------------------------------------------

/// Cookie set by the frontend after the user signs the CAIP-122 challenge.
#[derive(Serialize, Deserialize)]
pub struct SiwxCookie {
    pub did: String,
    /// The canonical CAIP-122 message string that was signed.
    pub message: String,
    /// Hex-encoded signature bytes, optionally prefixed with "0x".
    pub signature: String,
}

/// Extract the `Nonce: {value}` line from a CAIP-122 message. Public so the
/// device/account CAIP-122 paths can read the nonce to consume it from the
/// server-issued single-use nonce store (C1) before validating the envelope.
pub fn extract_nonce_pub(message: &str) -> Option<&str> {
    extract_nonce(message)
}

/// Extract the `Nonce: {value}` line from a CAIP-122 message.
fn extract_nonce(message: &str) -> Option<&str> {
    message
        .lines()
        .find(|l| l.starts_with("Nonce: "))
        .map(|l| l.trim_start_matches("Nonce: ").trim())
}

/// Extract the `Expiration Time: {value}` line from a CAIP-122 message.
fn extract_expiration_time(message: &str) -> Option<&str> {
    message
        .lines()
        .find(|l| l.starts_with("Expiration Time: "))
        .map(|l| l.trim_start_matches("Expiration Time: ").trim())
}

/// C1 (login path): enforce the CAIP-122 `Expiration Time` **only when present**.
/// The browser login frontend (`App.svelte`) sets a 48h `expirationTime`, so for
/// it this closes the "valid forever" replay gap on the login path. A ~120s skew
/// allowance absorbs client/server clock drift.
///
/// **Enforce-if-present (don't break headless clients).** The in-house headless
/// client `siwx-oidc-auth` (the exact login path used by the production agent
/// fleet) does NOT emit an `Expiration Time` line in its CAIP-122 message
/// (`siwx-oidc-auth/src/lib.rs::build_message`). Rejecting messages that omit the
/// line would brick every agent. So a message with NO `Expiration Time` is
/// accepted; a message that HAS one is rejected only when it is actually expired
/// (past, beyond the skew). The replay window for an omitted exp is bounded
/// elsewhere by the single-use nonce / session lifetime.
///
/// Not used by the device-approval and account paths: those make `Expiration
/// Time` MANDATORY instead (see [`validate_caip122_envelope`]).
const CAIP122_EXPIRY_SKEW_SECS: i64 = 120;

fn enforce_login_expiration(message: &str, now: chrono::DateTime<Utc>) -> Result<(), CustomError> {
    // Enforce-if-present: a missing Expiration Time is accepted (headless clients
    // like siwx-oidc-auth legitimately omit it). Only enforce when one is set.
    let Some(raw) = extract_expiration_time(message) else {
        return Ok(());
    };
    let exp = chrono::DateTime::parse_from_rfc3339(raw)
        .map_err(|e| CustomError::BadRequest(format!("Invalid Expiration Time: {}", e)))?
        .with_timezone(&Utc);
    if now - chrono::Duration::seconds(CAIP122_EXPIRY_SKEW_SECS) >= exp {
        return Err(CustomError::BadRequest(
            "CAIP-122 signature has expired".to_string(),
        ));
    }
    Ok(())
}

/// Derive the domain name expected in a CAIP-122 message from the session-bound
/// `redirect_uri`, using the exact same host-or-scheme rule `/authorize` uses.
fn redirect_uri_domain(redirect_uri: &RedirectUrl) -> String {
    redirect_uri
        .url()
        .host()
        .map(|h| h.to_string())
        .unwrap_or_else(|| redirect_uri.url().scheme().to_string())
}

/// Maximum lifetime (seconds) for a plain-link guest CAIP-122 `Expiration Time` ahead
/// of server time, so a client cannot mint a long-lived guest sign-in signature.
const LINK_GUEST_MAX_EXPIRY_SECS: i64 = 3600;

/// Returns `true` if a CAIP-122 line looks like a plain-link guest statement
/// (ends with `" as a guest."` or `" as a guest"`, case-insensitive, trimmed).
fn is_guest_like_statement_line(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    lower.ends_with(" as a guest.") || lower.ends_with(" as a guest")
}

/// Detect whether a Path B CAIP-122 message carries any guest-like statement line
/// before `URI: ` (or at line 3 before `Resources:`), excluding lines at or after
/// `Resources:`.
///
/// Any message for which this returns `true` MUST pass every strict structural check in
/// [`validate_link_guest_caip122`] or fail with `BadRequest` — it must NEVER silently
/// fall through to an untagged member sign-in.
fn message_has_link_guest_statement(message: &str) -> bool {
    let normalized = message.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let resources_idx = lines
        .iter()
        .position(|l| *l == "Resources:")
        .unwrap_or(lines.len());
    let pre_uri_end = lines[..resources_idx]
        .iter()
        .position(|l| l.starts_with("URI: "))
        .unwrap_or(resources_idx);
    if lines[..pre_uri_end]
        .iter()
        .any(|l| is_guest_like_statement_line(l))
    {
        return true;
    }
    // Catch a guest-like statement placed at line 3 even if a stray `URI: ` line
    // appeared earlier (still excluding `Resources:` and everything after it).
    resources_idx > 3 && is_guest_like_statement_line(lines[3])
}

/// Strictly validate the full CAIP-122 structure of a plain-link guest sign-in message:
/// - `lines[0]`: starts with `"{expected_domain} wants you to sign in "` and ends with `':'`
///   (no trailing whitespace)
/// - `lines[1]`: exact `did` or bare key id (`did.strip_prefix("did:key:")`)
/// - `lines[2]`: `""`
/// - `lines[3]`: exact `"You are signing in to {expected_domain} as a guest."`
/// - `lines[4]`: `""`
/// - `lines[5]`: `"URI: <url>"` parsing equal to `redirect_url`
/// - Header fields (`lines[5..resources_idx]`):
///   - no duplicate `URI:`
///   - exactly one `Nonce:` (and none after `Resources:`), value equal to `expected_nonce`
///   - exactly one `Expiration Time:` (and none after `Resources:`), valid RFC3339,
///     `now - 120s < exp <= now + 3600s`
/// - `Resources:` section contains `- <uri>` parsing equal to `redirect_url`
fn validate_link_guest_caip122(
    message: &str,
    expected_domain: &str,
    did: &str,
    redirect_url: &Url,
    expected_nonce: &str,
    now: chrono::DateTime<Utc>,
) -> Result<(), CustomError> {
    let normalized = message.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.len() < 6 {
        return Err(CustomError::BadRequest(
            "Malformed guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let expected_header_prefix = format!("{expected_domain} wants you to sign in ");
    if !lines[0].starts_with(&expected_header_prefix) || !lines[0].ends_with(':') {
        return Err(CustomError::BadRequest(
            "Invalid header domain in guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let bare_key = did.strip_prefix("did:key:").filter(|k| !k.is_empty());
    let line1_matches = !lines[1].is_empty() && (lines[1] == did || bare_key == Some(lines[1]));
    if !line1_matches {
        return Err(CustomError::BadRequest(
            "Key mismatch in guest sign-in CAIP-122 message".to_string(),
        ));
    }

    if !lines[2].is_empty() {
        return Err(CustomError::BadRequest(
            "Malformed guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let expected_statement = format!("You are signing in to {expected_domain} as a guest.");
    if lines[3] != expected_statement {
        return Err(CustomError::BadRequest(
            "Guest statement domain mismatch in CAIP-122 message".to_string(),
        ));
    }

    if !lines[4].is_empty() {
        return Err(CustomError::BadRequest(
            "Malformed guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let Some(raw_uri) = lines[5].strip_prefix("URI: ") else {
        return Err(CustomError::BadRequest(
            "Missing or malformed URI in guest sign-in CAIP-122 message".to_string(),
        ));
    };
    if raw_uri.is_empty() || raw_uri != raw_uri.trim() {
        return Err(CustomError::BadRequest(
            "Invalid URI in guest sign-in CAIP-122 message".to_string(),
        ));
    }
    let parsed_uri = Url::parse(raw_uri).map_err(|_| {
        CustomError::BadRequest("Invalid URI in guest sign-in CAIP-122 message".to_string())
    })?;
    if &parsed_uri != redirect_url {
        return Err(CustomError::BadRequest(
            "URI mismatch in guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let Some(resources_idx) = lines.iter().position(|l| *l == "Resources:") else {
        return Err(CustomError::BadRequest(
            "Missing Resources section in guest sign-in CAIP-122 message".to_string(),
        ));
    };
    if resources_idx <= 5 {
        return Err(CustomError::BadRequest(
            "Malformed guest sign-in CAIP-122 message".to_string(),
        ));
    }
    let header_fields = &lines[5..resources_idx];
    let post_resources = &lines[resources_idx + 1..];

    if header_fields[1..].iter().any(|l| l.starts_with("URI:")) {
        return Err(CustomError::BadRequest(
            "Duplicate URI in guest sign-in CAIP-122 message".to_string(),
        ));
    }

    let mut nonce_lines = header_fields
        .iter()
        .copied()
        .filter(|l| l.starts_with("Nonce:"));
    let Some(nonce_line) = nonce_lines.next() else {
        return Err(CustomError::BadRequest(
            "Guest sign-in requires a Nonce".to_string(),
        ));
    };
    if nonce_lines.next().is_some() || post_resources.iter().any(|l| l.starts_with("Nonce:")) {
        return Err(CustomError::BadRequest(
            "Duplicate Nonce in CAIP-122 message".to_string(),
        ));
    }
    let Some(raw_nonce) = nonce_line.strip_prefix("Nonce: ") else {
        return Err(CustomError::BadRequest(
            "Invalid Nonce format in CAIP-122 message".to_string(),
        ));
    };
    if raw_nonce != expected_nonce {
        return Err(CustomError::BadRequest("Nonce mismatch".to_string()));
    }

    let mut exp_lines = header_fields
        .iter()
        .copied()
        .filter(|l| l.starts_with("Expiration Time:"));
    let Some(first_exp) = exp_lines.next() else {
        return Err(CustomError::BadRequest(
            "Guest sign-in requires an Expiration Time".to_string(),
        ));
    };
    if exp_lines.next().is_some()
        || post_resources
            .iter()
            .any(|l| l.starts_with("Expiration Time:"))
    {
        return Err(CustomError::BadRequest(
            "Duplicate Expiration Time in CAIP-122 message".to_string(),
        ));
    }
    let Some(raw_exp) = first_exp.strip_prefix("Expiration Time: ") else {
        return Err(CustomError::BadRequest(
            "Invalid Expiration Time format in CAIP-122 message".to_string(),
        ));
    };
    let exp = chrono::DateTime::parse_from_rfc3339(raw_exp)
        .map_err(|e| CustomError::BadRequest(format!("Invalid Expiration Time: {e}")))?
        .with_timezone(&Utc);
    if now - chrono::Duration::seconds(CAIP122_EXPIRY_SKEW_SECS) >= exp {
        return Err(CustomError::BadRequest(
            "CAIP-122 signature has expired".to_string(),
        ));
    }
    if exp > now + chrono::Duration::seconds(LINK_GUEST_MAX_EXPIRY_SECS) {
        return Err(CustomError::BadRequest(
            "Guest sign-in Expiration Time exceeds maximum lifetime".to_string(),
        ));
    }

    let has_redirect_resource = post_resources
        .iter()
        .take_while(|l| l.starts_with("- "))
        .any(|l| Url::parse(l[2..].trim()).ok().as_ref() == Some(redirect_url));
    if !has_redirect_resource {
        return Err(CustomError::BadRequest(
            "Missing or mismatched resource in CAIP-122 message".to_string(),
        ));
    }

    Ok(())
}

/// Extract resource URIs from the `Resources:` section of a CAIP-122 message.
fn extract_resources(message: &str) -> Vec<&str> {
    let mut in_resources = false;
    let mut out = vec![];
    for line in message.lines() {
        if line == "Resources:" {
            in_resources = true;
        } else if in_resources && line.starts_with("- ") {
            out.push(line[2..].trim());
        } else if in_resources {
            break;
        }
    }
    out
}

/// What a CAIP-122 message MUST satisfy for the device-approval / account paths.
///
/// `nonce` is the exact server-issued single-use nonce that was minted for this
/// operation; `resources` is the set of resource URIs that MUST all appear in the
/// message `Resources:` block (this is the operation/domain binding — e.g. the
/// account audience names the specific `action`, so a signature minted for one
/// action cannot be replayed for another).
pub struct Caip122Expectation<'a> {
    pub nonce: &'a str,
    pub resources: &'a [String],
}

/// C1 shared envelope validator for the device-approval and account CAIP-122
/// paths. Unlike the login path (`enforce_login_expiration`, which is lenient
/// because the headless `siwx-oidc-auth` lib omits an Expiration Time), these
/// paths are driven ONLY by the embedded pages, which we update to always emit a
/// server nonce + Expiration Time + Resources — so here all three are MANDATORY.
///
/// Checks, in order:
///  - `Nonce:` is present and exactly equals the expected server-issued nonce
///    (single-use consumption happens at the caller, against the Redis store);
///  - `Expiration Time:` is present, RFC3339-parseable, and not expired (with a
///    [`CAIP122_EXPIRY_SKEW_SECS`] clock-skew allowance) — ABSENT is rejected;
///  - every expected resource URI appears in the message `Resources:` block.
///
/// The single-use / cross-context-binding guarantee is provided by the caller
/// consuming the nonce from the Redis nonce store and checking the bound context;
/// this function validates the *contents* of the signed message.
pub fn validate_caip122_envelope(
    message: &str,
    expected: &Caip122Expectation,
    now: chrono::DateTime<Utc>,
) -> Result<(), CustomError> {
    let msg_nonce = extract_nonce(message).ok_or_else(|| {
        CustomError::BadRequest("Nonce not found in CAIP-122 message".to_string())
    })?;
    if msg_nonce != expected.nonce {
        return Err(CustomError::BadRequest("Nonce mismatch".to_string()));
    }

    // Expiration Time is MANDATORY on these paths (the pages always set it).
    let raw_exp = extract_expiration_time(message).ok_or_else(|| {
        CustomError::BadRequest("CAIP-122 message is missing an Expiration Time".to_string())
    })?;
    let exp = chrono::DateTime::parse_from_rfc3339(raw_exp)
        .map_err(|e| CustomError::BadRequest(format!("Invalid Expiration Time: {}", e)))?
        .with_timezone(&Utc);
    if now - chrono::Duration::seconds(CAIP122_EXPIRY_SKEW_SECS) >= exp {
        return Err(CustomError::BadRequest(
            "CAIP-122 signature has expired".to_string(),
        ));
    }

    // Operation/domain binding: every expected resource must be present.
    let present = extract_resources(message);
    for want in expected.resources {
        if !present.iter().any(|r| r == want) {
            return Err(CustomError::BadRequest(format!(
                "Missing or mismatched resource: {}",
                want
            )));
        }
    }
    Ok(())
}

/// Whether `redirect_uri` is one of the client's registered redirect URIs.
///
/// The match is exact (RFC 9700 §4.1.3): the whole URL, query included,
/// compared after URL parsing. A registration that carries a query (Element Web
/// registers `…/?no_universal_links=true`) matches only that exact query, and
/// an extra or missing query component is a different URI. This is the one
/// matcher for both `authorize` and `sign_in`, so the two cannot disagree.
fn redirect_uri_is_registered(client: &ClientEntry, redirect_uri: &RedirectUrl) -> bool {
    client
        .metadata
        .redirect_uris()
        .iter()
        .any(|registered| registered.url() == redirect_uri.url())
}

/// Whether `uri` is one of the client's registered `post_logout_redirect_uris`,
/// matched exactly like [`redirect_uri_is_registered`] (RFC 9700 §4.1.3: the
/// whole URL, query included, after URL parsing). The one matcher for
/// RP-initiated logout, so a URI that is not registered never redirects.
fn post_logout_redirect_uri_is_registered(client: &ClientEntry, uri: &Url) -> bool {
    client
        .metadata
        .additional_metadata()
        .post_logout_redirect_uris
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|registered| registered.url() == uri)
}

/// C2 Step 3: re-validate a `redirect_uri` against the client's *registered*
/// redirect_uris with the same exact match as `authorize`
/// ([`redirect_uri_is_registered`]). Used by `sign_in` so a code is never
/// appended to an unregistered redirect_uri, on BOTH the wallet (Path B) and
/// WebAuthn (Path A) login paths.
/// Returns the client's entry, so the caller can use its registration (the
/// device name in `sign_in`) without a second read.
async fn validate_registered_redirect_uri(
    client_id: &str,
    redirect_uri: &RedirectUrl,
    db_client: &DBClientType,
) -> Result<ClientEntry, CustomError> {
    let client_entry = db_client
        .get_client(client_id.to_string())
        .await
        .map_err(|e| anyhow!("Failed to get kv: {}", e))?
        .ok_or_else(|| CustomError::Unauthorized("Unrecognised client id.".to_string()))?;

    if !redirect_uri_is_registered(&client_entry, redirect_uri) {
        return Err(CustomError::BadRequest(
            "redirect_uri is not registered for this client.".to_string(),
        ));
    }
    Ok(client_entry)
}

/// Verify the `siwx` cookie's CAIP-122 signature and nonce against the session.
/// Returns the verified DID on success. Does NOT consume the session.
pub fn verify_siwx_cookie(
    cookies: &headers::Cookie,
    session: &SessionEntry,
    allowed_did_methods: &[String],
    allowed_pkh_namespaces: &[String],
) -> Result<String, CustomError> {
    let siwx_cookie: SiwxCookie = match cookies.get(SIWX_COOKIE_KEY) {
        Some(c) => serde_json::from_str(
            &decode(c).map_err(|e| anyhow!("Could not decode siwx cookie: {}", e))?,
        )
        .map_err(|e| anyhow!("Could not deserialize siwx cookie: {}", e))?,
        None => {
            return Err(CustomError::BadRequest(
                "No `siwx` cookie — sign in with a wallet first".to_string(),
            ));
        }
    };

    let sig_hex = siwx_cookie
        .signature
        .strip_prefix("0x")
        .unwrap_or(&siwx_cookie.signature);
    let sig_bytes = hex::decode(sig_hex)
        .map_err(|e| CustomError::BadRequest(format!("Bad signature: {}", e)))?;

    let did_method = find_did_method(&siwx_cookie.did)
        .ok_or_else(|| CustomError::BadRequest(format!("Unsupported DID: {}", siwx_cookie.did)))?;

    if !allowed_did_methods
        .iter()
        .any(|m| m == did_method.method_name())
    {
        return Err(CustomError::BadRequest(format!(
            "DID method '{}' is not enabled on this server",
            did_method.method_name()
        )));
    }
    if did_method.method_name() == "pkh" {
        let namespace = siwx_cookie
            .did
            .strip_prefix("did:pkh:")
            .and_then(|s| s.split(':').next())
            .unwrap_or("");
        if !allowed_pkh_namespaces.iter().any(|n| n == namespace) {
            return Err(CustomError::BadRequest(format!(
                "did:pkh namespace '{namespace}' is not enabled on this server"
            )));
        }
    }

    let valid = did_method
        .verify(&siwx_cookie.did, &siwx_cookie.message, &sig_bytes)
        .map_err(|e| anyhow!("Verification error: {}", e))?;
    if !valid {
        return Err(CustomError::Unauthorized(
            "Signature verification failed".to_string(),
        ));
    }

    let msg_nonce = extract_nonce(&siwx_cookie.message)
        .ok_or_else(|| anyhow!("Nonce not found in CAIP-122 message"))?;
    if msg_nonce != session.siwe_nonce {
        return Err(CustomError::BadRequest("Nonce mismatch".to_string()));
    }

    // C1 (login path): enforce the message Expiration Time.
    enforce_login_expiration(&siwx_cookie.message, Utc::now())?;

    Ok(siwx_cookie.did)
}

/// A bound request for `client_id` at `https://example.com/callback`, as
/// `authorize` would store it. For tests that drive `sign_in` directly.
#[cfg(test)]
pub(crate) fn bound_test_request(client_id: &str) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: client_id.to_string(),
        redirect_uri: "https://example.com/callback".to_string(),
        state: "state".to_string(),
        response_mode: None,
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
        scope: None,
        nonce: None,
        resource: None,
    }
}

/// The authorization request this sign-in completes: the one `/authorize`
/// validated and bound to the session. It is the only source of the client,
/// redirect URI, state, response mode, PKCE challenge and nonce: `sign_in`
/// reads no authorization parameter from its own query while the session lives.
/// The login page appends them to its `/sign_in` link; they are read only when
/// the session has expired, and then only for the error redirect
/// ([`expired_sign_in`]).
fn bound_request(session: &SessionEntry) -> Result<AuthorizationRequest, CustomError> {
    session.request.clone().ok_or_else(|| {
        CustomError::BadRequest(
            "This sign-in has no bound authorization request (it was started before a \
             server update). Restart the sign-in from the application."
                .to_string(),
        )
    })
}

/// A device id a scope proposes that is outside the accepted charset.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidDeviceId;

/// What an authorization request answers (as `invalid_scope`, or a 400) when its scope
/// proposes a device id outside [`device_id_is_valid`]'s charset.
pub(crate) const INVALID_DEVICE_ID_MSG: &str =
    "The requested device id is not valid. Use 1 to 64 letters, digits or . _ ~ - + /.";

/// Whether `id` is an acceptable proposed device id: 1 to 64 characters of
/// `[A-Za-z0-9._~+/-]`.
///
/// RFC 3986 unreserved characters (what MSC2967 allows) plus `+` and `/`, which Element X
/// has sent in base64-style device ids. The charset is a security property, not only
/// hygiene: `pre_claim_devices` on a guest record is one comma-joined Redis string
/// (`COMMIT_CLAIM`, `read_pre_claim_devices`), so an id holding `,` would split into
/// other ids and escape claim revocation and the GP-CLM-26 refusal. No character here is
/// a comma, whitespace or control character.
pub(crate) fn device_id_is_valid(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'-')
        })
}

/// The device id a scope proposes via `urn:matrix:client:device:XXX` (or the MSC2967
/// unstable prefix): `Ok(None)` when it proposes none, `Err` when a proposal is outside
/// the accepted charset. An invalid proposal is refused by the caller, never replaced by
/// a minted id.
pub(crate) fn scope_device_id(scope: &str) -> Result<Option<String>, InvalidDeviceId> {
    const STABLE_PREFIX: &str = "urn:matrix:client:device:";
    const MSC2967_PREFIX: &str = "urn:matrix:org.matrix.msc2967.client:device:";
    let mut found = None;
    for id in scope.split_whitespace().filter_map(|s| {
        s.strip_prefix(STABLE_PREFIX)
            .or_else(|| s.strip_prefix(MSC2967_PREFIX))
    }) {
        // An empty id is no proposal; every other one must be valid, whichever is used.
        if id.is_empty() {
            continue;
        }
        if !device_id_is_valid(id) {
            return Err(InvalidDeviceId);
        }
        found.get_or_insert_with(|| id.to_string());
    }
    Ok(found)
}

/// [`scope_device_id`] over an optional request scope, an invalid proposal as the 400 that
/// `sign_in` answers for an invalid scope.
fn bound_device_id(scope: Option<&str>) -> Result<Option<String>, CustomError> {
    match scope.map(scope_device_id) {
        None | Some(Ok(None)) => Ok(None),
        Some(Ok(Some(id))) => Ok(Some(id)),
        Some(Err(InvalidDeviceId)) => {
            Err(CustomError::BadRequest(INVALID_DEVICE_ID_MSG.to_string()))
        }
    }
}

/// Resolve the device_id to provision: use the client-proposed id when present,
/// otherwise mint a fresh `SIWX_{uuid8}`.
fn resolve_device_id(proposed_device_id: Option<&str>) -> String {
    match proposed_device_id {
        Some(proposed) => proposed.to_string(),
        None => format!("SIWX_{}", &Uuid::new_v4().to_string()[..8]),
    }
}

/// Synapse's limit on a device display name (`MAX_DEVICE_DISPLAY_NAME_LEN` in
/// `synapse/handlers/device.py`, 1.161.0, counted in code points). A longer
/// name makes `update_device_display_name` answer 400 `M_TOO_LARGE` and the
/// new device would stay unnamed, so the name is cut to fit.
const MAX_DEVICE_DISPLAY_NAME_CHARS: usize = 100;

/// The display name for a Synapse device created by a sign-in through
/// `client_id`: the client's registered `client_name` (RFC 7591), else the
/// client id itself.
///
/// Never a fixed brand. Every client used to get "Element Web" (or "Element
/// X" on the device-code path), so an agent's or any other client's session
/// showed up in the user's device list under a client it was not. The
/// untagged `client_name` wins; a client that registered only language-tagged
/// names (`client_name#de`) gets the one with the lexicographically smallest
/// tag. The tagged names sit in a `HashMap`, so "the first one" would change
/// from one sign-in to the next.
pub(crate) fn device_display_name(client_id: &str, client: Option<&ClientEntry>) -> String {
    let registered = client
        .and_then(|c| c.metadata.client_name())
        .and_then(|names| {
            names.get(None).or_else(|| {
                names
                    .iter()
                    .filter_map(|(tag, name)| Some((tag?.as_ref(), name)))
                    .min_by_key(|(tag, _)| *tag)
                    .map(|(_, name)| name)
            })
        })
        .map(|name| name.trim())
        .filter(|name| !name.is_empty());
    registered
        .unwrap_or(client_id)
        .chars()
        .take(MAX_DEVICE_DISPLAY_NAME_CHARS)
        .collect()
}

/// Was this displayname written by US, or chosen by the USER?
///
/// `true` only for the two strings provisioning has ever seeded: the raw DID
/// (until 2026-09-10) and the bare localpart (2026-09-10 to 2026-09-11).
/// Byte-equality, deliberately — see the call site for why a fuzzier match is
/// the wrong direction, and `alias_migration_*` for the cases this pins.
///
/// A cleared or absent displayname is NOT this function's business: the caller
/// only reaches it with a value Synapse actually returned, because "the user
/// deliberately emptied their name" is precisely the state the 2026-08-02
/// live falsification caught this code clobbering.
fn provider_written_displayname(current: &str, did: &str, localpart: &str) -> bool {
    current == did || current == localpart
}

/// Best-effort publication of the provider-attested `io.inblock.did` profile field.
/// Shared by [`provision_synapse_account`] and [`provision_link_guest`] so both sign-in
/// paths publish the exact same signed assertion shape without duplicating signing or
/// outcome handling.
async fn publish_attested_did_field(
    did: &str,
    localpart: &str,
    synapse: &SynapseClient,
    server_name: &str,
    publication: &DidPublication<'_>,
) {
    let mxid = crate::synapse_client::matrix_user_id(localpart, server_name);
    // A proof that cannot be signed fails the write, never the sign-in:
    // writing `{did}` without a proof would replace a good proof with none,
    // and the field is re-asserted at the next sign-in anyway.
    let value = match crate::did_assertion::did_profile_value(
        publication.key,
        publication.issuer,
        did,
        &mxid,
        Utc::now().timestamp(),
    )
    .await
    {
        Ok(value) => value,
        Err(e) => {
            warn!(
                did = %did,
                %mxid,
                error = %e,
                "attested DID field NOT written: the proof could not be signed. The field \
                 keeps its current value and is re-asserted at the next sign-in"
            );
            return;
        }
    };
    match synapse
        .publish_did_field(localpart, server_name, &value)
        .await
    {
        Ok(PublishOutcome::Written) => info!(
            did = %did,
            %mxid,
            "published the attested DID profile field"
        ),
        // NOT `error!`: a known, bounded condition of a known-buggy
        // dependency (see SynapseClient::publish_did_field). It resolves by
        // itself once the pinned Synapse image is bumped past #19702.
        Ok(PublishOutcome::RowLessAccount) => warn!(
            did = %did,
            %mxid,
            "attested DID field not written: this account has no profile row \
             (element-hq/synapse#19702, confirmed by a profile-row probe). Retried \
             automatically at the next sign-in"
        ),
        Err(e) => warn!(
            did = %did,
            %mxid,
            error = %e,
            "publishing the attested DID profile field failed (non-fatal)"
        ),
    }
}

/// The ACCOUNT half of sign-in provisioning: create the Synapse account for a new identity
/// (with its alias), heal a row-less profile, migrate a provider-written displayname, and
/// publish the attested `io.inblock.did` field. It creates no device and arms no
/// cross-signing reset.
///
/// This is the ONE place the DID tier is published. [`provision_synapse_device`] calls it
/// before its device half; a generic-class sign-in calls it alone. Best-effort: it never
/// fails a sign-in.
///
/// **Loud failure + self-heal (2026-08-01 incident, discriminator corrected
/// 2026-08-02):** a `provision_user` failure at first sign-in used to be
/// logged at `warn!` and never retried, leaving the account with a Synapse
/// `users` row but no `profiles` row — permanently unable to set a
/// displayname (upstream Synapse #19702). A first-sign-in failure is now
/// logged at `error!`. For an *existing* account (the
/// `is_localpart_available == false` branch), if `server_name` is supplied
/// this also best-effort self-heals: it checks
/// `SynapseClient::has_profile_row` and, only when the row is confirmed
/// truly absent, re-runs `provision_user`. That confirmation is
/// errcode-discriminated (`M_UNKNOWN` = absent, everything else = present or
/// unknown/fail-safe) — a naive "404 = absent" check was live-falsified on
/// Synapse 1.154.0 (a row with a null displayname AND null avatar also
/// 404s) and clobbered a deliberately-cleared displayname before this fix.
/// See the table on `SynapseClient::has_profile_row`. The repair call itself
/// is currently inert on Synapse builds still affected by
/// element-hq/synapse#19702 (`set_displayname` 500s on a row-less account);
/// it self-activates once the deployment's Synapse image is bumped past that
/// fix — see the comment on the heal branch below. `server_name: None` (no
/// `SIWEOIDC_MATRIX_SERVER_NAME` configured) skips the check entirely,
/// preserving prior behavior for standalone deployments.
///
/// `localpart` is the value already decided by
/// [`crate::localpart::resolve_identity`] for this sign-in (grandfathered
/// legacy, already-migrated modern, or a genuinely new modern identity) — it
/// is the single source of truth here; this function does not (re)compute a
/// localpart from `did` itself. The `is_localpart_available` probe below is
/// therefore an idempotent re-confirmation of a decision already made by the
/// caller, not a fresh decision.
///
/// # The three identity tiers, and why they are separated here
///
/// | Tier | Value | Owner | Mutable | Where |
/// |---|---|---|---|---|
/// | alias | a display name | the **user** | yes, freely | Synapse `displayname` |
/// | MXID | `@{base36(sha256(did)[..10])}:{server}` | derived | no (no rename API) | Synapse `users` row |
/// | DID | `did:key:…` / `did:pkh:…` + provider signature | the **provider** | no | profile field `io.inblock.did` |
///
/// Until 2026-09-10 tiers 1 and 3 were **conflated**: `provision_user` was
/// called with `did` as its displayname argument, so a user's only published
/// DID lived in a field the user can rewrite at will (verified live — the ACL
/// probe's leg 5: `displayname` routes through `set_field` → `set_displayname`
/// and never reaches the guard that protects `io.inblock.did`). A consumer
/// reading displayname-as-a-DID could therefore be handed *somebody else's*
/// DID. Splitting the tiers is the security fix; the assertion below is what
/// makes the split checkable off-server.
///
/// `did_publication` carries the signing key and issuer for that third tier;
/// `None` disables publication entirely.
///
/// # Why this takes a `ResolvedIdentity` and not a `localpart: &str`
///
/// Because the localpart's PROVENANCE decides whether the DID tier may be
/// written at all, and a bare `&str` cannot carry it. `resolve_identity_or_legacy`
/// is infallible by design: on a probe error it GUESSES the legacy shape (the
/// correct fail-safe direction — see its doc). Before 2026-09-10 that guess
/// flowed in here as an anonymous string, and this function then re-probed,
/// found the guessed localpart free, provisioned it, and published a
/// **correctly-signed** assertion binding the user's DID to a brand-new WRONG
/// mxid — see [`crate::localpart::ResolvedIdentity::degraded`] for the full
/// scenario. Taking the whole struct makes it impossible to call this with a
/// localpart whose origin nobody stated, which is the only structural way to
/// stop a future third call site from reintroducing the bug.
pub async fn provision_synapse_account(
    did: &str,
    identity: &crate::localpart::ResolvedIdentity,
    synapse: &SynapseClient,
    server_name: Option<&str>,
    did_publication: Option<&DidPublication<'_>>,
) {
    let localpart = identity.localpart.as_str();
    // Tier 1. Derived here once and used by all three write paths below (first
    // sign-in, row-absent self-heal, provider-written migration) so they cannot
    // seed three different names for one account.
    let alias = siwx_oidc::alias::alias_for(did);

    match synapse.is_localpart_available(localpart).await {
        Ok(true) => {
            // ALIAS TIER SEED — a generated pseudonym, NEVER the DID.
            //
            // `provision_user`'s second argument is the user's *displayname*, a
            // user-writable field. Seeding it with the DID published a
            // provider-looking assertion into a surface any user can rewrite
            // (see the three-tier table above), so a consumer reading
            // displayname-as-identity could be handed someone else's DID. The
            // interim fix seeded the localpart, which was honest but
            // unreadable; `alias::alias_for` keeps the security property (the
            // string carries no DID and no key material, so it cannot be
            // mistaken for an identifier) and restores a name a human can say
            // out loud. It is deterministic in the DID, so the same person gets
            // the same name on any deployment, and non-empty, so Synapse still
            // creates the `profiles` row that keeps #19702 away from new
            // accounts. The user owns it from this moment on: it is written
            // ONCE, here, and never re-asserted.
            if let Err(e) = synapse.provision_user(localpart, &alias).await {
                error!(
                    did = %did,
                    error = %e,
                    "provision_user failed at first sign-in — account may be half-provisioned (no profile row); will retry at next login"
                );
            }
        }
        Ok(false) => {
            // Self-heal: re-check for the case where a PRIOR first-sign-in
            // provision_user call failed, leaving a `users` row but no
            // `profiles` row. Never runs when server_name is unavailable
            // (standalone deployments) and never overwrites an existing row
            // (see SynapseClient::has_profile_row's discriminator table —
            // corrected 2026-08-02 after a live falsification on Synapse
            // 1.154.0 where the original "any 404 = absent" premise clobbered
            // a deliberately-cleared displayname).
            //
            // Repair is currently INERT on Synapse builds affected by
            // element-hq/synapse#19702 (`_check_profile_size` crashes on a
            // row-less account): the has_profile_row check correctly detects
            // the absent row and this branch correctly re-calls
            // provision_user, but that MAS `set_displayname` call itself hits
            // the same upstream bug and 500s (traced live to
            // profile_handler.set_displayname -> profile.py:354). The
            // resulting `error!` line below is intentional per-login
            // observability, not a new failure mode — first-time provisioning
            // is unaffected (registration creates the row before
            // set_displayname is ever called). The heal becomes effective
            // automatically once the deployment's pinned Synapse image is
            // bumped past the upstream fix; no code change will be needed
            // here when that happens.
            //
            // Erasure note: `has_profile_row` also reads a GDPR-erased
            // account's purged row (see account::execute_action's
            // `io.inblock.account_erase`, which calls
            // `SynapseClient::deactivate_user(.., erase: true)`) as "truly
            // absent" by the same M_UNKNOWN discriminator. If an erased
            // account ever completed sign-in again, this would resurrect a
            // bare profile row (displayname = the generated alias, since 2026-09-11)
            // — accepted, since that reveals nothing beyond the mxid the caller
            // already presented to authenticate.
            if let Some(server_name) = server_name {
                match synapse.read_profile(localpart, server_name).await {
                    Ok(profile) if profile.row_present => {
                        // ALIAS-TIER MIGRATION. Rewrite the displayname only
                        // when it is byte-equal to a string WE wrote — the raw
                        // DID (pre-2026-09-10) or the bare localpart
                        // (2026-09-10..2026-09-11). Anything else, including an
                        // absent or cleared one, is the user's and is left
                        // alone.
                        //
                        // Byte-equal, never prefix or case-folded: the point of
                        // the test is "nothing but our own provisioning could
                        // have produced this exact string". A fuzzier match
                        // would eventually overwrite something a user chose,
                        // which is the failure the 2026-08-02 discriminator fix
                        // exists to prevent, and a missed migration costs only
                        // a stale name until the user edits it themselves.
                        //
                        // Migrating the DID case is the point: leaving it there
                        // does not create a new forgery path (a user could
                        // always set any displayname to any string) but it
                        // perpetuates the convention that displayname carries
                        // the DID, and that convention is what makes a naive
                        // consumer read it as an identity source at all.
                        if let Some(current) = profile.displayname.as_deref() {
                            if provider_written_displayname(current, did, localpart) {
                                info!(
                                    did = %did,
                                    "migrating a provider-written displayname to the generated alias"
                                );
                                if let Err(e) = synapse.provision_user(localpart, &alias).await {
                                    warn!(
                                        did = %did,
                                        error = %e,
                                        "alias migration failed — the old displayname stands; will retry at next login"
                                    );
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        warn!(
                            did = %did,
                            "existing account has no profile row — re-running provisioning (self-heal)"
                        );
                        // Same alias-tier seed as the first-sign-in branch
                        // above: the generated pseudonym, never the DID.
                        if let Err(e) = synapse.provision_user(localpart, &alias).await {
                            error!(
                                did = %did,
                                error = %e,
                                "provision_user self-heal retry failed — account remains half-provisioned (expected on Synapse builds still affected by element-hq/synapse#19702; resolves automatically once the pinned image is bumped)"
                            );
                        }
                    }
                    Err(e) => {
                        warn!(
                            did = %did,
                            error = %e,
                            "profile read failed — skipping self-heal and alias migration this login"
                        );
                    }
                }
            }
        }
        Err(e) => warn!("is_localpart_available check failed: {}", e),
    }

    // DID TIER — publish the provider-attested DID into the ACL-protected
    // profile field, on EVERY sign-in.
    //
    // # Why re-assert every time instead of only at provisioning
    //
    // This is the self-heal, and it is load-bearing rather than defensive. The
    // Synapse write-ACL we carry (a backport of element-hq/synapse#19980; see
    // `docs/audits/2026-09-10-msc4133-acl-probe.md`) is **prospective only**:
    // it refuses new user writes to this field but neither validates nor
    // migrates a value that was written BEFORE the denylist was applied.
    // Upstream has the identical gap, acknowledged in the PR's review thread
    // `r3783167037`. Re-asserting on every login closes it from the other side,
    // with no janitor process and no migration script: any account whose field
    // a user clobbered while the server was unprotected is corrected the next
    // time that user signs in. The write is idempotent, so the steady-state
    // cost is one PUT per login.
    //
    // # Best-effort, exactly like its neighbours
    //
    // Plan invariant 1: sign-in NEVER fails because of this feature. Every
    // outcome — including a 500 from a row-less account (#19702) — is logged
    // and dropped, the same contract `upsert_device` and
    // `allow_cross_signing_reset` have in `provision_synapse_device`.
    //
    // # No `server_name`, no publication
    //
    // The assertion binds an `mxid`, which cannot be built without the server
    // name, and an assertion binding a guessed mxid would be worse than none
    // (it would verify for nobody, or — far worse — for the wrong account on a
    // homeserver that later adopts that name). A standalone deployment with no
    // `SIWEOIDC_MATRIX_SERVER_NAME` therefore skips this entirely, exactly like
    // the self-heal branch above: degrade, never 500.
    //
    // # A GUESSED localpart is never asserted (2026-09-10 audit, D4)
    //
    // `identity.degraded` means `resolve_identity_or_legacy` could not reach
    // Synapse and fell back to the legacy shape. Everything ELSE in this
    // function stays best-effort on that guess — provisioning a possibly-wrong
    // account is recoverable, and refusing to provision would fail the login,
    // which invariant 1 forbids. Publication is the one step that is NOT
    // recoverable: it mints a durable, off-server, cryptographically valid
    // `{did, proof}` that a consumer is *supposed* to trust, and Synapse has no
    // rename API to undo the account it names. So the assertion is suppressed
    // and only the assertion.
    //
    // The asymmetry is the whole point: a wrong `upsert_device` is noise, a
    // wrong SIGNED assertion is a second account claiming the same DID with
    // provider authority behind it, indistinguishable to any verifier from the
    // real one. Publishing nothing is strictly better than publishing a
    // confident lie, and it costs one login of staleness because the write is
    // idempotent and unconditional on every subsequent healthy sign-in.
    if identity.degraded {
        warn!(
            did = %did,
            localpart = %localpart,
            "attested DID field NOT asserted: identity resolution had DEGRADED (Synapse probe \
             failed, localpart is the fail-safe legacy guess). Publishing a signed assertion for \
             a guessed mxid could bind this DID to a duplicate account permanently. Re-asserted \
             automatically at the next healthy sign-in"
        );
    } else if let (Some(publication), Some(server_name)) = (did_publication, server_name) {
        publish_attested_did_field(did, localpart, synapse, server_name, publication).await;
    }
}

/// Provision a Synapse user+device for a DID. Best-effort: failures are logged
/// but never fail the auth flow. Idempotent: re-provisioning the same device_id
/// is a plain upsert that preserves the device's E2EE keys. Never deletes an
/// existing device (device teardown is explicit, see `compat` / account actions).
///
/// The account comes first: [`provision_synapse_account`] creates it, heals its profile and
/// publishes the attested DID field, and its doc holds the tier model and the self-heal
/// rules. `identity`, `server_name` and `did_publication` are handed to it unchanged. This
/// function adds the device half.
///
/// **Cross-signing reset arm (product 3B, 2026-07-25):** after upsert, always
/// best-effort `allow_cross_signing_reset` so a half-reset client can publish
/// replacement public keys without requiring a separate `/account` visit on
/// every recovery path. First-time bootstrap still relies on MSC3967 when no
/// master exists; this call is a no-op or soft-fail in that case and must not
/// fail sign-in. Explicit MSC4312 account reauth remains available and still
/// uses the honesty gate in `account.rs`.
///
/// `proposed_device_id`: the client-supplied device_id from the OAuth scope
/// (stable for Element Web and Element X). When `None`, a fresh `SIWX_{uuid}`
/// is minted.
///
/// `display_name` is the name a device CREATED by this sign-in gets
/// ([`device_display_name`]). An existing device keeps its name: the device is
/// upserted without one and named only when Synapse reports it created it (see
/// the upsert below).
///
/// The non-strict form, kept for tests: both production call sites (`sign_in`, the
/// device-code grant) call [`provision_synapse_device_with`] with SS4 flag 2's strictness.
#[cfg(test)]
pub async fn provision_synapse_device(
    did: &str,
    identity: &crate::localpart::ResolvedIdentity,
    synapse_client: Option<&SynapseClient>,
    display_name: &str,
    proposed_device_id: Option<&str>,
    server_name: Option<&str>,
    did_publication: Option<&DidPublication<'_>>,
) -> Option<String> {
    provision_synapse_device_with(
        did,
        identity,
        synapse_client,
        display_name,
        proposed_device_id,
        server_name,
        did_publication,
        false,
    )
    .await
    // Not strict: never `Err`.
    .ok()
    .flatten()
    .map(|device| device.id)
}

/// The Matrix device [`provision_synapse_device_with`] provisioned, and whether
/// that call created it (Synapse answered 201). Only a device the call created
/// may be deleted again when the sign-in then answers nothing: an existing one
/// belongs to the user.
struct ProvisionedDevice {
    id: String,
    created: bool,
}

/// [`provision_synapse_device`], failing closed when `strict` (SS4 flag 2, 8.27): a failed
/// `upsert_device` is `Err(())`, answered before the cross-signing reset window is armed.
/// Not `strict`, it is the warning it has always been and the device id is returned.
#[allow(clippy::too_many_arguments)]
async fn provision_synapse_device_with(
    did: &str,
    identity: &crate::localpart::ResolvedIdentity,
    synapse_client: Option<&SynapseClient>,
    display_name: &str,
    proposed_device_id: Option<&str>,
    server_name: Option<&str>,
    did_publication: Option<&DidPublication<'_>>,
    strict: bool,
) -> std::result::Result<Option<ProvisionedDevice>, ()> {
    let Some(synapse) = synapse_client else {
        return Ok(None);
    };
    let localpart = identity.localpart.as_str();
    let dev_id = resolve_device_id(proposed_device_id);
    debug!("provisioning device_id={} for did={}", dev_id, did);

    provision_synapse_account(did, identity, synapse, server_name, did_publication).await;

    // Upsert WITHOUT a name, then name the device only if this upsert created
    // it. Synapse overwrites an existing device's name whenever one is sent,
    // and a client may re-authenticate with its own device id for a device
    // the user renamed. Synapse's 201 is the one race-free signal that the
    // device is new: a separate "does it exist?" read could be overtaken by a
    // concurrent sign-in. Failing to name a new device is cosmetic.
    let mut created = false;
    match synapse.upsert_device(localpart, &dev_id).await {
        Ok(DeviceUpsert::Created) => {
            created = true;
            if let Err(e) = synapse
                .update_device_display_name(localpart, &dev_id, display_name)
                .await
            {
                warn!(device_id = %dev_id, error = %e, "naming the new device failed (non-fatal)");
            }
        }
        Ok(DeviceUpsert::AlreadyExisted) => {}
        Err(e) if strict => {
            warn!(
                device_fp = %siwx_oidc::redact::fingerprint(&dev_id),
                error = %e,
                "upsert_device failed; refusing the sign-in (no grant without a device)"
            );
            return Err(());
        }
        Err(e) => warn!("upsert_device failed: {}", e),
    }

    // 3B: arm reset window after every successful login provision (best-effort).
    if let Err(e) = synapse.allow_cross_signing_reset(localpart).await {
        warn!(
            did = %did,
            error = %e,
            "allow_cross_signing_reset after login provision failed (non-fatal)"
        );
    } else {
        info!(
            did = %did,
            "allow_cross_signing_reset armed after login provision"
        );
    }

    Ok(Some(ProvisionedDevice {
        id: dev_id,
        created,
    }))
}

const MEMBER_PROVISION_GUARD_CONTENDED_MSG: &str = "Sign-in is temporarily unavailable \
    because account provisioning is already in progress. Please try again shortly.";
const MEMBER_PROVISION_GUARD_UNAVAILABLE_MSG: &str =
    "Sign-in is temporarily unavailable. Please try again shortly.";

/// Run an ordinary (non-link-guest) provisioning closure under the shared Redis
/// reader-writer guard keyed on the DID's modern localpart (`link_guest:member_inflight:{lp}`).
///
/// - Multiple concurrent ordinary member logins share the guard without blocking each other.
/// - While `link_guest:prov_lock:{lp}` is held by an active plain-link guest provisioning,
///   acquiring the guard returns `Ok(false)` and this helper fails closed before `f` runs.
/// - Acquiring the guard atomically clears any lingering `link_guest:acct_checked:{lp}`
///   retry fence, and releasing it decrements the refcount (deleting the key at `<= 0`) and
///   defensively clears `link_guest:acct_checked:{lp}` on both `Ok` and `Err`.
async fn with_member_provision_guard<T, F, Fut>(
    db_client: &DBClientType,
    did: &str,
    path: &str,
    on_unavailable: impl FnOnce(&str) -> CustomError,
    f: F,
) -> Result<T, CustomError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, CustomError>>,
{
    let modern_lp = siwx_oidc::mxid::localpart_for(did);
    match db_client.begin_member_provision_guard(&modern_lp).await {
        Ok(true) => {}
        Ok(false) => {
            warn!(
                did = %did,
                path = path,
                "ordinary provisioning blocked by active link-guest provisioning lock"
            );
            return Err(on_unavailable(MEMBER_PROVISION_GUARD_CONTENDED_MSG));
        }
        Err(e) => {
            warn!(
                did = %did,
                path = path,
                error = %e,
                "ordinary provisioning failed to acquire member provisioning guard"
            );
            return Err(on_unavailable(MEMBER_PROVISION_GUARD_UNAVAILABLE_MSG));
        }
    }
    let res = f().await;
    if let Err(e) = db_client.end_member_provision_guard(&modern_lp).await {
        warn!(
            did = %did,
            path = path,
            error = %e,
            "ordinary provisioning failed to release member provisioning guard (expires on its own)"
        );
    }
    res
}

/// Fail-closed provisioning for a plain-link meeting guest
/// (`user_type = io.inblock.link_guest`).
///
/// Kept deliberately separate from [`provision_synapse_account`]:
/// - Serialized per localpart via an atomic Redis reader-writer guard
///   (`link_guest:prov_lock:{localpart}` vs `link_guest:member_inflight:{localpart}`) so
///   concurrent tabs never race on account creation, ordinary member provisioning and
///   link-guest provisioning mutually exclude each other, and concurrent `/guest/redeem`
///   calls see the lock atomically in Redis and refuse with `did_in_use`.
/// - `user_type` is written ONLY at account creation (or on retry of this server's own
///   half-created account guarded by `link_guest:acct_checked:{localpart}`), strictly
///   BEFORE any device is upserted and BEFORE any authorization code is issued.
/// - Any pre-existing untagged account, legacy-localpart account, deactivated account,
///   admin/appservice account, or account with another `user_type` (such as
///   `io.inblock.guest`) is refused with an `access_denied` authorization redirect so the
///   client forgets the stale guest keypair and starts fresh.
/// - Any missing homeserver config, lock contention, or upstream/Redis fault fails closed
///   with a `temporarily_unavailable` authorization redirect and issues no code.
#[allow(clippy::too_many_arguments)]
async fn provision_link_guest(
    did: &str,
    db_client: &DBClientType,
    synapse_client: Option<&SynapseClient>,
    server_name: Option<&str>,
    did_publication: Option<&DidPublication<'_>>,
    proposed_device_id: Option<&str>,
    request: &AuthorizationRequest,
    redirect_uri: &RedirectUrl,
    client: &ClientEntry,
) -> Result<(String, Option<String>), CustomError> {
    let access_denied = |msg: &str| {
        sign_in_refusal_redirect(
            redirect_uri,
            request,
            CoreAuthErrorResponseType::AccessDenied,
            msg,
        )
    };
    let unavailable = |msg: &str| {
        sign_in_refusal_redirect(
            redirect_uri,
            request,
            CoreAuthErrorResponseType::TemporarilyUnavailable,
            msg,
        )
    };

    let (Some(synapse), Some(server_name)) = (synapse_client, server_name) else {
        warn!("link-guest sign-in: homeserver or matrix_server_name is not configured");
        return Err(unavailable(
            "Guest sign-in is temporarily unavailable because the homeserver is not configured.",
        ));
    };

    let resolved = match crate::localpart::resolve_identity(did, Some(synapse)).await {
        Ok(resolved) => resolved,
        Err(e) => {
            warn!(
                did = %did,
                error = %e,
                "link-guest sign-in: identity resolution failed"
            );
            return Err(unavailable(
                "Guest sign-in is temporarily unavailable. Please try again shortly.",
            ));
        }
    };

    let modern = siwx_oidc::mxid::localpart_for(did);
    if resolved.localpart != modern {
        warn!(
            did = %did,
            "link-guest sign-in: refusing legacy-localpart account"
        );
        return Err(access_denied(
            "This guest identity cannot be used. Please reload to start a fresh guest session.",
        ));
    }
    let localpart = resolved.localpart;
    let alias = siwx_oidc::alias::alias_for(did);

    let lock_token = Uuid::new_v4().simple().to_string();
    match db_client
        .acquire_link_guest_prov_lock(&localpart, &lock_token)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            warn!(
                did = %did,
                "link-guest sign-in: provisioning lock contended for localpart"
            );
            return Err(unavailable(
                "Guest sign-in is already in progress. Please try again shortly.",
            ));
        }
        Err(e) => {
            warn!(
                did = %did,
                error = %e,
                "link-guest sign-in: failed to acquire provisioning lock"
            );
            return Err(unavailable(
                "Guest sign-in is temporarily unavailable. Please try again shortly.",
            ));
        }
    }

    let provision_res: Result<(), CustomError> = async {
        // Re-check under the provisioning lock to close the cross-path TOCTOU window
        // against a concurrent invite-guest `/guest/redeem` (which checks prov_lock
        // atomically in Redis).
        if let Err(e) = refuse_guest_did(db_client, did).await {
            return Err(match e {
                CustomError::ServiceUnavailable(_) => unavailable(
                    "Guest sign-in is temporarily unavailable. Please try again shortly.",
                ),
                other => other,
            });
        }

        let existing = match synapse.admin_get_user(&localpart, server_name).await {
            Ok(row) => row,
            Err(e) => {
                warn!(
                    did = %did,
                    error = %e,
                    "link-guest sign-in: admin_get_user failed"
                );
                return Err(unavailable(
                    "Guest sign-in is temporarily unavailable. Please try again shortly.",
                ));
            }
        };

        match existing {
            Some(row) if row.deactivated => {
                warn!(
                    did = %did,
                    "link-guest sign-in: refusing deactivated account"
                );
                return Err(access_denied(
                    "This guest account has been deactivated. Please reload to start a fresh guest session.",
                ));
            }
            Some(row) if row.admin || row.appservice_id.is_some() => {
                warn!(
                    did = %did,
                    admin = row.admin,
                    appservice = row.appservice_id.is_some(),
                    "link-guest sign-in: refusing privileged or appservice account"
                );
                return Err(access_denied("This identity cannot be used as a guest."));
            }
            Some(row)
                if row.user_type.as_deref() == Some(crate::guest::handoff::LINK_GUEST_USER_TYPE) =>
            {
                // Returning link guest: account already exists with the link-guest marker.
            }
            Some(row) if row.user_type.is_none() => {
                match db_client.is_link_guest_acct_checked(&localpart).await {
                    Ok(true) => {
                        // Own half-made retry after a failure between provision_user and
                        // admin_put_user(user_type).
                        if let Err(e) = synapse.provision_user(&localpart, &alias).await {
                            warn!(
                                did = %did,
                                error = %e,
                                "link-guest sign-in: retry provision_user failed"
                            );
                            return Err(unavailable(
                                "Guest sign-in is temporarily unavailable. Please try again shortly.",
                            ));
                        }
                        if let Err(e) = synapse
                            .admin_put_user(
                                &localpart,
                                server_name,
                                "user_type",
                                &serde_json::json!({
                                    "user_type": crate::guest::handoff::LINK_GUEST_USER_TYPE
                                }),
                            )
                            .await
                        {
                            warn!(
                                did = %did,
                                error = %e,
                                "link-guest sign-in: retry admin_put_user(user_type) failed"
                            );
                            return Err(unavailable(
                                "Guest sign-in is temporarily unavailable. Please try again shortly.",
                            ));
                        }
                        if let Err(e) = db_client.clear_link_guest_acct_checked(&localpart).await {
                            warn!(
                                did = %did,
                                error = %e,
                                "link-guest sign-in: clearing acct_checked failed (expires on its own)"
                            );
                        }
                    }
                    Ok(false) => {
                        warn!(
                            did = %did,
                            "link-guest sign-in: refusing existing untagged account"
                        );
                        return Err(access_denied(
                            "This guest identity is already registered. Please reload to start a fresh guest session.",
                        ));
                    }
                    Err(e) => {
                        warn!(
                            did = %did,
                            error = %e,
                            "link-guest sign-in: acct_checked lookup failed"
                        );
                        return Err(unavailable(
                            "Guest sign-in is temporarily unavailable. Please try again shortly.",
                        ));
                    }
                }
            }
            Some(row) => {
                warn!(
                    did = %did,
                    user_type = ?row.user_type,
                    "link-guest sign-in: refusing account with incompatible user_type"
                );
                return Err(access_denied(
                    "This identity cannot be used as a link guest.",
                ));
            }
            None => {
                if let Err(e) = db_client.mark_link_guest_acct_checked(&localpart).await {
                    warn!(
                        did = %did,
                        error = %e,
                        "link-guest sign-in: mark_link_guest_acct_checked failed"
                    );
                    return Err(unavailable(
                        "Guest sign-in is temporarily unavailable. Please try again shortly.",
                    ));
                }
                if let Err(e) = synapse.provision_user(&localpart, &alias).await {
                    warn!(
                        did = %did,
                        error = %e,
                        "link-guest sign-in: provision_user failed"
                    );
                    return Err(unavailable(
                        "Guest sign-in is temporarily unavailable. Please try again shortly.",
                    ));
                }
                if let Err(e) = synapse
                    .admin_put_user(
                        &localpart,
                        server_name,
                        "user_type",
                        &serde_json::json!({
                            "user_type": crate::guest::handoff::LINK_GUEST_USER_TYPE
                        }),
                    )
                    .await
                {
                    warn!(
                        did = %did,
                        error = %e,
                        "link-guest sign-in: admin_put_user(user_type) failed"
                    );
                    return Err(unavailable(
                        "Guest sign-in is temporarily unavailable. Please try again shortly.",
                    ));
                }
                if let Err(e) = db_client.clear_link_guest_acct_checked(&localpart).await {
                    warn!(
                        did = %did,
                        error = %e,
                        "link-guest sign-in: clearing acct_checked failed (expires on its own)"
                    );
                }
            }
        }

        Ok(())
    }
    .await;

    let _ = db_client
        .release_link_guest_prov_lock(&localpart, &lock_token)
        .await;

    provision_res?;

    if let Some(publication) = did_publication {
        publish_attested_did_field(did, &localpart, synapse, server_name, publication).await;
    }

    let dev_id = resolve_device_id(proposed_device_id);
    let device_name = device_display_name(&request.client_id, Some(client));
    match synapse.upsert_device(&localpart, &dev_id).await {
        Ok(DeviceUpsert::Created) => {
            if let Err(e) = synapse
                .update_device_display_name(&localpart, &dev_id, &device_name)
                .await
            {
                warn!(
                    device_fp = %siwx_oidc::redact::fingerprint(&dev_id),
                    error = %e,
                    "link-guest sign-in: naming the new device failed (non-fatal)"
                );
            }
        }
        Ok(DeviceUpsert::AlreadyExisted) => {}
        Err(e) => {
            warn!(
                device_fp = %siwx_oidc::redact::fingerprint(&dev_id),
                error = %e,
                "link-guest sign-in: upsert_device failed; refusing sign-in (no grant without a device)"
            );
            return Err(unavailable(DEVICE_PROVISIONING_UNAVAILABLE_MSG));
        }
    }

    if let Err(e) = synapse.allow_cross_signing_reset(&localpart).await {
        warn!(
            did = %did,
            error = %e,
            "link-guest sign-in: allow_cross_signing_reset failed (non-fatal)"
        );
    }

    Ok((localpart, Some(dev_id)))
}

/// What `/authorize` (as an `invalid_scope` redirect) and `/sign_in` (as a 400) tell a
/// generic-class client whose request grants it no `openid`.
const GENERIC_OPENID_REQUIRED_MSG: &str = "This client must request the openid scope.";

/// What `sign_in` answers (a 400, as for an invalid scope) when the scope proposes a device
/// id the account held before its guest claim (GP-CLM-26).
const PRE_CLAIM_DEVICE_REFUSED_MSG: &str =
    "The requested device id cannot be used for this account. Choose another device.";

/// What `sign_in` (as an `invalid_scope` redirect to the bound redirect_uri) and the
/// device-code grant (as its `invalid_scope` JSON error) tell a Matrix-class client whose
/// scope proposes a device id siwx-oidc deleted while SS4 flag 2 was on (8.1).
pub(crate) const DELETED_DEVICE_REFUSED_MSG: &str = "The requested device id was signed out \
     and cannot be used again. Sign in with a new device id.";

/// What `sign_in` (as a `temporarily_unavailable` redirect) and the device-code grant (as
/// its `temporarily_unavailable` JSON error) tell the client under SS4 flag 2 (8.27) when
/// the homeserver could not provision the session's device: no grant is issued without a
/// Synapse device.
pub(crate) const DEVICE_PROVISIONING_UNAVAILABLE_MSG: &str = "Sign-in is temporarily \
     unavailable because the homeserver could not set up this device. Please try again shortly.";

/// What `sign_in` tells the client (as a `temporarily_unavailable` redirect, SS4 flag 2,
/// 8.27) when a device check before provisioning (the pre-claim list, the deleted-id
/// marker) could not be read: it fails closed, no code is issued.
pub(crate) const DEVICE_CHECK_UNAVAILABLE_MSG: &str = "Sign-in is temporarily unavailable \
     because the requested device id could not be checked. Please try again shortly.";

/// SS4 flag 2 (8.12): whether `device_id` carries a deleted-id marker for the account of
/// `did`. Both localparts a DID can hold are asked (the legacy and the modern one; a
/// guest's is the modern one), so no homeserver probe is needed and the check can run
/// before the deactivation gate. Two `EXISTS`; a Redis error is an error (fail closed).
async fn device_id_was_deleted(
    db_client: &DBClientType,
    did: &str,
    device_id: &str,
) -> Result<bool> {
    let legacy = siwx_oidc::mxid::legacy_localpart(did);
    if db_client.is_deleted_device(&legacy, device_id).await? {
        return Ok(true);
    }
    let modern = siwx_oidc::mxid::localpart_for(did);
    Ok(modern != legacy && db_client.is_deleted_device(&modern, device_id).await?)
}

/// A `sign_in` refusal as the authorization error response (RFC 6749 4.1.2.1): a 303 to
/// the redirect_uri `/authorize` bound, never an issuer page, carrying `error`,
/// `error_description` and the bound `state`, in the fragment when the request asked for
/// `response_mode=fragment` (as the success redirect does). No `iss`: the `/authorize`
/// error redirects add none. Used under SS4 flag 2 only.
fn sign_in_refusal_redirect(
    redirect_uri: &RedirectUrl,
    request: &AuthorizationRequest,
    error: CoreAuthErrorResponseType,
    description: &str,
) -> CustomError {
    authorization_error_redirect(
        redirect_uri,
        request.response_mode.as_deref(),
        error,
        description,
        Some(&request.state),
    )
}

/// The authorization error response (RFC 6749 4.1.2.1) to `redirect_uri`, which the caller
/// has validated: `error`, `error_description` and `state` when there is one, in the
/// fragment for `response_mode=fragment` and in the query otherwise. No `iss`.
fn authorization_error_redirect(
    redirect_uri: &RedirectUrl,
    response_mode: Option<&str>,
    error: CoreAuthErrorResponseType,
    description: &str,
    state: Option<&str>,
) -> CustomError {
    let mut url = redirect_uri.url().clone();
    if response_mode == Some("fragment") {
        let mut fragment = url::form_urlencoded::Serializer::new(String::new());
        fragment
            .append_pair("error", error.as_ref())
            .append_pair("error_description", description);
        if let Some(state) = state {
            fragment.append_pair("state", state);
        }
        url.set_fragment(Some(&fragment.finish()));
    } else {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("error", error.as_ref())
            .append_pair("error_description", description);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
    }
    CustomError::Redirect(url.to_string())
}

/// The `error_description` of the redirect [`expired_sign_in`] answers.
pub(crate) const SIGN_IN_TIMED_OUT_MSG: &str = "The sign-in timed out. Start it again.";

/// What `/sign_in` answers when its login session is gone ([`CustomError::LoginSessionExpired`]).
///
/// The request `/authorize` bound went with the session, so this reads the parameters the
/// login page repeats on its `/sign_in` link (`client_id`, `redirect_uri`, `state`,
/// `response_mode`; the first of each counts), for one purpose: when `client_id` names a
/// registered client and `redirect_uri` is one of its registered redirect URIs, matched as
/// `/authorize` matches it, the answer is the `access_denied` error redirect there with that
/// `state`, so the client can offer a new sign-in. The client checks the `state` against
/// its own, as for any authorization response. Anything else (a parameter missing, an
/// unknown client, an unregistered redirect URI, a failed client lookup) gets the timed-out
/// page, which reflects no input and links nowhere. Issues no code and writes nothing.
pub async fn expired_sign_in(query: Option<&str>, db_client: &DBClientType) -> CustomError {
    let (mut client_id, mut redirect_uri, mut state, mut response_mode) = (None, None, None, None);
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        let slot = match name.as_ref() {
            "client_id" => &mut client_id,
            "redirect_uri" => &mut redirect_uri,
            "state" => &mut state,
            "response_mode" => &mut response_mode,
            _ => continue,
        };
        slot.get_or_insert_with(|| value.into_owned());
    }
    let (Some(client_id), Some(redirect_uri)) = (client_id, redirect_uri) else {
        return CustomError::LoginSessionExpired;
    };
    let Ok(redirect_uri) = RedirectUrl::new(redirect_uri) else {
        return CustomError::LoginSessionExpired;
    };
    let client = match db_client.get_client(client_id.clone()).await {
        Ok(Some(client)) => client,
        Ok(None) => return CustomError::LoginSessionExpired,
        Err(e) => {
            warn!(error = %e, "expired sign-in: client lookup failed, showing the timed-out page");
            return CustomError::LoginSessionExpired;
        }
    };
    if !redirect_uri_is_registered(&client, &redirect_uri) {
        return CustomError::LoginSessionExpired;
    }
    info!(client_id = %client_id, "sign_in: login session expired, error redirect to the client");
    authorization_error_redirect(
        &redirect_uri,
        response_mode.as_deref(),
        CoreAuthErrorResponseType::AccessDenied,
        SIGN_IN_TIMED_OUT_MSG,
        state.as_deref().filter(|s| !s.is_empty()),
    )
}

/// The 503 a generic-class sign-in answers when the homeserver cannot confirm the account.
const GENERIC_IDENTITY_UNAVAILABLE_MSG: &str = "Sign-in is temporarily unavailable \
     because the homeserver could not confirm this account. Please try again shortly.";

/// The localpart for a generic-class sign-in: the FALLIBLE `resolve_identity`, never the
/// legacy guess. A Matrix sign-in degrades to the guess so an existing user is never
/// severed from their account; a generic client's localpart becomes a mailbox address
/// that can never be taken back, so there the guess is the worse failure, and a fault is
/// a 503. With no homeserver configured there is nothing to ask: `resolve_identity` then
/// answers the legacy localpart, which never gets a mailbox address.
async fn resolve_generic_identity(
    did: &str,
    synapse_client: Option<&SynapseClient>,
) -> Result<crate::localpart::ResolvedIdentity, CustomError> {
    crate::localpart::resolve_identity(did, synapse_client)
        .await
        .map_err(|e| {
            warn!(
                did = %did,
                error = %e,
                "generic sign-in: identity resolution failed; refusing instead of guessing"
            );
            CustomError::ServiceUnavailable(GENERIC_IDENTITY_UNAVAILABLE_MSG.to_string())
        })
}

#[cfg(test)]
tokio::task_local! {
    /// Test seam: `sign_in` signals the first `Notify` once provisioning is done and waits
    /// for the second before it samples the authentication time.
    pub(crate) static AFTER_PROVISIONING_FOR_TEST: std::sync::Arc<(
        tokio::sync::Notify,
        tokio::sync::Notify,
    )>;
}

/// Outcome of a completed [`sign_in`].
#[derive(Debug)]
pub struct SignInOutcome {
    /// Redirect target carrying the authorization code and bound state.
    pub redirect_url: Url,
    /// Authenticated DID.
    pub did: String,
    /// `true` when this sign-in completed the plain-link guest flow
    /// (`user_type = io.inblock.link_guest`). The HTTP handler MUST NOT mint or
    /// overwrite the `siwx_user` passkey-picker cookie when this is `true`.
    pub is_link_guest: bool,
}

/// `did_publication` carries the provider's signing key + issuer for the
/// attested `io.inblock.did` profile field (see
/// [`provision_synapse_account`]). It is built by the axum handler, which is the
/// one place that holds both `AppState::signing_key` and `config.base_url`;
/// `None` disables publication.
#[allow(clippy::too_many_arguments)]
pub async fn sign_in(
    _base_url: &Url,
    allowed_did_methods: &[String],
    allowed_pkh_namespaces: &[String],
    cookies: headers::Cookie,
    db_client: &DBClientType,
    synapse_client: Option<&SynapseClient>,
    server_name: Option<&str>,
    did_publication: Option<&DidPublication<'_>>,
    guest_config: Option<&crate::config::Config>,
) -> Result<SignInOutcome, CustomError> {
    // No cookie and no session are the same fact: the login session expired.
    let Some(session_id) = cookies.get(SESSION_COOKIE_NAME) else {
        return Err(CustomError::LoginSessionExpired);
    };
    let Some(session_entry) = db_client.get_session(session_id.to_string()).await? else {
        return Err(CustomError::LoginSessionExpired);
    };

    // The request this sign-in completes, as `/authorize` bound it. Checked
    // before the session is spent.
    let request = bound_request(&session_entry)?;
    let redirect_uri = RedirectUrl::new(request.redirect_uri.clone())
        .map_err(|e| anyhow!("bound redirect_uri does not parse: {}", e))?;

    // RFC 8707: the resource this request is bound to, as the settings name it now. One
    // taken out of them since, or one that no longer allows this client, goes back to the
    // app before the session is spent. `None` for an ordinary request and without a
    // configuration (tests only).
    let receiver = match (request.resource.as_deref(), guest_config) {
        (Some(uri), Some(config)) => {
            let refuse = |error, description| {
                sign_in_refusal_redirect(&redirect_uri, &request, error, description)
            };
            let Some(receiver) = configured_resources(config)?.find(uri).cloned() else {
                return Err(refuse(
                    CoreAuthErrorResponseType::Extension(INVALID_TARGET.to_string()),
                    UNKNOWN_RESOURCE_MSG,
                ));
            };
            if !receiver.allows(&request.client_id) {
                return Err(refuse(
                    CoreAuthErrorResponseType::UnauthorizedClient,
                    APP_NOT_ALLOWED_MSG,
                ));
            }
            Some(receiver)
        }
        _ => None,
    };
    // A resource with a sentence: the page must have been told it in this very
    // session. Checked before the session is spent.
    if receiver.as_ref().is_some_and(|r| r.sentence.is_some())
        && !cookies
            .get(TOLD_COOKIE_NAME)
            .is_some_and(|told| constant_time_eq(told, &told_value(&session_entry.secret)))
    {
        return Err(sign_in_refusal_redirect(
            &redirect_uri,
            &request,
            CoreAuthErrorResponseType::TemporarilyUnavailable,
            NOT_TOLD_MSG,
        ));
    }
    let existing_only = receiver.is_some_and(|r| r.existing_only);

    // A session `/authorize` started for the guest marker is finished only by
    // `/guest/continue`, which writes `verified_did`. Checked before the session is
    // marked signed in, so a refusal burns nothing; the provisioning is further down,
    // where the Matrix class arm branches on `guest_id`.
    if session_entry.guest_id.is_some() {
        crate::guest::handoff::guest_sign_in_precheck(&session_entry)?;
    }

    // Atomically mark session as signed-in (prevents race-condition double sign-in).
    if !db_client
        .try_mark_session_signed_in(session_id.to_string())
        .await?
    {
        return Err(CustomError::BadRequest(
            "Session has already logged in".to_string(),
        ));
    }

    // -- Determine the authenticated DID --
    // Path A: Server-verified ceremony (WebAuthn). The DID was already verified
    //         by the ceremony endpoint and stored in the Redis session — trusted.
    //         Path A can NEVER trigger plain-link guest tagging (`is_link_guest = false`).
    // Path B: Client-set CAIP-122 cookie (existing wallet / did:key flow — untrusted, must verify).
    let (did, is_link_guest) = if let Some(ref verified_did) = session_entry.verified_did {
        info!("sign_in: server-verified did={}", verified_did);
        let did_method = find_did_method(verified_did)
            .ok_or_else(|| CustomError::BadRequest(format!("Unsupported DID: {}", verified_did)))?;
        if !allowed_did_methods
            .iter()
            .any(|m| m == did_method.method_name())
        {
            return Err(CustomError::BadRequest(format!(
                "DID method '{}' is not enabled on this server",
                did_method.method_name()
            )));
        }
        // Enforce pkh namespace allowlist (same check as CAIP-122 path).
        if did_method.method_name() == "pkh" {
            let namespace = verified_did
                .strip_prefix("did:pkh:")
                .and_then(|s| s.split(':').next())
                .unwrap_or("");
            if !allowed_pkh_namespaces.iter().any(|n| n == namespace) {
                return Err(CustomError::BadRequest(format!(
                    "did:pkh namespace '{namespace}' is not enabled on this server"
                )));
            }
        }
        (verified_did.clone(), false)
    } else {
        // Path B: CAIP-122 cookie verification
        let siwx_cookie: SiwxCookie = match cookies.get(SIWX_COOKIE_KEY) {
            Some(c) => serde_json::from_str(
                &decode(c).map_err(|e| anyhow!("Could not decode siwx cookie: {}", e))?,
            )
            .map_err(|e| anyhow!("Could not deserialize siwx cookie: {}", e))?,
            None => {
                return Err(anyhow!("No `siwx` cookie").into());
            }
        };

        let sig_hex = siwx_cookie
            .signature
            .strip_prefix("0x")
            .unwrap_or(&siwx_cookie.signature);
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| CustomError::BadRequest(format!("Bad signature: {}", e)))?;

        let did_method = find_did_method(&siwx_cookie.did).ok_or_else(|| {
            CustomError::BadRequest(format!("Unsupported DID: {}", siwx_cookie.did))
        })?;

        if !allowed_did_methods
            .iter()
            .any(|m| m == did_method.method_name())
        {
            return Err(CustomError::BadRequest(format!(
                "DID method '{}' is not enabled on this server",
                did_method.method_name()
            )));
        }
        if did_method.method_name() == "pkh" {
            let namespace = siwx_cookie
                .did
                .strip_prefix("did:pkh:")
                .and_then(|s| s.split(':').next())
                .unwrap_or("");
            if !allowed_pkh_namespaces.iter().any(|n| n == namespace) {
                return Err(CustomError::BadRequest(format!(
                    "did:pkh namespace '{namespace}' is not enabled on this server"
                )));
            }
        }

        info!("sign_in: did={}", siwx_cookie.did);
        let valid = did_method
            .verify(&siwx_cookie.did, &siwx_cookie.message, &sig_bytes)
            .map_err(|e| anyhow!("Verification error: {}", e))?;
        if !valid {
            return Err(CustomError::Unauthorized(
                "Signature verification failed".to_string(),
            ));
        }

        // M6: a guest DID does not sign in by signature on Path B.
        refuse_guest_did(db_client, &siwx_cookie.did).await?;

        let redirect_url = redirect_uri.url();
        let expected_domain = redirect_uri_domain(&redirect_uri);
        // Detect plain-link guest declaration from the signed CAIP-122 statement.
        // Non-guest messages keep the exact pre-existing Path B behavior (C1 lenient
        // enforce-if-present expiration) so older guest.html and headless agents work.
        let is_link_guest = if message_has_link_guest_statement(&siwx_cookie.message) {
            if did_method.method_name() != "key" {
                return Err(CustomError::BadRequest(
                    "Guest sign-in requires a did:key identity".to_string(),
                ));
            }
            validate_link_guest_caip122(
                &siwx_cookie.message,
                &expected_domain,
                &siwx_cookie.did,
                redirect_url,
                &session_entry.siwe_nonce,
                Utc::now(),
            )?;
            true
        } else {
            let msg_nonce = extract_nonce(&siwx_cookie.message)
                .ok_or_else(|| anyhow!("Nonce not found in CAIP-122 message"))?;
            if msg_nonce != session_entry.siwe_nonce {
                return Err(CustomError::BadRequest("Nonce mismatch".to_string()));
            }

            if !extract_resources(&siwx_cookie.message)
                .iter()
                .any(|r| Url::parse(r).ok().as_ref() == Some(redirect_url))
            {
                // The client signed a message that binds no (or another) redirect
                // URI: its mistake, not a server fault.
                return Err(CustomError::BadRequest(
                    "Missing or mismatched resource in CAIP-122 message".to_string(),
                ));
            }

            // C1 (login path): enforce the message Expiration Time. The login
            // frontend already sets a 48h `expirationTime`, so this is server-only
            // and non-breaking. Only the wallet (Path B) CAIP-122 path is affected;
            // the WebAuthn (Path A) ceremony has no CAIP-122 message to expire.
            enforce_login_expiration(&siwx_cookie.message, Utc::now())?;
            false
        };

        (siwx_cookie.did, is_link_guest)
    };

    if is_link_guest && (session_entry.guest_id.is_some() || request.resource.is_some()) {
        return Err(CustomError::BadRequest(
            "Guest sign-in is not allowed for this authorization request".to_string(),
        ));
    }

    // GP-CLM-26: a claimed guest's pre-claim device ids stay refused. The device tombstone
    // lasts 900 s and Synapse keeps the device rows, so a login proposing one of those ids
    // after that would reuse a revoked device. Placed after the DID is proven and BEFORE
    // the deactivation gate and every other Synapse call. One cheap Redis read, only when
    // the scope proposes an id; an account without a guest record has no field, so an
    // ordinary account is unaffected. A Redis error fails closed (it hides whether a
    // record exists): a server error (under SS4 flag 2 a `temporarily_unavailable`
    // redirect) and no code is issued.
    // The charset rule (`device_id_is_valid`) is enforced here too, as a 400, though
    // `/authorize` already refused such a scope: a request bound before this check existed
    // must not slip a comma-bearing id past the list lookup below.
    // SS4 flag 2 (`guest_config` is the whole configuration; `None` only in tests): the
    // refusals below go back to the client as the authorization error response at the
    // bound redirect_uri (8.1, 8.11) instead of an issuer page with no exit, and so does a
    // device check that could not be read (8.27, `temporarily_unavailable`).
    let refuse_deleted_ids = guest_config.is_some_and(|c| c.refuse_deleted_device_ids);
    let redirect_refusals = refuse_deleted_ids || is_link_guest;
    let proposed_device_id = bound_device_id(request.scope.as_deref())?;
    // SS4 flag 2 (and plain-link guest): C2 step 3 (below) runs here instead, before the
    // first refusal, so an error redirect only ever goes to a redirect_uri the client's
    // registration still lists; a stale one gets the re-validation's issuer error. It reads
    // Redis only, so the refusals still come before the deactivation gate and every Synapse
    // call. Flag 2 off (on non-link-guest) keeps the re-validation where it was.
    let revalidated_client = if redirect_refusals {
        Some(validate_registered_redirect_uri(&request.client_id, &redirect_uri, db_client).await?)
    } else {
        None
    };
    if is_link_guest
        && revalidated_client
            .as_ref()
            .is_some_and(|c| c.class != ClientClass::Matrix)
    {
        return Err(CustomError::BadRequest(
            "Guest sign-in is only supported for Matrix clients".to_string(),
        ));
    }
    let check_unavailable = |what: &str, e: anyhow::Error| {
        warn!(error = %e, "sign_in: {what} device check failed; refusing the sign-in");
        sign_in_refusal_redirect(
            &redirect_uri,
            &request,
            CoreAuthErrorResponseType::TemporarilyUnavailable,
            DEVICE_CHECK_UNAVAILABLE_MSG,
        )
    };
    let refuse_pre_claim = || {
        warn!(did = %did, "sign_in: refused a pre-claim device id (GP-CLM-26)");
        if redirect_refusals {
            sign_in_refusal_redirect(
                &redirect_uri,
                &request,
                CoreAuthErrorResponseType::InvalidScope,
                PRE_CLAIM_DEVICE_REFUSED_MSG,
            )
        } else {
            CustomError::BadRequest(PRE_CLAIM_DEVICE_REFUSED_MSG.to_string())
        }
    };
    if let Some(proposed) = proposed_device_id.clone() {
        let pre_claim = match db_client.device_is_pre_claim_for_did(&did, &proposed).await {
            Ok(pre_claim) => pre_claim,
            Err(e) if redirect_refusals => return Err(check_unavailable("pre-claim", e)),
            Err(e) => return Err(e.into()),
        };
        if pre_claim {
            return Err(refuse_pre_claim());
        }
    }

    // SS4 flag 2 (8.1, 8.12): a device id siwx-oidc deleted while the flag was on is never
    // recreated (Synapse keeps a deleted device's cross-signing signature rows, which
    // shadow a fresh key upload under the same id). Placed with GP-CLM-26 and for the
    // same reasons: after the DID is proven, BEFORE the deactivation gate and every
    // Synapse call, so a refusal provisions nothing, issues no code and arms no
    // cross-signing reset; the login session is already spent. Matrix-class clients
    // only (a generic client's token holds no device). A Redis error fails closed, as a
    // `temporarily_unavailable` redirect.
    if refuse_deleted_ids {
        if let (Some(client), Some(proposed)) =
            (revalidated_client.as_ref(), proposed_device_id.as_deref())
        {
            let deleted = client.class == ClientClass::Matrix
                && match device_id_was_deleted(db_client, &did, proposed).await {
                    Ok(deleted) => deleted,
                    Err(e) => return Err(check_unavailable("deleted-id", e)),
                };
            if deleted {
                warn!(
                    security_event = "deleted_device_refused",
                    channel = "sign_in",
                    client_id = %request.client_id,
                    device_fp = %siwx_oidc::redact::fingerprint(proposed),
                    "sign_in: refused a deleted device id"
                );
                return Err(sign_in_refusal_redirect(
                    &redirect_uri,
                    &request,
                    CoreAuthErrorResponseType::InvalidScope,
                    DELETED_DEVICE_REFUSED_MSG,
                ));
            }
        }
    }

    // Deactivation gate. Synapse's delegated-auth path never checks
    // `users.deactivated` (zero references in `api/auth/mas.py`, 1.159.0) — it
    // trusts our introspection — and `is_localpart_available` reports a
    // deactivated user's localpart as *taken*, so without this a deactivated or
    // erased account signed straight back in and got a full session. Placed
    // after the DID is proven but BEFORE any provisioning, so a rejected
    // sign-in leaves no Synapse state behind.
    //
    // # This runs BEFORE `resolve_identity_or_legacy` below, DELIBERATELY
    //
    // The 2026-09-13 audit observed that because this gate fails closed on a
    // probe error, a PERSISTENT Synapse fault can never reach the
    // `resolve_identity_or_legacy` call ~20 lines down, and therefore never
    // reaches the `degraded` guard that suppresses DID publication (2026-09-10
    // audit, D4) — making that guard look like near-dead code on the login path.
    // The observation is correct and the ordering is still right. Do not swap
    // them to "make the guard reachable". `sign_in_deactivation_order_tests`
    // (a test module of this file) fails if the gate moves anywhere later in `sign_in`.
    //
    // Swapping them would not trade coverage for safety, it would build a live
    // deactivation BYPASS. `resolve_identity_or_legacy` is infallible by
    // construction: on a probe error it returns the fail-safe LEGACY localpart
    // with `degraded: true`. Feed that guess to the gate and, for a modern-only
    // account, `query_user(legacy_localpart)` answers 404 — which the gate reads
    // as `Ok(None)`, "no such account, nothing to reject" — and the deactivated
    // user signs in. That is not hypothetical: the two MAS probes are separate
    // routes, so a partial fault where `is_localpart_available` fails and
    // `query_user` answers is exactly the shape
    // `webauthn::tests::a_query_user_failure_is_a_probe_failure_not_a_deactivation`
    // models. This is why `reject_if_deactivated` calls the FALLIBLE
    // `resolve_identity` and refuses the guess — the same rule `resolve.rs`
    // follows, for the same reason.
    //
    // `degraded` is narrowed on this path, not dead. It still fires here when
    // the fault arrives BETWEEN the gate's probe and the resolution below (two
    // independent round trips — a flaky or mid-restart Synapse), which is
    // precisely the residual window a fail-closed gate cannot cover. And it is
    // fully exercised on the paths that have no gate in front of it: the
    // device-code grant in `token` (this file, `resolve_identity_or_legacy`
    // under `grant_type=device_code` — the deactivation gate for that flow ran
    // at APPROVAL time, in a different request, possibly minutes earlier), and
    // the cosmetic `detected_mxid` / `new_user` displays in
    // `axum_lib::detected_mxid_for` and `webauthn_authenticate_finish`.
    //
    // That window exists for a Matrix-class client only: a generic-class sign-in
    // resolves with the fallible `resolve_identity` and answers a fault in it
    // with a 503 (see the class match below).
    //
    // With SS4 flag 2 (8.27), and for a receiver with `account: "existing"` whatever that
    // flag says, the gate's refusals go back to the client as the authorization error
    // response at the bound redirect_uri: `access_denied` for a deactivated (or erased)
    // account, `temporarily_unavailable` when the gate could not decide. Every other
    // request gets the 401 and 503 issuer pages.
    if let Err(e) = crate::webauthn::reject_if_deactivated(synapse_client, &did).await {
        return Err(match e {
            CustomError::Unauthorized(msg) if redirect_refusals || existing_only => {
                sign_in_refusal_redirect(
                    &redirect_uri,
                    &request,
                    CoreAuthErrorResponseType::AccessDenied,
                    &msg,
                )
            }
            CustomError::ServiceUnavailable(msg) if redirect_refusals || existing_only => {
                sign_in_refusal_redirect(
                    &redirect_uri,
                    &request,
                    CoreAuthErrorResponseType::TemporarilyUnavailable,
                    &msg,
                )
            }
            other => other,
        });
    }

    // C2 Step 3: re-validate the bound redirect_uri against the client's
    // registered set before issuing the code. `authorize` matched it when it
    // bound the request; this re-check covers a registration that changed or
    // expired since, on BOTH the wallet (Path B) and WebAuthn (Path A) paths.
    // Path B additionally binds the redirect via the signed `Resources:` list
    // above. Under SS4 flag 2 it already ran, before the refusals.
    let client = match revalidated_client {
        Some(client) => client,
        None => {
            validate_registered_redirect_uri(&request.client_id, &redirect_uri, db_client).await?
        }
    };

    let (localpart, device_id) = match client.class {
        ClientClass::Matrix if session_entry.guest_id.is_some() => {
            // The guest branch (S4b): fence, fail-closed provisioning, marker, canonical
            // name, device, `active`. It issues no device or account any other way.
            let grant = crate::guest::handoff::provision_guest(
                guest_config,
                db_client,
                synapse_client,
                server_name,
                &session_entry,
                &request,
                &client,
                &did,
            )
            .await?;
            (grant.localpart, Some(grant.device_id))
        }
        // `account: "existing"`: nothing is written at the homeserver, and "no
        // account" is only ever its answer, never a fault of ours or of its.
        ClientClass::Matrix | ClientClass::Generic if existing_only => {
            let refuse = |error, description| {
                sign_in_refusal_redirect(&redirect_uri, &request, error, description)
            };
            let unavailable = || {
                refuse(
                    CoreAuthErrorResponseType::TemporarilyUnavailable,
                    GENERIC_IDENTITY_UNAVAILABLE_MSG,
                )
            };
            let synapse = synapse_client.ok_or_else(unavailable)?;
            let resolved = crate::localpart::resolve_identity(&did, Some(synapse))
                .await
                .map_err(|e| {
                    warn!(did = %did, error = %e, "sign_in: the account could not be looked up");
                    unavailable()
                })?;
            if resolved.is_new {
                return Err(refuse(
                    CoreAuthErrorResponseType::Extension(NO_ACCOUNT.to_string()),
                    NO_ACCOUNT_MSG,
                ));
            }
            (resolved.localpart, None)
        }
        ClientClass::Matrix | ClientClass::Generic if request.resource.is_some() => {
            // A request bound to a resource (RFC 8707) gets a token for that resource
            // and nothing of the homeserver's, whatever the client's class: the account
            // is provisioned (the grant is indexed by its localpart, so a revocation of
            // the user reaches it) and the DID published, but no device is upserted and
            // no cross-signing reset armed. The localpart comes from the fallible
            // resolver: a guessed one would index the grant under a name the user's
            // revocation never names.
            with_member_provision_guard(
                db_client,
                &did,
                "sign_in(resource)",
                |msg| CustomError::ServiceUnavailable(msg.to_string()),
                || async {
                    let resolved = resolve_generic_identity(&did, synapse_client).await?;
                    if let Some(synapse) = synapse_client {
                        provision_synapse_account(
                            &did,
                            &resolved,
                            synapse,
                            server_name,
                            did_publication,
                        )
                        .await;
                    }
                    Ok((resolved.localpart, None))
                },
            )
            .await?
        }
        ClientClass::Matrix if is_link_guest => {
            provision_link_guest(
                &did,
                db_client,
                synapse_client,
                server_name,
                did_publication,
                proposed_device_id.as_deref(),
                &request,
                &redirect_uri,
                &client,
            )
            .await?
        }
        ClientClass::Matrix => {
            let device_name = device_display_name(&request.client_id, Some(&client));

            with_member_provision_guard(
                db_client,
                &did,
                "sign_in(matrix)",
                |msg| {
                    if refuse_deleted_ids {
                        sign_in_refusal_redirect(
                            &redirect_uri,
                            &request,
                            CoreAuthErrorResponseType::TemporarilyUnavailable,
                            msg,
                        )
                    } else {
                        CustomError::ServiceUnavailable(msg.to_string())
                    }
                },
                || async {
                    // Extract a client-proposed device_id from the bound request's scope (if any).
                    // Validated (and the pre-claim check made) before the deactivation gate.
                    // Resolve ONCE (grandfathering decision), and reuse the result as the
                    // single source of truth for both provisioning and the CodeEntry the
                    // eventual /token exchange reads back. Best-effort: a Synapse hiccup here
                    // must not fail sign-in, so an error degrades to the legacy localpart
                    // (never the modern one; see resolve_identity_or_legacy's fail-safe
                    // direction) exactly like the pre-existing degraded-provisioning path.
                    //
                    // ORDERING (2026-09-13 audit): `reject_if_deactivated` above has already
                    // failed closed on a persistent probe error, so on THIS path the `degraded`
                    // fallback covers only the residual window: a fault arriving between that
                    // gate's probe and this one. That is deliberate and must not be "fixed" by
                    // reordering: the full argument, including the deactivation bypass a swap
                    // would open and the paths that do exercise `degraded` freely, is at the
                    // gate's call site above.
                    let resolved =
                        crate::localpart::resolve_identity_or_legacy(&did, synapse_client).await;
                    // SS4 flag 2 (8.27): no grant without a Synapse device. A failed upsert
                    // answers `temporarily_unavailable` before the cross-signing reset window is
                    // armed and before a code exists; flag 2 off keeps today's warning.
                    let provision_result = provision_synapse_device_with(
                        &did,
                        &resolved,
                        synapse_client,
                        &device_name,
                        proposed_device_id.as_deref(),
                        server_name,
                        did_publication,
                        refuse_deleted_ids,
                    )
                    .await;
                    let device_id = provision_result
                        .map_err(|()| {
                            sign_in_refusal_redirect(
                                &redirect_uri,
                                &request,
                                CoreAuthErrorResponseType::TemporarilyUnavailable,
                                DEVICE_PROVISIONING_UNAVAILABLE_MSG,
                            )
                        })?
                        .map(|device| device.id);
                    Ok((resolved.localpart, device_id))
                },
            )
            .await?
        }
        ClientClass::Generic => {
            // The scope first: checking it has no side effects. `/authorize` asked the
            // same of the request, so this catches only a client whose policy changed
            // since, before an account is created that no code will ever redeem.
            client_policy::grant_for(&client, request.scope.as_deref().unwrap_or(""))
                .ok_or_else(|| CustomError::BadRequest(GENERIC_OPENID_REQUIRED_MSG.to_string()))?;
            with_member_provision_guard(
                db_client,
                &did,
                "sign_in(generic)",
                |msg| CustomError::ServiceUnavailable(msg.to_string()),
                || async {
                    // The gate above covers a fault it sees; the fallible resolver here covers one
                    // that arrives after it, which the Matrix branch answers with the legacy guess.
                    let resolved = resolve_generic_identity(&did, synapse_client).await?;
                    if let Some(synapse) = synapse_client {
                        provision_synapse_account(
                            &did,
                            &resolved,
                            synapse,
                            server_name,
                            did_publication,
                        )
                        .await;
                    }
                    // No device and no cross-signing reset: a generic client's token is not a
                    // Matrix session, so there is nothing for either to belong to.
                    Ok((resolved.localpart, None))
                },
            )
            .await?
        }
    };

    #[cfg(test)]
    if let Ok(gate) = AFTER_PROVISIONING_FOR_TEST.try_with(std::sync::Arc::clone) {
        let (reached, proceed) = &*gate;
        reached.notify_one();
        proceed.notified().await;
    }

    let auth_ms = db_client.server_time_ms().await?;
    // The sample above must come before this re-check. A claim that commits after
    // the re-check plants its device tombstone at Redis `TIME` at or after
    // `auth_ms`, which the grant script refuses at the exchange; a claim that
    // committed before the re-check is caught here. Sampling after the re-check
    // reopens that window.
    if let Some(device) = device_id.as_deref() {
        match db_client.device_is_pre_claim_for_did(&did, device).await {
            Ok(true) => return Err(refuse_pre_claim()),
            Ok(false) => {}
            Err(e) if redirect_refusals => return Err(check_unavailable("pre-claim", e)),
            Err(e) => return Err(e.into()),
        }
    }

    let code_entry = CodeEntry {
        did: did.clone(),
        nonce: request.nonce.clone(),
        exchange_count: 0,
        client_id: request.client_id.clone(),
        // The authentication, from Redis `TIME` like every lifetime deadline
        // (I6); the grant's absolute expiry counts from it.
        auth_time: chrono::DateTime::<Utc>::from_timestamp_millis(auth_ms)
            .ok_or_else(|| anyhow!("Redis TIME out of range"))?,
        code_challenge: Some(request.code_challenge.clone()),
        code_challenge_method: Some("S256".to_string()),
        localpart: Some(localpart),
        device_id,
        scope: request.scope.clone(),
        client_class: Some(client.class),
        resource: request.resource.clone(),
    };

    let code = Uuid::new_v4();
    db_client.set_code(code.to_string(), code_entry).await?;

    let mut url = redirect_uri.url().clone();
    if request.response_mode.as_deref() == Some("fragment") {
        // matrix-js-sdk v42 requested `response_mode=fragment` on /authorize
        // (round-tripped here via the login SPA) and reads the authorization
        // response ONLY from the URL fragment. ALL response params go in the
        // fragment; any query the registered redirect_uri already carries stays
        // untouched with nothing appended to it.
        let fragment = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("code", &code.to_string())
            .append_pair("state", &request.state)
            .finish();
        url.set_fragment(Some(&fragment));
    } else {
        url.query_pairs_mut().append_pair("code", &code.to_string());
        url.query_pairs_mut().append_pair("state", &request.state);
    }
    // Surface the resolved DID alongside the redirect so the HTTP handler can mint
    // the opaque login user-session cookie ONLY on this success path (a real login
    // that just issued a code), and skip it for plain-link guests (`is_link_guest`).
    // Error/early returns never reach here.
    Ok(SignInOutcome {
        redirect_url: url,
        did,
        is_link_guest,
    })
}

// -- Client registration ---------------------------------------------------

#[derive(Debug, Serialize)]
pub struct RegisterError {
    error: CoreRegisterErrorResponseType,
}

/// What dynamic registration checks beyond the metadata's own form: the SSRF
/// guard on `backchannel_logout_uri` (D3), the D4 switch, and the signed
/// userinfo algorithm under the `socket` backend.
#[derive(Clone, Debug, Default)]
pub struct RegistrationPolicy {
    pub guard: crate::backchannel::UriGuard,
    /// D4 (provisional): a client that may receive refresh tokens must register
    /// a `backchannel_logout_uri`. Off by default, and never in Matrix mode.
    pub require_backchannel_for_refresh: bool,
    /// `signing_backend = socket`: a `userinfo_signed_response_alg` other than
    /// ES256 is refused, because the signer signs ES256 only and would refuse
    /// every userinfo response of that client. The other backends keep
    /// accepting what they accepted before.
    pub es256_userinfo_only: bool,
}

impl RegistrationPolicy {
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            guard: crate::backchannel::UriGuard::new(&config.backchannel_logout_allowed_hosts),
            require_backchannel_for_refresh: config.backchannel_logout_required_for_refresh
                && !delegated_auth_enabled(config),
            es256_userinfo_only: matches!(
                config.signing_backend(),
                Ok(crate::config::SigningBackend::Socket { .. })
            ),
        }
    }
}

/// Under [`RegistrationPolicy::es256_userinfo_only`], a client asks for no
/// signed userinfo or for ES256, else `invalid_client_metadata`.
fn check_userinfo_alg(
    payload: &SiwxClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<(), CustomError> {
    match payload.userinfo_signed_response_alg() {
        Some(alg)
            if policy.es256_userinfo_only && *alg != CoreJwsSigningAlgorithm::EcdsaP256Sha256 =>
        {
            warn!(alg = ?alg, "registration: userinfo_signed_response_alg other than ES256 refused (signing_backend = socket)");
            Err(CustomError::BadRequestRegister(RegisterError {
                error: CoreRegisterErrorResponseType::InvalidClientMetadata,
            }))
        }
        _ => Ok(()),
    }
}

pub async fn register(
    payload: SiwxClientMetadata,
    base_url: Url,
    db_client: &DBClientType,
    policy: &RegistrationPolicy,
) -> Result<SiwxClientRegistrationResponse, CustomError> {
    let id = Uuid::new_v4();
    let secret: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();

    let redirect_uris = payload.redirect_uris().to_vec();
    for uri in redirect_uris.iter() {
        if uri.url().fragment().is_some() {
            return Err(CustomError::BadRequestRegister(RegisterError {
                error: CoreRegisterErrorResponseType::InvalidRedirectUri,
            }));
        }
    }
    check_logout_metadata(&payload, policy).await?;
    check_userinfo_alg(&payload, policy)?;
    let logout_metadata = payload.additional_metadata().clone();

    let access_token = RegistrationAccessToken::new(
        thread_rng()
            .sample_iter(&Alphanumeric)
            .take(11)
            .map(char::from)
            .collect(),
    );

    // The response below is the only place the secret and the registration
    // access token appear: the entry keeps their digests.
    let entry = ClientEntry::new(&secret, payload, Some(access_token.secret()));
    db_client.set_client(id.to_string(), entry).await?;

    Ok(SiwxClientRegistrationResponse::new(
        ClientId::new(id.to_string()),
        redirect_uris,
        logout_metadata,
        EmptyAdditionalClientRegistrationResponse::default(),
    )
    .set_client_secret(Some(ClientSecret::new(secret)))
    .set_registration_client_uri(Some(ClientConfigUrl::from_url(
        base_url
            .join(&format!("{}/{}", CLIENT_PATH, id))
            .map_err(|e| anyhow!("Unable to join URL: {}", e))?,
    )))
    .set_registration_access_token(Some(access_token)))
}

/// The logout metadata a registration may carry, else
/// `invalid_client_metadata` (RFC 7591 §3.2.2): every
/// `post_logout_redirect_uris` entry is an absolute URI without a fragment
/// (as `redirect_uris`); a `backchannel_logout_uri` passes the SSRF guard
/// ([`crate::backchannel::UriGuard::check`]: no fragment, `https`, every
/// resolved address outside the refused classes, unless the host is
/// allowlisted); and with the D4 switch on, a client that may receive refresh
/// tokens registers one.
async fn check_logout_metadata(
    payload: &SiwxClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<(), CustomError> {
    let invalid = || {
        CustomError::BadRequestRegister(RegisterError {
            error: CoreRegisterErrorResponseType::InvalidClientMetadata,
        })
    };
    let extra = payload.additional_metadata();
    let uris = extra
        .post_logout_redirect_uris
        .as_deref()
        .unwrap_or_default();
    if uris.iter().any(|uri| uri.url().fragment().is_some()) {
        return Err(invalid());
    }
    match &extra.backchannel_logout_uri {
        Some(uri) => {
            if let Err(refusal) = policy.guard.check(uri).await {
                warn!(
                    host = uri.host_str().unwrap_or_default(),
                    refusal = ?refusal,
                    "registration: backchannel_logout_uri refused"
                );
                return Err(invalid());
            }
        }
        None if policy.require_backchannel_for_refresh
            && client_policy::registration_may_refresh(payload) =>
        {
            return Err(invalid());
        }
        None => {}
    }
    Ok(())
}

// -- RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) -------------

/// The parameters of `GET`/`POST` [`END_SESSION_PATH`]. `logout_hint` and
/// `ui_locales` are accepted by being ignored.
#[derive(Debug, Default, Deserialize)]
pub struct EndSessionParams {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

/// The claims end-session reads from a verified `id_token_hint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintClaims {
    pub sub: String,
    pub aud: Vec<String>,
    pub sid: Option<String>,
}

/// Why an `id_token_hint` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintError {
    /// Not a compact JWS with a JSON header and payload carrying `sub` and `aud`.
    Malformed,
    /// `alg` is not ES256 (`none` and `HS*` included).
    Algorithm,
    /// No `kid`, or one that is neither the live key's nor a retired key's.
    UnknownKid,
    /// The signature does not verify over the received bytes.
    Signature,
    /// `iss` is not this provider.
    Issuer,
}

/// Verify an `id_token_hint`: an ID token this provider signed, with the live
/// key or a retired one, named by its `kid`, over the received bytes, and
/// issued by this provider. Its expiry is NOT checked: RP-Initiated Logout
/// §2 lets an RP send an expired ID token, which still names the session.
pub fn verify_id_token_hint(
    hint: &str,
    signing_key: &dyn ProviderSigner,
    retired: &[CoreJsonWebKey],
    issuer: &IssuerUrl,
) -> Result<HintClaims, HintError> {
    use openidconnect::JsonWebKey;

    let mut parts = hint.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HintError::Malformed);
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| HintError::Malformed)
    };
    let header: serde_json::Value =
        serde_json::from_slice(&decode(header)?).map_err(|_| HintError::Malformed)?;
    if header["alg"] != "ES256" {
        return Err(HintError::Algorithm);
    }
    let kid = header["kid"].as_str().ok_or(HintError::UnknownKid)?;
    let live = signing_key.verification_jwk();
    let key = std::iter::once(&live)
        .chain(retired.iter())
        .find(|k| k.key_id().map(|id| id.as_str()) == Some(kid))
        .ok_or(HintError::UnknownKid)?;
    let signing_input_len = hint.len() - signature.len() - 1;
    key.verify_signature(
        &CoreJwsSigningAlgorithm::EcdsaP256Sha256,
        &hint.as_bytes()[..signing_input_len],
        &decode(signature)?,
    )
    .map_err(|_| HintError::Signature)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&decode(payload)?).map_err(|_| HintError::Malformed)?;
    if claims["iss"].as_str() != Some(issuer.as_str()) {
        return Err(HintError::Issuer);
    }
    let sub = claims["sub"]
        .as_str()
        .ok_or(HintError::Malformed)?
        .to_string();
    let aud = match &claims["aud"] {
        serde_json::Value::String(one) => vec![one.clone()],
        serde_json::Value::Array(many) => many
            .iter()
            .map(|a| a.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or(HintError::Malformed)?,
        _ => return Err(HintError::Malformed),
    };
    let sid = claims["sid"].as_str().map(str::to_string);
    Ok(HintClaims { sub, aud, sid })
}

/// What end-session answers.
#[derive(Debug, PartialEq, Eq)]
pub enum EndSessionOutcome {
    /// Back to the registered `post_logout_redirect_uri`, `state` appended.
    Redirect(Url),
    /// The signed-out page; `ended` says whether a grant was ended.
    SignedOut { ended: bool },
}

/// A store fault on a sign-out path: retryable, never a pretended success.
pub(crate) fn store_unavailable(e: anyhow::Error) -> CustomError {
    warn!(error = %e, "sign-out: the token store is unavailable");
    CustomError::ServiceUnavailable("The session store is unavailable; retry.".to_string())
}

/// OpenID Connect RP-Initiated Logout 1.0 at [`END_SESSION_PATH`].
///
/// Everything is checked before anything is ended: an `id_token_hint` must be
/// an ID token this provider signed ([`verify_id_token_hint`]; expired is
/// fine); a `client_id` must be the hint's audience; a
/// `post_logout_redirect_uri` must be registered for that client, matched
/// exactly ([`post_logout_redirect_uri_is_registered`]). Any failure is a 400
/// that ends nothing and never redirects, so no unregistered URI is ever a
/// redirect target. Then the grant the hint's `sid` names is ended, if it
/// belongs to the hint's client and `sub` ([`RedisClient::end_grant_by_sid`]):
/// only that grant, never a Matrix device (a device sign-out is the Matrix
/// `logout`; see `compat::TeardownPolicy`). A hint without a `sid` (an ID
/// token issued before grants had one) ends nothing. Back-channel logout of an
/// ended `oidc` grant is enqueued by the deletion script itself (`drop_grant`).
pub async fn end_session(
    params: EndSessionParams,
    signing_key: &dyn ProviderSigner,
    retired: &[CoreJsonWebKey],
    config: &crate::config::Config,
    db_client: &DBClientType,
) -> Result<EndSessionOutcome, CustomError> {
    let issuer = IssuerUrl::from_url(config.base_url.clone());
    let hint = match params.id_token_hint.as_deref().filter(|h| !h.is_empty()) {
        Some(raw) => Some(
            verify_id_token_hint(raw, signing_key, retired, &issuer).map_err(|reason| {
                warn!(?reason, "end_session: id_token_hint refused");
                CustomError::BadRequest(
                    "id_token_hint is not an ID token this provider issued.".to_string(),
                )
            })?,
        ),
        None => None,
    };
    let named_client = params.client_id.as_deref().filter(|c| !c.is_empty());
    let client_id = match (&hint, named_client) {
        (Some(hint), Some(named)) => {
            if !hint.aud.iter().any(|aud| aud == named) {
                warn!(
                    client_id = named,
                    "end_session: client_id is not the hint's audience"
                );
                return Err(CustomError::BadRequest(
                    "client_id does not match the id_token_hint.".to_string(),
                ));
            }
            Some(named.to_string())
        }
        (Some(hint), None) => match hint.aud.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        },
        (None, named) => named.map(str::to_string),
    };

    let redirect = match params
        .post_logout_redirect_uri
        .as_deref()
        .filter(|u| !u.is_empty())
    {
        None => None,
        Some(raw) => {
            let refused = || {
                warn!("end_session: post_logout_redirect_uri is not registered for the client");
                CustomError::BadRequest(
                    "post_logout_redirect_uri is not registered for this client.".to_string(),
                )
            };
            let mut uri = Url::parse(raw).map_err(|_| refused())?;
            let client_id = client_id.as_deref().ok_or_else(refused)?;
            let client = db_client
                .get_client(client_id.to_string())
                .await
                .map_err(store_unavailable)?
                .ok_or_else(refused)?;
            if !post_logout_redirect_uri_is_registered(&client, &uri) {
                return Err(refused());
            }
            if let Some(state) = params.state.as_deref() {
                uri.query_pairs_mut().append_pair("state", state);
            }
            Some(uri)
        }
    };

    let mut ended = false;
    if let (Some(hint), Some(client_id)) = (&hint, client_id.as_deref()) {
        if let Some(sid) = hint.sid.as_deref() {
            match db_client
                .end_grant_by_sid(sid, client_id, &hint.sub)
                .await
                .map_err(store_unavailable)?
            {
                EndedGrant::Ended { grant_id, kind } => {
                    ended = true;
                    info!(grant_fp = %grant_id.fingerprint(), grant_kind = kind.as_str(),
                        client_id, "end_session: grant ended");
                }
                EndedGrant::NotFound => {
                    debug!(client_id, "end_session: no live grant carries the sid")
                }
                EndedGrant::Mismatch => warn!(
                    client_id,
                    "end_session: the sid names a grant of another client or subject; nothing ended"
                ),
            }
        } else {
            debug!(
                client_id,
                "end_session: the hint carries no sid; nothing ended"
            );
        }
    }
    Ok(match redirect {
        Some(uri) => EndSessionOutcome::Redirect(uri),
        None => EndSessionOutcome::SignedOut { ended },
    })
}

/// The page end-session shows when it does not redirect. Reflects no input.
pub fn signed_out_page(ended: bool) -> String {
    let message = if ended {
        "You are signed out: the session has ended."
    } else {
        "Nothing to sign out: no session was named, or it had already ended."
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signed out</title></head><body><p>{message}</p></body></html>"
    )
}

/// The page of [`CustomError::LoginSessionExpired`], in the look of the issuer's pages.
/// Reflects no input and links nowhere: nothing it could link to was validated.
pub fn sign_in_timed_out_page() -> String {
    let css = crate::account::ACCOUNT_PAGE_CSS;
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign-in timed out</title>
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
        <h1 class="title">Sign-in timed out</h1>
        <p class="subtitle">The sign-in was not finished in time. Go back to the app and start again.</p>
      </div>
    </div>
  </div>
</div>
</body>
</html>"##
    )
}

// -- Client info / update / delete -----------------------------------------

async fn client_access(
    client_id: String,
    bearer: Option<Bearer>,
    db_client: &DBClientType,
) -> Result<ClientEntry, CustomError> {
    let access_token = if let Some(b) = bearer {
        b.token().to_string()
    } else {
        return Err(CustomError::BadRequest("Missing access token.".to_string()));
    };
    let client_entry = db_client
        .get_client(client_id)
        .await?
        .ok_or(CustomError::NotFound)?;
    if !client_entry.access_token_matches(&access_token) {
        return Err(CustomError::Unauthorized("Bad access token.".to_string()));
    }
    Ok(client_entry)
}

pub async fn clientinfo(
    client_id: String,
    db_client: &DBClientType,
) -> Result<SiwxClientMetadata, CustomError> {
    Ok(db_client
        .get_client(client_id)
        .await?
        .ok_or(CustomError::NotFound)?
        .metadata)
}

pub async fn client_delete(
    client_id: String,
    bearer: Option<Bearer>,
    db_client: &DBClientType,
) -> Result<(), CustomError> {
    client_access(client_id.clone(), bearer, db_client).await?;
    Ok(db_client.delete_client(client_id).await?)
}

pub async fn client_update(
    client_id: String,
    payload: SiwxClientMetadata,
    bearer: Option<Bearer>,
    db_client: &DBClientType,
    policy: &RegistrationPolicy,
) -> Result<(), CustomError> {
    let mut client_entry = client_access(client_id.clone(), bearer, db_client).await?;
    check_logout_metadata(&payload, policy).await?;
    check_userinfo_alg(&payload, policy)?;
    client_entry.metadata = payload;
    Ok(db_client.set_client(client_id, client_entry).await?)
}

// -- UserInfo endpoint -----------------------------------------------------

#[derive(Deserialize)]
pub struct UserInfoPayload {
    pub access_token: Option<String>,
}

/// The provider-specific claims siwx-oidc adds to the standard OIDC userinfo
/// set: the caller's Matrix ID, on the wire as `io.inblock.mxid`, and, for a
/// generic mail client only, the caller's mailbox address, `io.inblock.mailbox`.
///
/// # Why the claim is namespaced, and why it is not called `mxid`
///
/// There is no registered OIDC claim for a Matrix ID (IANA's "JSON Web Token
/// Claims" registry has none, and MSC3861 defines none either), so an
/// unqualified `mxid` would be this provider squatting a bare name in a shared
/// namespace — the collision hazard OIDC Core §5.1.2 tells extensions to avoid
/// with a collision-resistant name. It also matches the profile field the same
/// value can be looked up against
/// ([`crate::did_assertion::DID_PROFILE_FIELD`] = `io.inblock.did`), so the two
/// provider-specific identity surfaces read as one family rather than two
/// conventions.
///
/// The name below is spelled out as a literal rather than referencing a
/// constant because `#[serde(rename = …)]` takes a string literal and cannot
/// interpolate one. There is therefore exactly ONE place the wire name is
/// written, and
/// `userinfo_mxid_claim_tests::the_claim_name_on_the_wire_is_io_inblock_mxid`
/// asserts that literal against a serialized response so a rename shows up as a
/// failing test rather than as a silently-renamed claim.
///
/// # The claim is OMITTED, never null, when there is no Matrix ID
///
/// `skip_serializing_if` rather than a serialized `null`, for the same reason
/// `did_assertion::did_profile_value` omits an absent `proof`: a present key
/// asserts that the thing exists. A standalone deployment (no
/// `SIWEOIDC_MATRIX_SERVER_NAME`) has no Matrix ID to report, and saying
/// `"io.inblock.mxid": null` would make a consumer's `if "io.inblock.mxid" in
/// claims` branch take the wrong turn while looking correct.
///
/// # `io.inblock.mailbox` follows the same rules
///
/// Omitted, never null, and present in the JSON and the signed-JWT variants alike. Every
/// condition that gates it is in [`client_policy::mailbox_claim`], and its wire name is
/// pinned by `userinfo_mailbox_claim_tests::mailbox_claim_opaque_only`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct SiwxAdditionalClaims {
    /// The caller's fully-qualified Matrix ID, `@localpart:server_name`.
    #[serde(
        rename = "io.inblock.mxid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mxid: Option<String>,
    /// The caller's mailbox address, `<opaque localpart>@<mail_domain>`. Present only under
    /// the rule in [`client_policy::mailbox_claim`]; omitted, never null, otherwise.
    #[serde(
        rename = "io.inblock.mailbox",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mailbox: Option<String>,
    /// `io.inblock.guest: true` for a guest (S4b); omitted, never `false`, otherwise.
    #[serde(
        rename = "io.inblock.guest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub guest: Option<bool>,
}

impl AdditionalClaims for SiwxAdditionalClaims {}

/// This provider's userinfo claim set: the OIDC Core standard claims plus
/// [`SiwxAdditionalClaims`].
///
/// Replaces `CoreUserInfoClaims` (which pins `EmptyAdditionalClaims`)
/// everywhere `/userinfo` is built or rendered. The standard claims —
/// `iss`, `aud`, `sub`, `preferred_username` — are produced by exactly the same
/// [`resolve_claims`] call as before and are byte-identical; see the note on
/// [`userinfo`].
pub type SiwxUserInfoClaims = UserInfoClaims<SiwxAdditionalClaims, CoreGenderClaim>;

/// The signed-JWT twin of [`SiwxUserInfoClaims`], for clients registered with a
/// `userinfo_signed_response_alg`.
///
/// The claim has to appear in BOTH response variants or a relying party would
/// see a different identity depending on a registration setting it did not
/// think was about identity at all. `openidconnect` 4.0.1 makes
/// `UserInfoJsonWebToken` generic over the additional-claims type (it is a
/// `JsonWebToken<…, UserInfoClaimsImpl<AC, GC>, …>` internally), so the JWT
/// variant needs no special handling beyond naming the same `AC` — only the two
/// JOSE parameters that `CoreUserInfoJsonWebToken` was pinning for us have to be
/// restated here.
pub type SiwxUserInfoJsonWebToken = UserInfoJsonWebToken<
    SiwxAdditionalClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

pub enum UserInfoResponse {
    Json(SiwxUserInfoClaims),
    Jwt(SiwxUserInfoJsonWebToken),
}

/// Build the `io.inblock.mxid` claim from a localpart this request ALREADY has
/// in hand.
///
/// # No Synapse round trip, on purpose
///
/// `TokenMetadata.username` is the localpart `localpart::resolve_identity`
/// resolved at sign-in — the grandfathering decision has already been made and
/// recorded. Re-deriving it here would risk contradicting it (a grandfathered
/// legacy account would be handed the modern shape), and probing Synapse would
/// put a network call on a hot, read-only endpoint to recompute a value the
/// struct already carries.
///
/// # Both "omit" cases are honest
///
/// - `server_name = None` — a standalone deployment. There is no homeserver, so
///   there is no Matrix ID; a guessed one would name an account on a server that
///   does not exist.
/// - an empty `localpart` — the token records no localpart. The claim is then
///   omitted, never derived from the DID: `legacy_localpart(did)` is a fallback
///   for PROVISIONING continuity, where the alternative is severing a user from
///   their account. This is not that: a userinfo claim is a statement of fact
///   to a relying party, and the honest answer to "which localpart did we
///   resolve for this session" is "this token does not record one". An omitted
///   claim degrades a consumer to the lookup it would have done anyway
///   (`GET /resolve?did=…`, see [`crate::resolve`]); a derived one could quietly
///   name the wrong account. `@:server` would not be a Matrix ID either, but a
///   parse error waiting at the consumer.
fn mxid_claim(config: &crate::config::Config, localpart: &str) -> Option<String> {
    match config.matrix_server_name.as_deref() {
        Some(server_name) if !localpart.is_empty() => Some(crate::synapse_client::matrix_user_id(
            localpart,
            server_name,
        )),
        _ => None,
    }
}

/// `GET|POST /userinfo`.
///
/// # `sub` and `preferred_username` are UNCHANGED
///
/// Both still come from [`resolve_claims`] and both are still the DID. The
/// `io.inblock.mxid` claim is purely ADDITIVE: anything already reading `sub` (the
/// only authorization-bearing claim here) or `preferred_username` is
/// byte-for-byte unaffected, and nothing in this function may ever be
/// "simplified" into replacing one of them with the Matrix ID — the three-tier
/// identity model (see `docs/identity-model.md`) exists precisely because a consumer that
/// reads a Matrix identifier where it expected a DID, or the reverse, resolves
/// the wrong account.
///
/// # What a refusal looks like
///
/// A token that cannot be used (unknown, expired, a refresh token or an authorization code
/// presented as a bearer token, one an epoch refuses, or the token of a client that no
/// longer exists) is [`CustomError::InvalidToken`]: a 401 with an RFC 6750 `invalid_token`
/// challenge, so a resource server can tell a dead credential from a malformed request. A
/// request that presents no token at all is a 400.
///
/// # No `email` claim, ever
///
/// A mail server that finds no mailbox claim may fall back to the standard `email` claim,
/// so an `email` in any userinfo response would let that token open a mailbox. The only
/// address claim is `io.inblock.mailbox`.
pub async fn userinfo(
    config: &crate::config::Config,
    signing_key: &dyn ProviderSigner,
    bearer: Option<Bearer>,
    payload: UserInfoPayload,
    db_client: &DBClientType,
) -> Result<UserInfoResponse, CustomError> {
    let token_str = if let Some(b) = bearer {
        b.token().to_string()
    } else if let Some(c) = payload.access_token {
        c
    } else {
        return Err(CustomError::BadRequest("Missing access token.".to_string()));
    };

    // Only an access token is a bearer credential (MSC3861 `mat_` tokens and
    // standalone tokens alike). An authorization code, a refresh token and an
    // unknown string all get the same answer: a code is redeemable only at the
    // token endpoint, with its PKCE verifier.
    let metadata = db_client
        .check_access_token(&token_str)
        .await?
        .ok_or_else(|| CustomError::InvalidToken("Unknown token.".to_string()))?;
    if metadata.exp <= Utc::now().timestamp() {
        return Err(CustomError::InvalidToken("Token expired.".to_string()));
    }
    let client_entry = db_client
        .get_client(metadata.client_id.clone())
        .await?
        .ok_or_else(|| CustomError::InvalidToken("Unknown client.".to_string()))?;
    touch_client_after_use(db_client, &metadata.client_id).await;
    // `metadata.username` IS the localpart (see `TokenMetadata::username`),
    // already resolved through the grandfathering rule at sign-in.
    let additional = SiwxAdditionalClaims {
        mxid: mxid_claim(config, &metadata.username),
        mailbox: client_policy::mailbox_claim(
            &metadata,
            &client_entry,
            config.mail_domain.as_deref(),
        ),
        guest: guest_claim(config, db_client, &metadata.client_id, &metadata.username).await?,
    };
    let response = SiwxUserInfoClaims::new(
        resolve_claims(config, &metadata.did, client_entry.class).await,
        additional,
    )
    .set_issuer(Some(IssuerUrl::from_url(config.base_url.clone())))
    .set_audiences(Some(vec![Audience::new(metadata.client_id)]));
    match client_entry.metadata.userinfo_signed_response_alg() {
        None => Ok(UserInfoResponse::Json(response)),
        Some(alg) => Ok(UserInfoResponse::Jwt(
            sign_jwt(signing_key, Purpose::Userinfo, |key| {
                SiwxUserInfoJsonWebToken::new(response, key, alg.clone())
            })
            .await
            .map_err(signing_failed(Purpose::Userinfo))?,
        )),
    }
}

// -- Tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::config::Config;

    use super::*;
    use aqua_auth::{address_from_verifying_key, eip55_checksum};
    use headers::{HeaderMap, HeaderMapExt, HeaderValue};
    use openidconnect::PrivateSigningKey;
    use sha3::{Digest, Keccak256};
    use test_log::test;

    // -- Signing key identity (H4/H5) -------------------------------------
    //
    // These pin the property the whole DID-assertion feature rests on: a `kid`
    // names a KEY, so a key swap is diagnosable. See the `EcdsaSigningKey` doc.

    /// H4: two independently generated keys must NOT share a `kid`.
    ///
    /// The regression this catches is the old behaviour verbatim — both
    /// constructors were handed the literal `"key1"`, so a restart produced a
    /// different key under an identical `kid` and every durably-stored
    /// assertion started failing as "bad signature" (indistinguishable from
    /// forgery) instead of "unknown kid" (obviously a key rotation).
    #[test]
    fn h4_two_generated_keys_get_different_kids() {
        let a = EcdsaSigningKey::generate();
        let b = EcdsaSigningKey::generate();
        assert_ne!(
            a.kid(),
            b.kid(),
            "independently generated keys must not share a kid"
        );
        assert_eq!(a.kid(), a.public_key_fingerprint());
        assert_eq!(
            a.kid().len(),
            16,
            "kid is the first 16 hex chars of SHA-256 over the SEC1 public key"
        );
        assert!(a.kid().chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// H4, the other half: the `kid` is a pure function of the key, so the SAME
    /// PEM yields the SAME `kid` across constructions — which is what makes a
    /// restart with a configured key a no-op for previously issued assertions.
    #[test]
    fn h4_the_same_pem_yields_the_same_kid_across_constructions() {
        let pem = crate::did_assertion::test_p256_pem();
        let first = EcdsaSigningKey::from_pem(&pem).expect("test PEM must load");
        let second = EcdsaSigningKey::from_pem(&pem).expect("test PEM must load");
        assert_eq!(
            first.kid(),
            second.kid(),
            "the same PEM must always produce the same kid"
        );

        // And it really is key-derived, not a constant: a different PEM differs.
        let other = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
            .expect("test PEM must load");
        assert_ne!(first.kid(), other.kid());
    }

    /// H5 at the key layer: provenance is recorded, and it is the PEM (operator
    /// intent to persist) that marks a key durable.
    #[test]
    fn h5_generated_keys_are_ephemeral_and_pem_keys_are_durable() {
        assert!(
            EcdsaSigningKey::generate().is_ephemeral(),
            "a generated key dies with the process and must say so"
        );
        assert!(
            !EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
                .expect("test PEM must load")
                .is_ephemeral(),
            "a configured PEM is the operator asserting the key persists"
        );
    }

    /// The JWKS a relying party fetches must always carry a `kid`; without one,
    /// a verifier has to trial-verify against every published key and the
    /// "unknown kid" diagnostic disappears.
    #[test]
    fn published_jwk_always_carries_the_derived_kid() {
        use openidconnect::JsonWebKey;
        for key in [
            EcdsaSigningKey::generate(),
            EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem()).unwrap(),
        ] {
            let jwk = key.as_verification_key();
            assert_eq!(
                jwk.key_id().map(|k| k.as_str().to_string()),
                Some(key.kid().to_string()),
                "every published JWK must carry the key-derived kid"
            );
        }
    }

    // -- D2 (2026-09-10 audit): retired signing keys stay in the JWKS -------
    //
    // A DID assertion is stored durably in a user's Synapse profile with no
    // `exp`, and its only verification anchor is this provider's JWKS. Before
    // this, the JWKS held exactly one key — the live one — so rotating
    // `SIWEOIDC_SIGNING_KEY_PEM` made every proof ever written permanently
    // unverifiable. Dev's signing key was exposed on 2026-09-09, and rotation
    // is the correct response to that, so this is a real path, not a thought
    // experiment.

    /// The public half of a private PEM, in the SPKI form the config accepts.
    fn public_pem_of(private_pem: &str) -> String {
        use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
        p256::SecretKey::from_pkcs8_pem(private_pem)
            .expect("test PEM must load")
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("P-256 public key always encodes to SPKI PEM")
    }

    /// THE invariant of the whole feature: a retired key's published `kid` is
    /// **byte-identical** to the `kid` it had while live.
    ///
    /// A stored proof carries the `kid` its signer had at mint time, and a
    /// verifier resolves it against the JWKS by that exact string. If the two
    /// derivations ever diverge by one byte, every retired proof stays
    /// unverifiable while the JWKS *looks* correct — the failure surfaces in
    /// somebody else's consumer, long after the rotation, as "unknown kid".
    /// This is why `fingerprint_of_public` is single-sourced.
    #[test]
    fn a_retired_key_keeps_the_exact_kid_it_had_while_live() {
        use openidconnect::JsonWebKey;
        let private_pem = crate::did_assertion::test_p256_pem();
        let live = EcdsaSigningKey::from_pem(&private_pem).expect("test PEM must load");
        let live_kid = live.kid().to_string();

        let retired = parse_retired_verification_keys(&public_pem_of(&private_pem))
            .expect("the public half of a valid signing key must parse");

        assert_eq!(retired.len(), 1);
        assert_eq!(
            retired[0].key_id().map(|k| k.as_str().to_string()),
            Some(live_kid),
            "a retired key MUST publish the same kid it published while live, or every \
             already-stored proof becomes unresolvable"
        );
    }

    /// The retired JWK must be byte-identical to what the live key published,
    /// not merely carry the same `kid`: `crv`/`use`/`alg`/`x`/`y` all matter to
    /// a strict verifier, and a retired key is supposed to be indistinguishable
    /// from its pre-rotation self.
    #[test]
    fn a_retired_jwk_is_identical_to_what_the_live_key_published() {
        let private_pem = crate::did_assertion::test_p256_pem();
        let live = EcdsaSigningKey::from_pem(&private_pem).expect("test PEM must load");
        let retired = parse_retired_verification_keys(&public_pem_of(&private_pem)).unwrap();

        assert_eq!(
            serde_json::to_value(&retired[0]).unwrap(),
            serde_json::to_value(live.as_verification_key()).unwrap(),
            "the retired JWK must be the same document the live key published"
        );
    }

    /// The end-to-end shape an operator gets after a rotation: the NEW key
    /// signs, and BOTH kids are published.
    #[test]
    fn after_rotation_the_jwks_carries_both_the_live_and_the_retired_kid() {
        use openidconnect::JsonWebKey;
        let old_pem = crate::did_assertion::test_p256_pem();
        let old_key = EcdsaSigningKey::from_pem(&old_pem).unwrap();
        let new_key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem()).unwrap();

        let retired = parse_retired_verification_keys(&public_pem_of(&old_pem)).unwrap();
        let set = jwks(&new_key, &retired).expect("jwks must build");
        let kids: Vec<String> = set
            .keys()
            .iter()
            .filter_map(|k| k.key_id().map(|i| i.as_str().to_string()))
            .collect();

        assert_eq!(
            kids,
            vec![new_key.kid().to_string(), old_key.kid().to_string()],
            "the live key comes first, the retired key follows"
        );
    }

    /// With no retired keys configured, the JWKS is exactly what it was before
    /// this feature: one key, the live one. The feature is inert until used.
    #[test]
    fn no_retired_keys_publishes_exactly_the_live_key() {
        let key = EcdsaSigningKey::generate();
        let set = jwks(&key, &[]).expect("jwks must build");
        assert_eq!(set.keys().len(), 1);
    }

    /// The operationally likely mistake: an operator leaves the still-live key
    /// in the retired list (or lists the same retired key twice). A `kid`
    /// published twice invites a verifier to take the first match and stop, so
    /// duplicates are collapsed rather than emitted.
    #[test]
    fn a_duplicated_kid_is_published_once() {
        let pem = crate::did_assertion::test_p256_pem();
        let key = EcdsaSigningKey::from_pem(&pem).unwrap();
        let public = public_pem_of(&pem);
        // The live key listed as retired, twice over.
        let retired = parse_retired_verification_keys(&format!("{public}\n{public}")).unwrap();
        assert_eq!(retired.len(), 2, "the parser itself does not de-duplicate");

        let set = jwks(&key, &retired).expect("jwks must build");
        assert_eq!(
            set.keys().len(),
            1,
            "the live key must not be republished under its own kid"
        );
    }

    /// Several retired keys in one bundle, with prose between them — the shape
    /// an operator actually writes after two rotations, annotating which key is
    /// which.
    #[test]
    fn multiple_retired_keys_parse_with_comments_between_them() {
        let a = public_pem_of(&crate::did_assertion::test_p256_pem());
        let b = public_pem_of(&crate::did_assertion::test_p256_pem());
        let bundle = format!("# retired 2026-09-09 (exposed)\n{a}\n# retired 2026-06-01\n{b}\n");
        let keys = parse_retired_verification_keys(&bundle).expect("both blocks must parse");
        assert_eq!(keys.len(), 2);
    }

    /// A PRIVATE key is refused, with the fix in the message.
    ///
    /// Not fussiness: a retired key never signs, so the private half grants a
    /// capability nothing needs, and the motivating case is a key that was
    /// COMPROMISED. Accepting it would make "keep the compromised secret in the
    /// environment forever" the path of least resistance, where any bare
    /// `printenv` in the container prints it whole.
    #[test]
    fn a_private_key_is_refused_with_the_openssl_fix() {
        let err = parse_retired_verification_keys(&crate::did_assertion::test_p256_pem())
            .expect_err("a private key must never be accepted as a retired key")
            .to_string();
        assert!(
            err.contains("PRIVATE"),
            "the message must name the problem: {err}"
        );
        assert!(
            err.contains("openssl pkey"),
            "the message must carry the one-line fix: {err}"
        );
    }

    /// Garbage fails LOUD rather than being skipped.
    ///
    /// Silently dropping a bad entry would boot a server that cannot verify the
    /// very artifacts this config exists to keep verifiable, with the cause
    /// buried in a startup log. Both shapes of "bad" are covered: no PEM block
    /// at all, and a block that is not a P-256 SPKI key.
    #[test]
    fn malformed_retired_keys_are_a_hard_error_never_a_skip() {
        let err = parse_retired_verification_keys("not a pem at all")
            .expect_err("a bundle with no PEM block must be an error, not an empty Vec")
            .to_string();
        assert!(err.contains("BEGIN PUBLIC KEY"), "{err}");

        let err = parse_retired_verification_keys(
            "-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n",
        )
        .expect_err("a well-armoured non-key must be an error")
        .to_string();
        assert!(err.contains("P-256"), "{err}");

        let err = parse_retired_verification_keys("-----BEGIN PUBLIC KEY-----\nabc\n")
            .expect_err("a truncated block must be an error")
            .to_string();
        assert!(err.contains("truncated"), "{err}");
    }

    /// `None` after a loud skip when Redis is unavailable (`siwx_oidc::test_support`).
    async fn default_config() -> Option<(Config, RedisClient)> {
        let config = Config::default();
        let db_client = siwx_oidc::test_support::redis().await?;
        db_client
            .set_client(
                "client".into(),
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
        Some((config, db_client))
    }

    fn config_no_ens() -> Config {
        Config {
            ens_api_url: None,
            eth_provider: None,
            ..Config::default()
        }
    }

    #[test(tokio::test)]
    async fn test_claims_without_ens() {
        // Without ENS config, preferred_username is always the full DID.
        let did = "did:pkh:eip155:1:0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
        let config = config_no_ens();
        let res = resolve_claims(&config, did, ClientClass::Matrix).await;
        assert_eq!(
            res.preferred_username().map(|u| u.to_string()),
            Some(did.to_string())
        );
        // No ENS resolution → name claim should be absent.
        assert!(res.name().is_none());
    }

    #[test(tokio::test)]
    async fn test_claims_non_eip155() {
        // Non-eip155 DID — preferred_username is the full DID, no ENS attempt.
        let did = "did:pkh:ed25519:0xabcdef1234567890";
        let config = config_no_ens();
        let res = resolve_claims(&config, did, ClientClass::Matrix).await;
        assert_eq!(
            res.preferred_username().map(|u| u.to_string()),
            Some(did.to_string())
        );
    }

    #[derive(Deserialize)]
    struct AuthorizeQueryParams {
        nonce: String,
    }

    /// The PKCE example pair from RFC 7636, Appendix B.
    const RFC7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn code_request(response_type: CoreResponseType) -> AuthorizeParams {
        AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::new("https://example.com".into()).unwrap(),
            scope: Scope::new("openid".to_string()),
            response_type: Some(response_type),
            state: Some("state".into()),
            nonce: Some(Nonce::new("oidc-nonce".into())),
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some(RFC7636_CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
            resource: None,
        }
    }

    /// `authorize` refuses every response type but `code`, back to the
    /// validated redirect URI with `unsupported_response_type` and the state.
    #[tokio::test]
    async fn authorize_refuses_every_response_type_but_code() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        for response_type in [
            CoreResponseType::IdToken,
            CoreResponseType::Token,
            CoreResponseType::None,
        ] {
            match authorize(code_request(response_type.clone()), &db_client).await {
                Err(CustomError::Redirect(url)) => {
                    let url = Url::parse(&url).unwrap();
                    let q: std::collections::HashMap<_, _> = url.query_pairs().collect();
                    assert_eq!(url.host_str(), Some("example.com"), "{url}");
                    assert_eq!(
                        q.get("error").map(|v| v.as_ref()),
                        Some("unsupported_response_type"),
                        "{url}"
                    );
                    assert_eq!(q.get("state").map(|v| v.as_ref()), Some("state"), "{url}");
                }
                other => panic!("{response_type:?} must be refused, got {other:?}"),
            }
        }
    }

    /// `authorize` binds the validated request to the session it starts.
    #[tokio::test]
    async fn authorize_binds_the_request_to_the_session() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let mut params = code_request(CoreResponseType::Code);
        params.response_mode = Some("fragment".into());
        let (_url, cookie) = authorize(params, &db_client).await.unwrap();
        let session = db_client
            .get_session(cookie.value().to_string())
            .await
            .unwrap()
            .expect("authorize stores the session");
        assert_eq!(
            session.request,
            Some(AuthorizationRequest {
                client_id: "client".into(),
                redirect_uri: "https://example.com".into(),
                state: "state".into(),
                response_mode: Some("fragment".into()),
                code_challenge: RFC7636_CHALLENGE.into(),
                scope: Some("openid".into()),
                nonce: Some(Nonce::new("oidc-nonce".into())),
                resource: None,
            })
        );
    }

    fn session_with(request: Option<AuthorizationRequest>) -> SessionEntry {
        SessionEntry {
            siwe_nonce: "n".into(),
            secret: "s".into(),
            signin_count: 0,
            verified_did: None,
            request,
            guest_id: None,
        }
    }

    const ROUND_TRIP_REDIRECT: &str = "https://example.com/callback?a=1&b=2";
    const ROUND_TRIP_STATE: &str = "st+a&b c";

    async fn seed_round_trip_client(db: &RedisClient, client_id: &str) {
        db.set_client(
            client_id.to_string(),
            ClientEntry::new(
                "secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new(ROUND_TRIP_REDIRECT.into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            ),
        )
        .await
        .unwrap();
    }

    /// `authorize` hands the login page every value percent-encoded, so the
    /// page reads back the exact redirect URI (which its CAIP-122 message
    /// binds) and state, even with several query parameters or `&` and `+`.
    #[tokio::test]
    async fn authorize_hands_the_login_page_the_exact_values() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let client_id = format!("round-trip-{}", Uuid::new_v4().simple());
        seed_round_trip_client(&db_client, &client_id).await;
        let mut params = code_request(CoreResponseType::Code);
        params.client_id = client_id.clone();
        params.redirect_uri = RedirectUrl::new(ROUND_TRIP_REDIRECT.into()).unwrap();
        params.state = Some(ROUND_TRIP_STATE.into());
        let (page_url, _cookie) = authorize(params, &db_client).await.unwrap();
        let page = Url::parse(&format!("https://login.example{page_url}")).unwrap();
        let q: std::collections::HashMap<_, _> = page.query_pairs().into_owned().collect();
        assert_eq!(
            q.get("redirect_uri").map(String::as_str),
            Some(ROUND_TRIP_REDIRECT)
        );
        assert_eq!(q.get("state").map(String::as_str), Some(ROUND_TRIP_STATE));
        assert_eq!(q.get("client_id"), Some(&client_id));
        assert_eq!(q.get("oidc_nonce").map(String::as_str), Some("oidc-nonce"));
        assert_eq!(
            q.get("code_challenge").map(String::as_str),
            Some(RFC7636_CHALLENGE)
        );
        assert_eq!(
            q.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert!(
            !q.contains_key("response_mode"),
            "query mode is not forwarded"
        );
    }

    /// `sign_in` reads no authorization parameter from its query (it takes
    /// none): the code goes to the bound redirect URI with the bound state, and
    /// the stored code carries the bound client, challenge, nonce and scope.
    #[tokio::test]
    async fn sign_in_issues_the_code_for_the_bound_request() {
        sign_in_round_trip(false).await;
    }

    /// The same for a session a build before Phase 2b started (it lives 300 s):
    /// stored under its raw id, with the scope and the OIDC nonce beside the
    /// bound request. Its code carries both, as before the upgrade.
    #[tokio::test]
    async fn a_session_the_previous_build_bound_issues_its_code_with_its_scope_and_nonce() {
        sign_in_round_trip(true).await;
    }

    async fn sign_in_round_trip(previous_build: bool) {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("round-trip-{nonce}");
        seed_round_trip_client(&db_client, &client_id).await;
        let session_id = format!("round-trip-{nonce}");
        if previous_build {
            // Exactly the JSON 88027dc serialized for this session.
            let stored = serde_json::json!({
                "siwe_nonce": nonce,
                "oidc_nonce": "oidc-nonce",
                "secret": "secret",
                "signin_count": 0,
                "verified_did": "did:key:zDnaeBOUNDREQUEST",
                "scope": "openid profile offline_access",
                "request": {
                    "client_id": client_id,
                    "redirect_uri": ROUND_TRIP_REDIRECT,
                    "state": ROUND_TRIP_STATE,
                    "response_mode": null,
                    "code_challenge": RFC7636_CHALLENGE,
                },
            });
            db_client
                .set_ex_raw(&format!("sessions/{session_id}"), &stored.to_string(), 300)
                .await
                .unwrap();
        } else {
            db_client
                .set_session(
                    session_id.clone(),
                    SessionEntry {
                        siwe_nonce: nonce.clone(),
                        secret: "secret".into(),
                        signin_count: 0,
                        verified_did: Some("did:key:zDnaeBOUNDREQUEST".into()),
                        request: Some(AuthorizationRequest {
                            client_id: client_id.clone(),
                            redirect_uri: ROUND_TRIP_REDIRECT.into(),
                            state: ROUND_TRIP_STATE.into(),
                            response_mode: None,
                            code_challenge: RFC7636_CHALLENGE.into(),
                            scope: Some("openid profile offline_access".into()),
                            nonce: Some(Nonce::new("oidc-nonce".into())),
                            resource: None,
                        }),
                        guest_id: None,
                    },
                )
                .await
                .unwrap();
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={session_id}")).unwrap(),
        );
        let SignInOutcome {
            redirect_url: url, ..
        } = sign_in(
            &Url::parse("https://example.com").unwrap(),
            &["key".to_string()],
            &[],
            headers.typed_get::<headers::Cookie>().unwrap(),
            &db_client,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        assert!(
            url.as_str()
                .starts_with(&format!("{ROUND_TRIP_REDIRECT}&code=")),
            "the code goes to the bound redirect URI: {url}"
        );
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("a").map(String::as_str), Some("1"));
        assert_eq!(q.get("b").map(String::as_str), Some("2"));
        assert_eq!(q.get("state").map(String::as_str), Some(ROUND_TRIP_STATE));
        let entry = db_client
            .try_consume_code(q["code"].clone())
            .await
            .unwrap()
            .expect("the code is stored");
        assert_eq!(entry.client_id, client_id);
        assert_eq!(entry.code_challenge.as_deref(), Some(RFC7636_CHALLENGE));
        assert_eq!(entry.code_challenge_method.as_deref(), Some("S256"));
        assert_eq!(
            entry.nonce.as_ref().map(|n| n.secret().as_str()),
            Some("oidc-nonce")
        );
        assert_eq!(
            entry.scope.as_deref(),
            Some("openid profile offline_access"),
            "the scope /authorize bound to the session travels into the code, \
             where the token endpoint reads what was requested"
        );
    }

    /// A session written by an older build carries no bound request; the
    /// sign-in is refused with a clear "restart" error.
    #[test]
    fn a_session_without_a_bound_request_is_refused() {
        match bound_request(&session_with(None)) {
            Err(CustomError::BadRequest(msg)) => assert!(msg.contains("Restart"), "{msg}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// No `session` cookie and a cookie naming a session Redis does not hold (what is
    /// left once the 300 s login session expired) are both `LoginSessionExpired`, which
    /// the handler turns into the way back to the client (#68).
    #[tokio::test]
    async fn a_sign_in_without_its_login_session_is_login_session_expired() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let expired = format!("{SESSION_COOKIE_NAME}={}", Uuid::new_v4());
        for cookie in [expired.as_str(), "siwx_user=other"] {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", HeaderValue::from_str(cookie).unwrap());
            let result = sign_in(
                &Url::parse("https://example.com").unwrap(),
                &["key".to_string()],
                &[],
                headers.typed_get::<headers::Cookie>().unwrap(),
                &db_client,
                None,
                None,
                None,
                None,
            )
            .await;
            assert!(
                matches!(result, Err(CustomError::LoginSessionExpired)),
                "{cookie}: {:?}",
                result.err()
            );
        }
    }

    fn expired_sign_in_link(pairs: &[(&str, &str)]) -> String {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in pairs {
            q.append_pair(name, value);
        }
        q.finish()
    }

    /// The way back from an expired sign-in: the `access_denied` redirect to a redirect
    /// URI the named client registered (its own query kept, the exact `state` added, the
    /// fragment for `response_mode=fragment`), and the timed-out page for everything
    /// else. The first occurrence of a parameter counts.
    #[tokio::test]
    async fn an_expired_sign_in_redirects_only_to_a_registered_redirect_uri() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let client_id = format!("expired-{}", Uuid::new_v4().simple());
        seed_round_trip_client(&db_client, &client_id).await;
        let expect_redirect = |e: CustomError| match e {
            CustomError::Redirect(url) => Url::parse(&url).unwrap(),
            other => panic!("expected a redirect, got {other:?}"),
        };

        let link = expired_sign_in_link(&[
            ("redirect_uri", ROUND_TRIP_REDIRECT),
            ("state", ROUND_TRIP_STATE),
            ("client_id", &client_id),
            ("code_challenge", RFC7636_CHALLENGE),
        ]);
        let url = expect_redirect(expired_sign_in(Some(&link), &db_client).await);
        let q: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q.get("a").map(String::as_str), Some("1"), "{url}");
        assert_eq!(q.get("b").map(String::as_str), Some("2"), "{url}");
        assert_eq!(q.get("error").map(String::as_str), Some("access_denied"));
        assert_eq!(
            q.get("error_description").map(String::as_str),
            Some(SIGN_IN_TIMED_OUT_MSG)
        );
        assert_eq!(q.get("state").map(String::as_str), Some(ROUND_TRIP_STATE));
        assert!(!q.contains_key("code"));
        assert_eq!(url.fragment(), None);

        let link = expired_sign_in_link(&[
            ("redirect_uri", ROUND_TRIP_REDIRECT),
            ("state", ROUND_TRIP_STATE),
            ("client_id", &client_id),
            ("response_mode", "fragment"),
        ]);
        let url = expect_redirect(expired_sign_in(Some(&link), &db_client).await);
        assert_eq!(
            url.query(),
            Some("a=1&b=2"),
            "the error is not in the query"
        );
        let f: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(url.fragment().unwrap().as_bytes())
                .into_owned()
                .collect();
        assert_eq!(f.get("error").map(String::as_str), Some("access_denied"));
        assert_eq!(f.get("state").map(String::as_str), Some(ROUND_TRIP_STATE));

        // No state on the link: the redirect carries none.
        let link = expired_sign_in_link(&[
            ("redirect_uri", ROUND_TRIP_REDIRECT),
            ("client_id", &client_id),
        ]);
        let url = expect_redirect(expired_sign_in(Some(&link), &db_client).await);
        assert!(!url.query_pairs().any(|(k, _)| k == "state"), "{url}");

        // The first redirect_uri counts, whatever follows it.
        let link = expired_sign_in_link(&[
            ("redirect_uri", ROUND_TRIP_REDIRECT),
            ("redirect_uri", "https://attacker.example.org/cb"),
            ("client_id", &client_id),
        ]);
        let url = expect_redirect(expired_sign_in(Some(&link), &db_client).await);
        assert!(url.as_str().starts_with(ROUND_TRIP_REDIRECT), "{url}");

        let page = [
            // An unregistered redirect URI, also when a registered one follows it.
            expired_sign_in_link(&[
                ("redirect_uri", "https://attacker.example.org/cb"),
                ("redirect_uri", ROUND_TRIP_REDIRECT),
                ("client_id", &client_id),
            ]),
            // The registered URI with something appended is another URI.
            expired_sign_in_link(&[
                ("redirect_uri", "https://example.com/callback?a=1&b=2&c=3"),
                ("client_id", &client_id),
            ]),
            // An unknown client.
            expired_sign_in_link(&[
                ("redirect_uri", ROUND_TRIP_REDIRECT),
                ("client_id", "no-such-client"),
            ]),
            // A parameter missing, or none at all.
            expired_sign_in_link(&[("redirect_uri", ROUND_TRIP_REDIRECT)]),
            expired_sign_in_link(&[("client_id", &client_id)]),
            String::new(),
        ];
        for link in page {
            let answer = expired_sign_in(Some(&link), &db_client).await;
            assert!(
                matches!(answer, CustomError::LoginSessionExpired),
                "{link}: {answer:?}"
            );
        }
        assert!(matches!(
            expired_sign_in(None, &db_client).await,
            CustomError::LoginSessionExpired
        ));
    }

    #[derive(Deserialize)]
    struct SignInQueryParams {
        code: String,
    }

    /// EIP-191 sign helper — mirrors Eip155Suite::verify's prehash logic.
    fn eth_sign(key: &k256::ecdsa::SigningKey, msg: &str) -> String {
        let prefix = format!("\x19Ethereum Signed Message:\n{}", msg.len());
        let prehash: [u8; 32] = {
            let mut h = Keccak256::new();
            h.update(prefix.as_bytes());
            h.update(msg.as_bytes());
            h.finalize().into()
        };
        let (sig, rec_id) = key.sign_prehash_recoverable(&prehash).unwrap();
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&sig.to_bytes());
        bytes[64] = u8::from(rec_id) + 27;
        format!("0x{}", hex::encode(bytes))
    }

    #[tokio::test]
    async fn e2e_flow() {
        let Some((config, db_client)) = default_config().await else {
            return;
        };

        // Generate an eip155 keypair (same approach as Eip155Suite tests).
        let secret = k256::SecretKey::random(&mut rand::thread_rng());
        let signing_key = k256::ecdsa::SigningKey::from(&secret);
        let addr = address_from_verifying_key(signing_key.verifying_key());
        let address_str = format!("0x{}", eip55_checksum(&addr));
        let did = format!("did:pkh:eip155:1:{address_str}");

        let base_url = Url::parse("https://example.com").unwrap();
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(base_url.clone()),
            scope: Scope::new("openid".to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some(RFC7636_CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
            resource: None,
        };
        let (redirect_url, cookie) = authorize(params, &db_client).await.unwrap();
        let authorize_params: AuthorizeQueryParams =
            serde_urlencoded::from_str(redirect_url.split("/?").collect::<Vec<&str>>()[1]).unwrap();

        // Build the CAIP-122 message (EIP-4361 format for eip155). The login
        // path now enforces the Expiration Time (C1 safe subset), so include a
        // future exp — exactly as the real frontend already does.
        let expiration_time =
            (Utc::now() + Duration::hours(48)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let message = format!(
            "example.com wants you to sign in with your Ethereum account:\n\
             {address_str}\n\n\
             You are signing-in to example.com.\n\n\
             URI: https://example.com\n\
             Version: 1\n\
             Chain ID: 1\n\
             Nonce: {}\n\
             Issued At: 2023-04-17T11:01:24.862Z\n\
             Expiration Time: {expiration_time}\n\
             Resources:\n\
             - https://example.com",
            authorize_params.nonce,
        );
        let signature = eth_sign(&signing_key, &message);
        let siwx_cookie = serde_json::to_string(&SiwxCookie {
            did,
            message,
            signature,
        })
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{cookie}; {SIWX_COOKIE_KEY}={siwx_cookie}")).unwrap(),
        );
        let cookie = headers.typed_get::<headers::Cookie>().unwrap();
        let default_methods = vec!["pkh".to_string()];
        let default_namespaces = vec![
            "eip155".to_string(),
            "ed25519".to_string(),
            "p256".to_string(),
        ];
        let SignInOutcome { redirect_url, .. } = sign_in(
            &base_url,
            &default_methods,
            &default_namespaces,
            cookie,
            &db_client,
            None, // no synapse_client in tests
            None, // no matrix_server_name in tests
            None, // DID publication is off: no Synapse to publish into,
            None,
        )
        .await
        .unwrap();
        // Default (no response_mode): query delivery, never a fragment.
        assert!(
            redirect_url.fragment().is_none(),
            "default sign_in redirect must not carry a fragment: {redirect_url}"
        );
        let signin_params: SignInQueryParams =
            serde_urlencoded::from_str(redirect_url.query().unwrap()).unwrap();
        let oidc_signing_key = EcdsaSigningKey::generate();
        // The code is not a bearer token: /userinfo refuses it.
        assert!(
            userinfo(
                &config,
                &oidc_signing_key,
                None,
                UserInfoPayload {
                    access_token: Some(signin_params.code.clone()),
                },
                &db_client,
            )
            .await
            .is_err(),
            "/userinfo must refuse an authorization code"
        );
        // It is exchanged at the token endpoint, and the access token from the
        // exchange is accepted at /userinfo.
        let tokens = token(
            TokenForm {
                code: Some(signin_params.code),
                client_id: Some("client".into()),
                client_secret: Some("secret".into()),
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: Some(RFC7636_VERIFIER.into()),
                refresh_token: None,
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &oidc_signing_key,
            &config,
            &db_client,
            None,
        )
        .await
        .unwrap();
        let _ = userinfo(
            &config,
            &oidc_signing_key,
            None,
            UserInfoPayload {
                access_token: Some(
                    openidconnect::OAuth2TokenResponse::access_token(&tokens)
                        .secret()
                        .clone(),
                ),
            },
            &db_client,
        )
        .await
        .unwrap();
    }

    /// js-sdk v42 path: authorize with `response_mode=fragment` forwards the
    /// mode to the SPA, and sign_in delivers `#code=…&state=…` with NO query
    /// residue (v42 reads the authorization response ONLY from the fragment).
    #[tokio::test]
    async fn e2e_flow_fragment_response_mode() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };

        let secret = k256::SecretKey::random(&mut rand::thread_rng());
        let signing_key = k256::ecdsa::SigningKey::from(&secret);
        let addr = address_from_verifying_key(signing_key.verifying_key());
        let address_str = format!("0x{}", eip55_checksum(&addr));
        let did = format!("did:pkh:eip155:1:{address_str}");

        let base_url = Url::parse("https://example.com").unwrap();
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(base_url.clone()),
            scope: Scope::new("openid".to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some(RFC7636_CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            response_mode: Some("fragment".into()),
            resource: None,
        };
        let (redirect_url, cookie) = authorize(params, &db_client).await.unwrap();
        assert!(
            redirect_url.contains("&response_mode=fragment"),
            "authorize must forward response_mode to the SPA: {redirect_url}"
        );
        let authorize_params: AuthorizeQueryParams =
            serde_urlencoded::from_str(redirect_url.split("/?").collect::<Vec<&str>>()[1]).unwrap();

        let expiration_time =
            (Utc::now() + Duration::hours(48)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let message = format!(
            "example.com wants you to sign in with your Ethereum account:\n\
             {address_str}\n\n\
             You are signing-in to example.com.\n\n\
             URI: https://example.com\n\
             Version: 1\n\
             Chain ID: 1\n\
             Nonce: {}\n\
             Issued At: 2023-04-17T11:01:24.862Z\n\
             Expiration Time: {expiration_time}\n\
             Resources:\n\
             - https://example.com",
            authorize_params.nonce,
        );
        let signature = eth_sign(&signing_key, &message);
        let siwx_cookie = serde_json::to_string(&SiwxCookie {
            did,
            message,
            signature,
        })
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{cookie}; {SIWX_COOKIE_KEY}={siwx_cookie}")).unwrap(),
        );
        let cookie = headers.typed_get::<headers::Cookie>().unwrap();
        let SignInOutcome { redirect_url, .. } = sign_in(
            &base_url,
            &["pkh".to_string()],
            &["eip155".to_string()],
            cookie,
            &db_client,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert!(
            redirect_url.query().is_none(),
            "fragment mode must leave the redirect query untouched: {redirect_url}"
        );
        let fragment = redirect_url
            .fragment()
            .expect("fragment mode must deliver the response in the fragment");
        assert!(
            fragment.contains("code="),
            "fragment must carry the code: {redirect_url}"
        );
        assert!(
            fragment.contains("state=state"),
            "fragment must carry the state: {redirect_url}"
        );
    }

    /// Redirect URIs match the registration exactly, query included.
    #[test]
    fn redirect_uri_matching_is_exact() {
        let client = |registered: &str| {
            ClientEntry::new(
                "secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new(registered.into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            )
        };
        let uri = |u: &str| RedirectUrl::new(u.into()).unwrap();

        let plain = client("https://example.com/cb");
        assert!(redirect_uri_is_registered(
            &plain,
            &uri("https://example.com/cb")
        ));
        assert!(!redirect_uri_is_registered(
            &plain,
            &uri("https://example.com/cb?x=1")
        ));
        assert!(!redirect_uri_is_registered(
            &plain,
            &uri("https://example.com/cb/x")
        ));
        assert!(!redirect_uri_is_registered(
            &plain,
            &uri("https://example.com/cb#x")
        ));

        let with_query = client("https://example.com/?no_universal_links=true");
        assert!(redirect_uri_is_registered(
            &with_query,
            &uri("https://example.com/?no_universal_links=true")
        ));
        assert!(!redirect_uri_is_registered(
            &with_query,
            &uri("https://example.com/")
        ));
        assert!(!redirect_uri_is_registered(
            &with_query,
            &uri("https://example.com/?no_universal_links=true&x=1")
        ));
    }

    #[tokio::test]
    async fn authorize_rejects_unsupported_response_mode() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(Url::parse("https://example.com").unwrap()),
            scope: Scope::new("openid".to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            response_mode: Some("form_post".into()),
            resource: None,
        };
        match authorize(params, &db_client).await {
            Err(CustomError::BadRequest(msg)) => {
                assert!(
                    msg.contains("form_post"),
                    "rejection must name the bad value: {msg}"
                );
            }
            other => panic!("expected BadRequest for response_mode=form_post, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn authorize_accepts_query_response_mode_without_forwarding() {
        // Explicit "query" is valid but default: the SPA URL stays byte-identical
        // to the absent-param case (nothing forwarded).
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(Url::parse("https://example.com").unwrap()),
            scope: Scope::new("openid".to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            response_mode: Some("query".into()),
            resource: None,
        };
        let (redirect_url, _cookie) = authorize(params, &db_client).await.unwrap();
        assert!(
            !redirect_url.contains("response_mode"),
            "explicit query mode must not be forwarded: {redirect_url}"
        );
    }

    /// A config whose issuer is `https://siwx-oidc.example.com/`; everything
    /// else keeps its default (standalone mode, no legal URIs).
    fn discovery_config() -> Config {
        Config {
            base_url: Url::parse("https://siwx-oidc.example.com/").unwrap(),
            ..Config::default()
        }
    }

    #[test]
    fn provider_metadata_advertises_response_modes() {
        // js-sdk v42 `isValidAuthMetadata` hard-requires both modes.
        let value = provider_metadata_value(&discovery_config(), false).unwrap();
        assert_eq!(
            value["response_modes_supported"],
            serde_json::json!(["query", "fragment"])
        );
    }

    #[tokio::test]
    async fn authorize_accepts_matrix_scopes() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(
                Url::parse("https://example.com").unwrap(),
            ),
            scope: Scope::new(
                "openid urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:ABCDEF".to_string(),
            ),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            // C2 Step 4a: PKCE is mandatory for the code flow — a valid S256
            // challenge so this scope-acceptance test exercises the real path.
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
                    resource: None,
};
        let result = authorize(params, &db_client).await;
        assert!(
            result.is_ok(),
            "authorize must accept Matrix scopes: {:?}",
            result.err()
        );
    }

    #[test]
    fn discovery_metadata_contains_matrix_scopes() {
        let pm = metadata(&discovery_config()).unwrap();
        let json = serde_json::to_value(&pm).unwrap();
        let scopes = json["scopes_supported"]
            .as_array()
            .expect("scopes_supported must be an array");
        let scope_strings: Vec<&str> = scopes.iter().map(|s| s.as_str().unwrap()).collect();

        // Core OIDC scopes
        assert!(scope_strings.contains(&"openid"), "missing openid");
        assert!(scope_strings.contains(&"profile"), "missing profile");

        // Stable Matrix scopes
        assert!(
            scope_strings.contains(&"urn:matrix:client:api:*"),
            "missing stable urn:matrix:client:api:*"
        );
        assert!(
            scope_strings.contains(&"urn:matrix:client:device:*"),
            "missing stable urn:matrix:client:device:*"
        );

        // MSC2967 unstable Matrix scopes (used by Element X)
        assert!(
            scope_strings.contains(&"urn:matrix:org.matrix.msc2967.client:api:*"),
            "missing unstable urn:matrix:org.matrix.msc2967.client:api:*"
        );
        assert!(
            scope_strings.contains(&"urn:matrix:org.matrix.msc2967.client:device:*"),
            "missing unstable urn:matrix:org.matrix.msc2967.client:device:*"
        );
    }

    /// The OIDC `sub` is the user's DID, the same value for every client
    /// (`docs/identity-model.md`), which is the definition of a *public*
    /// subject type. Discovery used to say `pairwise`, which promises a
    /// different `sub` per client and would lead a relying party to expect one.
    #[test]
    fn discovery_advertises_public_subjects_only() {
        let value = provider_metadata_value(&discovery_config(), true).unwrap();
        assert_eq!(
            value["subject_types_supported"],
            serde_json::json!(["public"]),
            "the sub is the DID, identical for every client"
        );
    }

    /// Discovery says what this deployment serves: the one response type and the one subject
    /// type that exist, and the provider-specific scope and claims only where userinfo can
    /// carry them (the Matrix ID needs a server name, the mailbox address a mail domain).
    #[test]
    fn discovery_lists_only_what_is_served() {
        let both = Config {
            mail_domain: Some("matrix.example.org".into()),
            matrix_server_name: Some("matrix.example.org".into()),
            ..discovery_config()
        };
        let value = provider_metadata_value(&both, true).unwrap();
        assert_eq!(
            value["response_types_supported"],
            serde_json::json!(["code"]),
            "the implicit flows are not implemented"
        );
        assert_eq!(
            value["subject_types_supported"],
            serde_json::json!(["public"]),
            "sub is the same DID for every client"
        );

        let listed = |value: &serde_json::Value, key: &str, item: &str| {
            value[key]
                .as_array()
                .unwrap_or_else(|| panic!("{key} must be an array"))
                .iter()
                .any(|s| s.as_str() == Some(item))
        };
        assert!(listed(&value, "scopes_supported", "io.inblock.mail"));
        for claim in ["io.inblock.mailbox", "io.inblock.mxid"] {
            assert!(listed(&value, "claims_supported", claim), "{claim} missing");
        }

        let cases = [
            (
                "a mail domain alone",
                Some("matrix.example.org"),
                None,
                true,
                false,
            ),
            (
                "a server name alone",
                None,
                Some("matrix.example.org"),
                false,
                true,
            ),
            ("neither", None, None, false, false),
        ];
        for (what, mail_domain, server_name, mail, mxid) in cases {
            let config = Config {
                mail_domain: mail_domain.map(str::to_string),
                matrix_server_name: server_name.map(str::to_string),
                ..discovery_config()
            };
            let value = provider_metadata_value(&config, true).unwrap();
            assert_eq!(
                listed(&value, "scopes_supported", "io.inblock.mail"),
                mail,
                "{what}: the mail scope"
            );
            assert_eq!(
                listed(&value, "claims_supported", "io.inblock.mailbox"),
                mail,
                "{what}: the mailbox claim"
            );
            assert_eq!(
                listed(&value, "claims_supported", "io.inblock.mxid"),
                mxid,
                "{what}: the Matrix ID claim"
            );
            assert!(
                listed(&value, "scopes_supported", "urn:matrix:client:api:*"),
                "{what}: the Matrix scopes are listed whatever else is"
            );
        }
    }

    /// `POST /token` reads the client secret from an `Authorization: Basic`
    /// header (`client_secret_basic`), from the form (`client_secret_post`), and
    /// accepts a public client with no secret (`none`). Discovery lists what
    /// the endpoint implements, so a client that picks the RFC 8414 default
    /// (`client_secret_basic`) finds it.
    #[test]
    fn discovery_advertises_every_client_authentication_method_the_token_endpoint_accepts() {
        let value = provider_metadata_value(&discovery_config(), true).unwrap();
        assert_eq!(
            value["token_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_basic", "client_secret_post", "none"]),
        );
    }

    #[test]
    fn provider_metadata_advertises_msc4191_account_management() {
        // AC1: served metadata must include account_management_uri and an
        // account_management_actions_supported array containing the four real
        // actions plus their session_* aliases. Synapse forwards this document
        // verbatim to /_matrix/client/v1/auth_metadata (verified live).
        let value = provider_metadata_value(&discovery_config(), true).unwrap();

        assert_eq!(
            value["account_management_uri"], "https://siwx-oidc.example.com/account",
            "account_management_uri must default to {{base}}/account"
        );

        let actions: Vec<&str> = value["account_management_actions_supported"]
            .as_array()
            .expect("account_management_actions_supported must be an array")
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        for required in [
            "org.matrix.profile",
            "org.matrix.devices_list",
            "org.matrix.device_view",
            "org.matrix.device_delete",
            "org.matrix.cross_signing_reset",
            "org.matrix.account_deactivate",
            "io.inblock.account_erase",
            "io.inblock.account_reactivate",
            "org.matrix.sessions_list",
            "org.matrix.session_view",
            "org.matrix.session_end",
        ] {
            assert!(actions.contains(&required), "missing action {required}");
        }
    }

    #[test]
    fn provider_metadata_advertises_resolve_only_when_it_can_answer() {
        let on = provider_metadata_value(&discovery_config(), true).unwrap();
        assert_eq!(
            on[RESOLVE_ENDPOINT_METADATA_KEY], "https://siwx-oidc.example.com/resolve",
            "the advertised endpoint must be {{base}}/resolve, the route axum serves"
        );
        assert_eq!(
            RESOLVE_ENDPOINT_METADATA_KEY, "io.inblock.resolve_endpoint",
            "the Element Web resolve-did-search patch reads this exact key"
        );

        let off = provider_metadata_value(&discovery_config(), false).unwrap();
        assert!(
            off.get(RESOLVE_ENDPOINT_METADATA_KEY).is_none(),
            "a deployment that would answer 503 must not advertise the route"
        );
    }

    /// Discovery advertises exactly the response types `authorize` accepts.
    #[test]
    fn discovery_advertises_only_the_code_response_type() {
        for matrix_ready in [true, false] {
            let value = provider_metadata_value(&discovery_config(), matrix_ready).unwrap();
            assert_eq!(
                value["response_types_supported"],
                serde_json::json!(["code"])
            );
        }
    }

    #[test]
    fn provider_metadata_honours_account_management_uri_override() {
        let config = Config {
            account_management_uri: Some(Url::parse("https://account.example.com/manage").unwrap()),
            ..discovery_config()
        };
        let value = provider_metadata_value(&config, true).unwrap();
        assert_eq!(
            value["account_management_uri"],
            "https://account.example.com/manage"
        );
    }

    /// Without a Synapse client or a Matrix server name every account action
    /// answers 400, so neither the account page nor its actions may be
    /// advertised, even when the operator configured the page's URL.
    #[test]
    fn account_management_is_advertised_only_when_the_actions_can_run() {
        let config = Config {
            account_management_uri: Some(Url::parse("https://account.example.com/manage").unwrap()),
            ..discovery_config()
        };
        let standalone = provider_metadata_value(&config, false).unwrap();
        for key in [
            "account_management_uri",
            "account_management_actions_supported",
        ] {
            assert!(
                standalone.get(key).is_none(),
                "{key} must not be advertised without Synapse and a server name: {standalone}"
            );
        }
        let ready = provider_metadata_value(&config, true).unwrap();
        assert!(ready["account_management_actions_supported"].is_array());
    }

    /// The terms of service and privacy policy are the deployment's own, so
    /// discovery carries exactly what the operator configured and omits an
    /// unset field rather than pointing at a default document.
    #[test]
    fn discovery_advertises_legal_uris_only_when_configured() {
        let unset = provider_metadata_value(&discovery_config(), false).unwrap();
        assert!(
            unset.get("op_tos_uri").is_none(),
            "no default terms of service may be advertised: {unset}"
        );
        assert!(
            unset.get("op_policy_uri").is_none(),
            "no default privacy policy may be advertised: {unset}"
        );

        let config = Config {
            op_tos_uri: Some(Url::parse("https://legal.example.org/terms").unwrap()),
            op_policy_uri: Some(Url::parse("https://legal.example.org/privacy").unwrap()),
            ..discovery_config()
        };
        let set = provider_metadata_value(&config, false).unwrap();
        assert_eq!(set["op_tos_uri"], "https://legal.example.org/terms");
        assert_eq!(set["op_policy_uri"], "https://legal.example.org/privacy");
    }

    /// The footer of the server-rendered pages links exactly what discovery
    /// advertises: nothing when nothing is configured, and each document only
    /// when it is.
    #[test]
    fn the_legal_footer_links_only_configured_documents() {
        let tos = Url::parse("https://legal.example.org/terms?v=1&lang=en").unwrap();
        let policy = Url::parse("https://legal.example.org/privacy").unwrap();

        assert_eq!(legal_footer_html(None, None), "", "no terms, no footer");

        let both = legal_footer_html(Some(&tos), Some(&policy));
        assert!(both.contains(
            r#"<a href="https://legal.example.org/terms?v=1&amp;lang=en">Terms of Use</a>"#
        ));
        assert!(both.contains(r#"<a href="https://legal.example.org/privacy">Privacy Policy</a>"#));
        assert!(!both.contains("/legal/"), "{both}");

        let tos_only = legal_footer_html(Some(&tos), None);
        assert!(tos_only.contains("Terms of Use") && !tos_only.contains("Privacy Policy"));
        let policy_only = legal_footer_html(None, Some(&policy));
        assert!(policy_only.contains("Privacy Policy") && !policy_only.contains("Terms of Use"));
    }

    /// A page title names the deployment it came from, never a fixed brand.
    #[test]
    fn a_page_title_names_the_issuer_host_not_a_brand() {
        assert_eq!(
            page_title("Account", "https://id.example.org/"),
            "Account · id.example.org"
        );
        assert_eq!(page_title("Account", "not a url"), "Account");
        assert!(!page_title("Account", "https://id.example.org").contains("inblock"));
    }

    /// Standalone discovery lists only what a standalone deployment serves.
    /// Introspection answers 404 there and the device-code poll is refused, so
    /// neither the endpoints nor the grant type may be advertised; revocation
    /// works in both modes and stays.
    #[test]
    fn discovery_advertises_introspection_and_the_device_grant_only_in_delegated_auth_mode() {
        let standalone = provider_metadata_value(&discovery_config(), false).unwrap();
        for key in [
            "introspection_endpoint",
            "introspection_endpoint_auth_methods_supported",
            "device_authorization_endpoint",
        ] {
            assert!(
                standalone.get(key).is_none(),
                "standalone discovery must not advertise {key}: {standalone}"
            );
        }
        assert_eq!(
            standalone["grant_types_supported"],
            serde_json::json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(
            standalone["revocation_endpoint"],
            "https://siwx-oidc.example.com/oauth2/revoke"
        );

        let delegated = provider_metadata_value(
            &Config {
                mas_shared_secret: Some("shared-secret".to_string()),
                ..discovery_config()
            },
            false,
        )
        .unwrap();
        assert_eq!(
            delegated["introspection_endpoint"],
            "https://siwx-oidc.example.com/oauth2/introspect"
        );
        assert_eq!(
            delegated["introspection_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_post", "bearer"])
        );
        assert_eq!(
            delegated["device_authorization_endpoint"],
            "https://siwx-oidc.example.com/device_authorization"
        );
        assert_eq!(
            delegated["grant_types_supported"],
            serde_json::json!([
                "authorization_code",
                "refresh_token",
                DEVICE_CODE_GRANT_TYPE
            ])
        );
        assert_eq!(
            delegated["revocation_endpoint"],
            "https://siwx-oidc.example.com/oauth2/revoke"
        );
    }

    /// The token endpoint refuses the device-code grant outside delegated-auth
    /// mode, even for a code a user already approved, and leaves the code as
    /// it was: nothing is redeemed, nothing is issued.
    #[tokio::test]
    async fn the_device_code_grant_is_refused_outside_delegated_auth_mode() {
        let Some((config, db)) = default_config().await else {
            return;
        };
        assert!(
            !delegated_auth_enabled(&config),
            "Config::default() is standalone"
        );
        let device_code = format!("dvc_standalone-{}", Uuid::new_v4().simple());
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!(
                    "SA-{}",
                    Uuid::new_v4().simple()
                )),
                legacy_user_code: None,
                client_id: "client".to_string(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some("did:key:zDnSTANDALONEDEVICECODE".to_string()),
                device_id: None,
                last_poll: None,
                created_at: Utc::now().timestamp(),
                auth_ms: None,
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();

        let refused = token(
            TokenForm {
                code: None,
                client_id: Some("client".to_string()),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &config,
            &db,
            None,
        )
        .await;
        match refused {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::UnsupportedGrantType)
            }
            Err(other) => panic!("expected unsupported_grant_type, got {other:?}"),
            Ok(_) => panic!("a standalone deployment must not redeem a device code"),
        }
        let (device_ref, entry) = db
            .get_device_code(&device_code)
            .await
            .unwrap()
            .expect("the refused code must be left in place");
        assert_eq!(entry.status, DeviceCodeStatus::Approved);
        db.delete_device_code(&device_ref).await.ok();
    }

    /// A device-code poll that loses the claim to a concurrent poll logs that at
    /// `debug!`. The device code is the credential the device polls with, so the
    /// line names its fingerprint, never the code. Needs Redis.
    #[tokio::test]
    async fn a_device_poll_that_loses_the_claim_logs_the_code_only_as_a_fingerprint() {
        use siwx_oidc::redact::fingerprint;

        let Some((config, db)) = default_config().await else {
            return;
        };
        let config = Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            ..config
        };
        let device_code = format!("dvc_claimlost-{}", Uuid::new_v4().simple());
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!(
                    "CL-{}",
                    Uuid::new_v4().simple()
                )),
                legacy_user_code: None,
                client_id: "client".to_string(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some("did:key:zDnCLAIMLOST".to_string()),
                device_id: None,
                last_poll: None,
                created_at: Utc::now().timestamp(),
                auth_ms: None,
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        assert!(
            db.try_claim_device_code(&device_code).await.unwrap(),
            "the winning poll claims the code"
        );

        let logs = siwx_oidc::test_support::LogCapture::start();
        let losing = token(
            TokenForm {
                code: None,
                client_id: Some("client".to_string()),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &config,
            &db,
            None,
        )
        .await;
        let output = logs.output();
        match losing {
            Err(CustomError::BadRequestToken(e)) => assert_eq!(
                e.error,
                CoreErrorResponseType::Extension("authorization_pending".to_string())
            ),
            other => panic!(
                "the losing poll must be told to wait: {:?}",
                other.map(|_| ())
            ),
        }
        assert!(
            output.contains(&fingerprint(&device_code)),
            "the claim-lost line names the code's fingerprint; captured:\n{output}"
        );
        assert!(
            !output.contains(&device_code),
            "the device code appears in the logs in the clear:\n{output}"
        );
        if let Ok(Some((device_ref, _))) = db.get_device_code(&device_code).await {
            db.delete_device_code(&device_ref).await.ok();
        }
    }

    #[tokio::test]
    async fn authorize_accepts_matrix_only_scopes_without_openid() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(
                Url::parse("https://example.com").unwrap(),
            ),
            scope: Scope::new(
                "urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:ABCDEF".to_string(),
            ),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            // C2 Step 4a: PKCE is mandatory for the code flow — a valid S256
            // challenge so this scope-acceptance test exercises the real path.
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
                    resource: None,
};
        let result = authorize(params, &db_client).await;
        assert!(
            result.is_ok(),
            "authorize must accept Matrix-only scopes (no openid): {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn authorize_rejects_invalid_scope() {
        let Some((_config, db_client)) = default_config().await else {
            return;
        };
        let params = AuthorizeParams {
            client_id: "client".into(),
            redirect_uri: RedirectUrl::from_url(Url::parse("https://example.com").unwrap()),
            scope: Scope::new("profile email".to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: None,
            code_challenge_method: None,
            response_mode: None,
            resource: None,
        };
        let result = authorize(params, &db_client).await;
        assert!(
            result.is_err(),
            "authorize must reject scopes without openid or urn:matrix:*"
        );
    }

    #[test]
    fn test_extract_device_id_from_scope() {
        // Stable prefix
        assert_eq!(
            scope_device_id(
                "openid urn:matrix:client:api:* urn:matrix:client:device:W6ujlqyJoG5+BxH9eLdYgizkylgTS9z6ZzWqRM0FIBQ"
            ).unwrap(),
            Some("W6ujlqyJoG5+BxH9eLdYgizkylgTS9z6ZzWqRM0FIBQ".to_string())
        );
        assert_eq!(
            scope_device_id(
                "openid urn:matrix:client:api:* urn:matrix:client:device:SIWX_43efbac7"
            )
            .unwrap(),
            Some("SIWX_43efbac7".to_string())
        );
        // MSC2967 unstable prefix (used by Element X)
        assert_eq!(
            scope_device_id(
                "urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:CW2fdkGgZZW8StwGioe2CVKBb3685OjKt8wRUR0iZyc"
            ).unwrap(),
            Some("CW2fdkGgZZW8StwGioe2CVKBb3685OjKt8wRUR0iZyc".to_string())
        );
        // Device ID with slash (base64url-encoded, as sent by Element X)
        assert_eq!(
            scope_device_id(
                "urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:r8LXBERpNLfhbR3a/Wy1m9xE6ennsd2RJltz0xLrt3A"
            ).unwrap(),
            Some("r8LXBERpNLfhbR3a/Wy1m9xE6ennsd2RJltz0xLrt3A".to_string())
        );
        // The charset rule: a comma (or any character outside [A-Za-z0-9._~+/-]) or a length
        // outside 1..=64 is an error, not a missing proposal.
        for bad in ["X,Y", ",", "a=b", "a:b", "é", &"A".repeat(65)] {
            let scope = format!("openid urn:matrix:client:device:{bad}");
            assert_eq!(scope_device_id(&scope), Err(InvalidDeviceId), "{bad}");
        }
        assert_eq!(
            scope_device_id("urn:matrix:client:device:ABCDEFGHIJ urn:matrix:client:device:X,Y"),
            Err(InvalidDeviceId),
            "every proposal is checked, not only the first"
        );
        for ok in ["ABCDEFGHIJ", "a.b_c~d-e", &"A".repeat(64)] {
            let scope = format!("openid urn:matrix:client:device:{ok}");
            assert_eq!(scope_device_id(&scope), Ok(Some(ok.to_string())));
        }
        assert_eq!(scope_device_id("openid").unwrap(), None);
        assert_eq!(
            scope_device_id("openid urn:matrix:client:api:*").unwrap(),
            None
        );
        assert_eq!(
            scope_device_id("openid urn:matrix:client:device:").unwrap(),
            None
        );
    }

    #[test]
    fn test_resolve_device_id_uses_proposed() {
        let id = resolve_device_id(Some("2VeUcPZUV5"));
        assert_eq!(id, "2VeUcPZUV5");
    }

    #[test]
    fn test_resolve_device_id_mints_when_absent() {
        let id = resolve_device_id(None);
        assert!(id.starts_with("SIWX_"));
        assert_eq!(id.len(), "SIWX_".len() + 8);
    }

    /// Build a minimal CAIP-122-shaped message, optionally carrying an
    /// `Expiration Time:` line (mirrors what the browser frontend would emit).
    fn login_message_with_exp(exp: Option<&str>) -> String {
        let mut msg = String::from(
            "example.com wants you to sign in with your Ethereum account:\n\
             0xabc\n\n\
             You are signing-in to example.com.\n\n\
             URI: https://example.com\n\
             Version: 1\n\
             Chain ID: 1\n\
             Nonce: deadbeef\n\
             Issued At: 2023-04-17T11:01:24.862Z\n",
        );
        if let Some(e) = exp {
            msg.push_str(&format!("Expiration Time: {e}\n"));
        }
        msg.push_str("Resources:\n- https://example.com");
        msg
    }

    /// Enforce-if-present: a message with NO `Expiration Time` line is ACCEPTED.
    /// This is the headless-client (siwx-oidc-auth) login path — its
    /// `build_message` omits the line, and rejecting it would brick the agent
    /// fleet.
    #[test]
    fn login_expiration_missing_is_accepted() {
        let now = Utc::now();
        let msg = login_message_with_exp(None);
        assert!(
            enforce_login_expiration(&msg, now).is_ok(),
            "a message with no Expiration Time must be accepted (headless clients omit it)"
        );
    }

    /// Enforce-if-present: a message WITH an Expiration Time in the PAST (beyond
    /// the skew) is REJECTED with an "expired" error.
    #[test]
    fn login_expiration_present_but_expired_is_rejected() {
        let now = Utc::now();
        let past = (now - Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let msg = login_message_with_exp(Some(&past));
        let err = enforce_login_expiration(&msg, now)
            .expect_err("a present-but-expired Expiration Time must be rejected");
        let rendered = format!("{err:?}").to_lowercase();
        assert!(
            rendered.contains("expire"),
            "rejection must mention expiry: {rendered}"
        );
    }

    /// Enforce-if-present: a message WITH a future Expiration Time is ACCEPTED.
    #[test]
    fn login_expiration_present_and_future_is_accepted() {
        let now = Utc::now();
        let future =
            (now + Duration::hours(48)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let msg = login_message_with_exp(Some(&future));
        assert!(
            enforce_login_expiration(&msg, now).is_ok(),
            "a future Expiration Time must be accepted"
        );
    }
}

/// **H11** — the alias tier and the DID tier stay separated.
///
/// # What is being pinned, and why it is a security test
///
/// `SynapseClient::provision_user`'s second argument is the account's
/// **displayname**, and displayname is user-writable: it routes through
/// Synapse's `set_field` -> `set_displayname` and never reaches the
/// profile-field guard the `io.inblock.did` denylist installs. That was not
/// inferred, it was measured — `docs/audits/2026-09-10-msc4133-acl-probe.md`
/// leg 5, where a plain user's PUT to `displayname` answered **200** on the
/// very image where the same user's PUT to `io.inblock.did` answered 403.
///
/// So passing the DID there published a provider-looking DID into a field any
/// user can rewrite, and a consumer reading displayname-as-a-DID could be
/// handed somebody else's. The fix is one argument; the test is here because
/// nothing else about the system changes if it regresses — provisioning still
/// succeeds, sign-in still works, and every other test stays green.
///
/// # The mock
///
/// Extends `localpart.rs`'s `spawn_mock_synapse` pattern (in-process axum on an
/// ephemeral port, built only from crates already in `[dependencies]`) to the
/// four MAS endpoints `provision_synapse_device` touches, recording every
/// request body. `did_publication` is `None` throughout: these tests are about
/// the alias tier, and `None` keeps them free of the Redis-backed admin mint
/// that the DID tier needs.
#[cfg(test)]
mod provision_synapse_device_tests {
    use super::*;
    use axum::extract::State;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Mixed case ON PURPOSE: a `did:key` payload is case-sensitive, and the
    /// legacy localpart derived from it is lowercased. A test using an
    /// all-lowercase DID could not tell "displayname is the localpart" apart
    /// from "displayname is the DID, lowercased".
    const DID: &str = "did:key:zDnaeUKTWUXc1mxSoRrEfV6wPWmQyHrKuTHLZgAkyUKfSbeMB";
    const LOCALPART: &str = "k3f9x2q7ab4d8m1p";
    const SERVER_NAME: &str = "inblock.io";

    /// A localpart that was genuinely RESOLVED against Synapse — the normal
    /// case, and the only one under which the DID tier may be written.
    ///
    /// Spelled out per call site rather than defaulted so that `degraded` stays
    /// visible: it is the field that decides whether a durable signed assertion
    /// is minted, and hiding it behind a `Default` would stop these tests
    /// documenting which case they exercise.
    fn resolved_identity() -> crate::localpart::ResolvedIdentity {
        crate::localpart::ResolvedIdentity {
            localpart: LOCALPART.to_string(),
            is_new: false,
            degraded: false,
        }
    }

    /// A localpart that was GUESSED because the Synapse probe failed
    /// (`localpart::resolve_identity_or_legacy`'s fail-safe fallback).
    fn degraded_identity() -> crate::localpart::ResolvedIdentity {
        crate::localpart::ResolvedIdentity {
            localpart: LOCALPART.to_string(),
            is_new: false,
            degraded: true,
        }
    }

    #[derive(Clone)]
    struct MockState {
        /// Request bodies, keyed by the MAS endpoint's last path segment.
        calls: Arc<Mutex<HashMap<String, Vec<serde_json::Value>>>>,
        /// True when `is_localpart_available` should answer "free" (a brand-new
        /// account), false when it should answer "taken" (a returning one).
        localpart_free: bool,
        /// Body served by `GET /_matrix/client/v3/profile/{mxid}`, as a
        /// `(status, json)` pair. `M_UNKNOWN` at 404 is the ONLY shape
        /// `has_profile_row` reads as "truly absent" (see its table).
        profile_reply: (axum::http::StatusCode, serde_json::Value),
    }

    async fn record(
        state: &MockState,
        endpoint: &str,
        body: serde_json::Value,
    ) -> axum::response::Response {
        state
            .calls
            .lock()
            .unwrap()
            .entry(endpoint.to_string())
            .or_default()
            .push(body);
        (axum::http::StatusCode::OK, Json(serde_json::json!({}))).into_response()
    }

    async fn spawn(
        localpart_free: bool,
        profile_reply: (axum::http::StatusCode, serde_json::Value),
    ) -> (
        SynapseClient,
        Arc<Mutex<HashMap<String, Vec<serde_json::Value>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let calls: Arc<Mutex<HashMap<String, Vec<serde_json::Value>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let state = MockState {
            calls: calls.clone(),
            localpart_free,
            profile_reply,
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral mock-synapse port");
        let addr = listener.local_addr().expect("mock-synapse local_addr");

        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(|State(s): State<MockState>| async move {
                    if s.localpart_free {
                        (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({"available": true})),
                        )
                            .into_response()
                    } else {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"errcode": "M_USER_IN_USE"})),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/_synapse/mas/provision_user",
                post(
                    |State(s): State<MockState>, Json(b): Json<serde_json::Value>| async move {
                        record(&s, "provision_user", b).await
                    },
                ),
            )
            .route(
                "/_synapse/mas/upsert_device",
                post(
                    |State(s): State<MockState>, Json(b): Json<serde_json::Value>| async move {
                        record(&s, "upsert_device", b).await
                    },
                ),
            )
            .route(
                "/_synapse/mas/allow_cross_signing_reset",
                post(
                    |State(s): State<MockState>, Json(b): Json<serde_json::Value>| async move {
                        record(&s, "allow_cross_signing_reset", b).await
                    },
                ),
            )
            .route(
                "/_matrix/client/v3/profile/{mxid}",
                get(|State(s): State<MockState>| async move {
                    (s.profile_reply.0, Json(s.profile_reply.1.clone())).into_response()
                }),
            )
            .route(
                "/_matrix/client/v3/profile/{mxid}/{field}",
                axum::routing::put(
                    |State(s): State<MockState>, Json(b): Json<serde_json::Value>| async move {
                        record(&s, "publish_did_field", b).await
                    },
                ),
            )
            // Anything the routes above do not claim is recorded under
            // `unmatched`, so a test can assert that a request was NOT made.
            // Without this, "no profile write happened" would be a vacuous
            // assertion about a key the mock never writes under any
            // circumstances — the exact shape of a test that passes while
            // proving nothing.
            .fallback(
                |State(s): State<MockState>, req: axum::extract::Request| async move {
                    let seen = serde_json::json!({
                        "method": req.method().to_string(),
                        "path": req.uri().path().to_string(),
                    });
                    record(&s, "unmatched", seen).await
                },
            )
            .with_state(state);

        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock-synapse");
        });
        let client = SynapseClient::new(&format!("http://{addr}"), "shared-secret");
        (client, calls, handle)
    }

    /// Every `provision_user` body recorded by the mock.
    fn provision_bodies(
        calls: &Arc<Mutex<HashMap<String, Vec<serde_json::Value>>>>,
    ) -> Vec<serde_json::Value> {
        calls
            .lock()
            .unwrap()
            .get("provision_user")
            .cloned()
            .unwrap_or_default()
    }

    /// Assert a recorded `provision_user` body seeds the displayname with the
    /// generated alias and NOT with the DID, in any spelling.
    fn assert_alias_is_not_the_did(body: &serde_json::Value) {
        let display = body["set_displayname"]
            .as_str()
            .expect("provision_user must send set_displayname");
        assert_eq!(
            body["localpart"].as_str().unwrap(),
            LOCALPART,
            "the localpart must be the one the caller resolved, not one re-derived here"
        );
        assert_eq!(
            display,
            siwx_oidc::alias::alias_for(DID),
            "the displayname seed must be the generated alias (ACL probe leg 5: displayname \
             is USER-WRITABLE, so a DID published there is not provider-owned — and the \
             localpart, the interim seed, is unreadable)"
        );
        assert_ne!(display, DID, "the DID must never be the displayname");
        assert_ne!(
            display, LOCALPART,
            "the interim localpart seed is superseded by the alias"
        );
        // Case-insensitively too: `legacy_localpart` lowercases, so a
        // regression that passed a lowercased DID would still be a DID in a
        // user-writable field.
        assert!(
            !display.to_ascii_lowercase().contains("did:"),
            "no DID in any spelling may reach the alias tier: {display}"
        );
    }

    /// H11, first sign-in: a brand-new account is provisioned with the
    /// generated alias as its displayname.
    #[tokio::test]
    async fn h11_first_signin_seeds_displayname_with_the_alias_never_the_did() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ true,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;

        let device_id = provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None, // DID publication off: this test is about the alias tier
        )
        .await;
        assert_eq!(device_id.as_deref(), Some("SIWX_test"));

        let bodies = provision_bodies(&calls);
        assert_eq!(
            bodies.len(),
            1,
            "a new account is provisioned exactly once: {bodies:?}"
        );
        assert_alias_is_not_the_did(&bodies[0]);
        handle.abort();
    }

    /// H11, self-heal: the row-absent repair path uses the same seed.
    ///
    /// This is the second (and only other) `provision_user` call site. A fix
    /// applied to just the first one would leave the DID leaking into
    /// displayname for exactly the accounts that are already damaged.
    #[tokio::test]
    async fn h11_self_heal_seeds_displayname_with_the_alias_never_the_did() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            // The one 404 shape `has_profile_row` reads as truly absent.
            (
                axum::http::StatusCode::NOT_FOUND,
                serde_json::json!({"errcode": "M_UNKNOWN", "error": "No row found"}),
            ),
        )
        .await;

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None,
        )
        .await;

        let bodies = provision_bodies(&calls);
        assert_eq!(
            bodies.len(),
            1,
            "the self-heal must re-run provisioning exactly once: {bodies:?}"
        );
        assert_alias_is_not_the_did(&bodies[0]);
        handle.abort();
    }

    /// Pure discriminator: only the two strings provisioning ever seeded are
    /// "ours". Unit-tested separately from the async path because it is the
    /// whole safety argument for rewriting someone's profile.
    #[test]
    fn provider_written_displayname_matches_only_our_own_seeds() {
        assert!(
            provider_written_displayname(DID, DID, LOCALPART),
            "the raw DID was our seed until 2026-09-10"
        );
        assert!(
            provider_written_displayname(LOCALPART, DID, LOCALPART),
            "the bare localpart was our seed until 2026-09-11"
        );
        assert!(
            !provider_written_displayname("Ayla Tikhonov", DID, LOCALPART),
            "a generated alias is the user's the moment it is written"
        );
        assert!(!provider_written_displayname(
            "A Name The User Chose",
            DID,
            LOCALPART
        ));
        assert!(
            !provider_written_displayname("", DID, LOCALPART),
            "an empty name is not a seed we wrote"
        );
        // Byte-equality, not prefix and not case-folded: all three of these are
        // strings a USER could plausibly set, and rewriting them would be the
        // clobber this discriminator exists to prevent.
        assert!(!provider_written_displayname(
            &DID.to_uppercase(),
            DID,
            LOCALPART
        ));
        assert!(!provider_written_displayname(
            &format!("{DID} (me)"),
            DID,
            LOCALPART
        ));
        assert!(!provider_written_displayname(
            &LOCALPART[..8],
            DID,
            LOCALPART
        ));
    }

    /// MIGRATION, the case that motivated it: an account still carrying the raw
    /// DID as its displayname — every account provisioned before 2026-09-10 —
    /// is rewritten to the alias at its next sign-in.
    ///
    /// Leaving it does not open a forgery path (anyone can set any
    /// displayname), but it perpetuates the convention that displayname carries
    /// the DID, which is what makes a consumer read it as identity at all.
    #[tokio::test]
    async fn alias_migration_rewrites_a_displayname_that_is_the_raw_did() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (
                axum::http::StatusCode::OK,
                serde_json::json!({ "displayname": DID }),
            ),
        )
        .await;

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None,
        )
        .await;

        let bodies = provision_bodies(&calls);
        assert_eq!(bodies.len(), 1, "exactly one rewrite: {bodies:?}");
        assert_alias_is_not_the_did(&bodies[0]);
        handle.abort();
    }

    /// MIGRATION: the interim seed (the bare opaque localpart) is also ours to
    /// replace. It is honest but unreadable, and it was only ever a stopgap.
    #[tokio::test]
    async fn alias_migration_rewrites_a_displayname_that_is_the_bare_localpart() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (
                axum::http::StatusCode::OK,
                serde_json::json!({ "displayname": LOCALPART }),
            ),
        )
        .await;

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None,
        )
        .await;

        let bodies = provision_bodies(&calls);
        assert_eq!(bodies.len(), 1, "exactly one rewrite: {bodies:?}");
        assert_alias_is_not_the_did(&bodies[0]);
        handle.abort();
    }

    /// MIGRATION, the case that must NOT fire: a displayname the user
    /// deliberately CLEARED.
    ///
    /// Synapse answers 200 with no `displayname` key for that state, and an
    /// empty name is not a string we ever wrote. Re-seeding it would be the
    /// exact regression the 2026-08-02 discriminator fix was written for, in a
    /// new place — a user who wants no name would have it restored at every
    /// single login.
    #[tokio::test]
    async fn alias_migration_leaves_a_cleared_displayname_alone() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None,
        )
        .await;

        assert!(
            provision_bodies(&calls).is_empty(),
            "a cleared displayname is the user's choice and must survive every login"
        );
        handle.abort();
    }

    /// GRANDFATHERING: a returning account with a profile row is never
    /// re-provisioned, so a displayname the user chose is never clobbered.
    ///
    /// This is the claim that makes the seed change safe to ship without a
    /// migration. It is asserted rather than assumed because it is a claim
    /// about a code path (`Ok(false)` + `has_profile_row == true` -> no call),
    /// not about intent, and the same argument is what protects the deliberate
    /// clearing of a displayname that the 2026-08-02 discriminator fix was
    /// written for.
    #[tokio::test]
    async fn existing_account_with_a_profile_row_is_never_reprovisioned() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (
                axum::http::StatusCode::OK,
                serde_json::json!({"displayname": "A Name The User Chose"}),
            ),
        )
        .await;

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            None,
        )
        .await;

        assert!(
            provision_bodies(&calls).is_empty(),
            "a returning account with a profile row must NOT be re-provisioned; \
             doing so would overwrite the user's own displayname"
        );
        // The rest of the login-time provisioning still ran.
        let calls = calls.lock().unwrap();
        assert!(calls.contains_key("upsert_device"));
        assert!(calls.contains_key("allow_cross_signing_reset"));
        handle.abort();
    }

    /// The POSITIVE wiring test: with a `server_name` and a publication
    /// context, `provision_synapse_device` really does write the attested DID
    /// field.
    ///
    /// The `no_server_name_…` test below proves the feature can be turned off;
    /// on its own that is also what a deleted call site looks like. This one
    /// proves the call site exists and is reached from the function BOTH
    /// sign-in paths route through — which is the single insertion point the
    /// whole design depends on.
    ///
    /// Needs Redis, because publication goes through the admin mint (see
    /// `synapse_client`'s publish tests for the same constraint and the pure
    /// classifier that keeps the classification covered when this skips).
    #[tokio::test]
    async fn publication_is_wired_into_the_shared_signin_path() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            handle.abort();
            return;
        };
        let synapse = synapse.with_admin_mint(redis, "siwx-admin".to_string(), 300);

        let key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
            .expect("test PEM must load");
        let publication = DidPublication {
            key: &key,
            issuer: "https://issuer.example",
        };

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            Some(&publication),
        )
        .await;

        let calls = calls.lock().unwrap();
        let published = calls
            .get("publish_did_field")
            .expect("the DID field must be published on every sign-in");
        assert_eq!(published.len(), 1, "exactly one write per sign-in");
        let value = &published[0][crate::did_assertion::DID_PROFILE_FIELD];
        assert_eq!(
            value["did"].as_str(),
            Some(DID),
            "the exact-case DID must be what lands in the profile: {:?}",
            published[0]
        );
        assert!(
            value["proof"]
                .as_str()
                .is_some_and(|p| p.split('.').count() == 3),
            "a durable key must publish a three-part compact JWS: {:?}",
            published[0]
        );
        handle.abort();
    }

    /// The publication of `publication_is_wired_into_the_shared_signin_path`,
    /// signed by the `socket` backend: the proof that lands in the profile was
    /// made by the signer process and verifies against its key.
    #[tokio::test]
    async fn a_socket_signed_proof_is_published_on_sign_in() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            handle.abort();
            return;
        };
        let synapse = synapse.with_admin_mint(redis, "siwx-admin".to_string(), 300);
        let mut options = siwx_oidc::test_support::TestSigner::options();
        options.issuer = "https://issuer.example/".to_string();
        let key = EcdsaSigningKey::generate();
        let service = siwx_oidc::test_support::TestSigner::start(key.clone(), options);
        let signer = siwx_oidc::signing::socket::SocketSigner::connect(
            &service.socket,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        let publication = DidPublication {
            key: &signer,
            issuer: "https://issuer.example/",
        };

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            Some(&publication),
        )
        .await;

        let calls = calls.lock().unwrap();
        let published = calls
            .get("publish_did_field")
            .expect("the DID field is published");
        assert_eq!(published.len(), 1);
        let proof = published[0][crate::did_assertion::DID_PROFILE_FIELD]["proof"]
            .as_str()
            .expect("a socket-signed proof")
            .to_string();
        let (input, signature) = proof.rsplit_once('.').unwrap();
        use p256::ecdsa::signature::Verifier;
        ProviderSigner::verifying_key(&key)
            .verify(
                input.as_bytes(),
                &p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).unwrap())
                    .unwrap(),
            )
            .expect("the proof is the signer's signature");
        handle.abort();
    }

    /// Requirement 4 for the DID proof: the setup of
    /// `a_socket_signed_proof_is_published_on_sign_in` with exactly one change,
    /// the signer stopped. The write is skipped, never `{did}` without a proof
    /// over a good one, and the rest of the sign-in's provisioning still runs.
    #[tokio::test]
    async fn with_the_signer_stopped_the_did_field_is_not_written() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            handle.abort();
            return;
        };
        let synapse = synapse.with_admin_mint(redis, "siwx-admin".to_string(), 300);
        let mut options = siwx_oidc::test_support::TestSigner::options();
        options.issuer = "https://issuer.example/".to_string();
        let service =
            siwx_oidc::test_support::TestSigner::start(EcdsaSigningKey::generate(), options);
        let signer = siwx_oidc::signing::socket::SocketSigner::connect(
            &service.socket,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        service.stop();
        let publication = DidPublication {
            key: &signer,
            issuer: "https://issuer.example/",
        };
        let log = siwx_oidc::test_support::LogCapture::start();

        provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            Some(&publication),
        )
        .await;

        let calls = calls.lock().unwrap();
        assert!(
            !calls.contains_key("publish_did_field"),
            "no write without a good proof: {:?}",
            calls.get("publish_did_field")
        );
        assert!(
            calls.contains_key("upsert_device"),
            "the sign-in's provisioning still ran"
        );
        assert!(
            log.output().contains("attested DID field NOT written"),
            "the skipped write is logged: {}",
            log.output()
        );
        handle.abort();
    }

    /// **D4 (2026-09-10 audit): a GUESSED localpart is never asserted.**
    ///
    /// Identical setup to `publication_is_wired_into_the_shared_signin_path`
    /// above — same mock, same Redis-backed admin mint, same publication
    /// context, same `server_name` — with EXACTLY ONE variable changed:
    /// `degraded: true`. So a failure here can only mean the suppression
    /// stopped working, not that publication was broken for some other reason.
    /// That pairing is deliberate; do not "simplify" this test by weakening its
    /// setup, because a test that would also pass with publication globally
    /// broken proves nothing.
    ///
    /// The scenario: `resolve_identity_or_legacy` could not reach Synapse and
    /// guessed the legacy localpart for a user whose real account is
    /// modern-shaped. Provisioning proceeds (recoverable); publication must not
    /// (a valid, correctly-verifying assertion binding the DID to a duplicate
    /// account is permanent — Synapse has no rename API).
    ///
    /// The other provisioning calls are asserted to still happen, so a
    /// regression that "fixes" this by bailing out of the whole function fails
    /// here too.
    #[tokio::test]
    async fn a_degraded_identity_provisions_but_never_publishes_an_assertion() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ false,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            handle.abort();
            return;
        };
        let synapse = synapse.with_admin_mint(redis, "siwx-admin".to_string(), 300);

        let key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
            .expect("test PEM must load");
        let publication = DidPublication {
            key: &key,
            issuer: "https://issuer.example",
        };

        provision_synapse_device(
            DID,
            &degraded_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            Some(SERVER_NAME),
            Some(&publication),
        )
        .await;

        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.get("publish_did_field"),
            None,
            "a signed assertion must NEVER be minted for a localpart nobody resolved: {calls:?}"
        );
        // ...and the rest of provisioning is untouched: the suppression is
        // surgical, not a bail-out. Failing the login is what invariant 1
        // forbids, and refusing to provision would do exactly that.
        assert!(
            calls.contains_key("upsert_device"),
            "degraded identity must still provision its device: {calls:?}"
        );
        assert!(
            calls.contains_key("allow_cross_signing_reset"),
            "degraded identity must still arm the cross-signing reset window: {calls:?}"
        );
        handle.abort();
    }

    /// With no `server_name`, nothing is published and nothing 500s.
    ///
    /// A standalone deployment (no `SIWEOIDC_MATRIX_SERVER_NAME`) cannot build
    /// an mxid, and an assertion binding a guessed mxid would be worse than
    /// none. The DID tier is skipped entirely; the rest of provisioning is
    /// unaffected. Plan invariant: degrade, never 500.
    #[tokio::test]
    async fn no_server_name_skips_publication_without_disturbing_provisioning() {
        let (synapse, calls, handle) = spawn(
            /* localpart_free */ true,
            (axum::http::StatusCode::OK, serde_json::json!({})),
        )
        .await;

        let key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
            .expect("test PEM must load");
        let publication = DidPublication {
            key: &key,
            issuer: "https://issuer.example",
        };

        let device_id = provision_synapse_device(
            DID,
            &resolved_identity(),
            Some(&synapse),
            "Element Web",
            Some("SIWX_test"),
            None, // no SIWEOIDC_MATRIX_SERVER_NAME
            Some(&publication),
        )
        .await;

        assert_eq!(device_id.as_deref(), Some("SIWX_test"));
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.get("unmatched"),
            None,
            "no request may be made outside the four MAS endpoints — in particular no PUT to \
             the profile route — when there is no server_name to build an mxid from"
        );
        assert!(calls.contains_key("provision_user"));
        assert!(calls.contains_key("upsert_device"));
        handle.abort();
    }
}

/// Tests for the `io.inblock.mxid` userinfo claim (`SiwxAdditionalClaims`).
///
/// # What these pin, and why each one exists
///
/// The claim is a wire contract with three independent ways to regress, so each
/// gets its own test rather than one happy-path assertion:
///
/// 1. **The name.** `#[serde(rename = …)]` takes a literal, so the name lives in
///    exactly one place in the source — and a literal is exactly the kind of
///    thing a rename refactor silently changes. The literal is therefore spelled
///    out again HERE, by hand, rather than referenced from the struct: a test
///    that read the name out of the code under test would agree with any rename.
/// 2. **Absence is absence.** `skip_serializing_if` must OMIT the key, not emit
///    `null` — a consumer branching on key presence takes the wrong turn on a
///    null. Asserted with `.get(…).is_none()` on the raw JSON map, which is the
///    only way to tell the two apart.
/// 3. **Both variants carry it.** A client with a `userinfo_signed_response_alg`
///    gets a signed JWT instead of JSON; if the claim only made it into one of
///    them, a relying party would see a different identity depending on a
///    registration setting that has nothing to do with identity.
///
/// And, in every case, that `sub` and `preferred_username` are still the DID:
/// the claim is additive, and `sub` is the only authorization-bearing value here
/// (see [`userinfo`]'s doc).
///
/// Redis-backed, like the rest of this file's token tests: `userinfo` resolves
/// its caller through `get_token`, and stubbing that out would test a different
/// function than the one that ships.
#[cfg(test)]
mod userinfo_mxid_claim_tests {
    use super::*;
    use crate::config::Config;

    /// A `did:key`, not a `did:pkh`: `resolve_claims` performs an ENS lookup for
    /// `did:pkh:eip155:` subjects, and a unit test must not depend on the
    /// network. Mixed case on purpose — `sub` must come back byte-identical.
    const DID: &str = "did:key:zDnaeUKTWUXc1mxSoRrEfV6wPWmQyHrKuTHLZgAkyUKfSbeMB";
    const LOCALPART: &str = "k3f9x2q7ab4d8m1p";
    const SERVER_NAME: &str = "inblock.io";
    /// Spelled out by hand. See this module's doc, point 1.
    const CLAIM: &str = "io.inblock.mxid";

    fn nonce() -> u128 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        (base << 20) | u128::from(COUNTER.fetch_add(1, Ordering::Relaxed) & 0xF_FFFF)
    }

    /// Config with (or without) a Matrix homeserver configured. ENS is disabled
    /// so nothing here can reach the network.
    fn config_with_server_name(server_name: Option<&str>) -> Config {
        Config {
            ens_api_url: None,
            eth_provider: None,
            matrix_server_name: server_name.map(str::to_string),
            ..Config::default()
        }
    }

    /// Register a client, optionally one that wants a SIGNED userinfo response.
    async fn seed_client(db: &RedisClient, client_id: &str, signed: bool) -> anyhow::Result<()> {
        let mut metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://example.com".into()).unwrap()],
            LogoutClientMetadata::default(),
        );
        if signed {
            metadata = metadata
                .set_userinfo_signed_response_alg(Some(CoreJwsSigningAlgorithm::EcdsaP256Sha256));
        }
        db.set_client(
            client_id.to_string(),
            ClientEntry::new("secret", metadata, None),
        )
        .await
    }

    fn token_meta(client_id: &str, username: &str) -> TokenMetadata {
        TokenMetadata {
            username: username.to_string(),
            device_id: "SIWX_test".to_string(),
            scope: "openid".to_string(),
            client_id: client_id.to_string(),
            iat: 0,
            exp: i64::MAX,
            did: DID.to_string(),
            name: "n".to_string(),
            kind: Some(TokenKind::Access),
            grant_kind: None,
        }
    }

    /// `None` after a loud skip when Redis is unavailable (`siwx_oidc::test_support`).
    async fn db() -> Option<RedisClient> {
        siwx_oidc::test_support::redis().await
    }

    /// Drive the real `userinfo` and return the JSON body a client would see.
    async fn userinfo_json(config: &Config, db: &RedisClient, token: &str) -> serde_json::Value {
        let key = EcdsaSigningKey::generate();
        match userinfo(
            config,
            &key,
            None,
            UserInfoPayload {
                access_token: Some(token.to_string()),
            },
            db,
        )
        .await
        .expect("userinfo must succeed for a live token")
        {
            UserInfoResponse::Json(claims) => serde_json::to_value(claims).unwrap(),
            UserInfoResponse::Jwt(_) => panic!("this client did not request a signed response"),
        }
    }

    /// A successful userinfo call is a use, so it restores a dynamic client's lifetime.
    #[tokio::test]
    async fn a_successful_userinfo_call_extends_a_dynamic_client() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("touch-userinfo-{}", nonce());
        seed_client(&db, &client_id, false).await.unwrap();
        let key = format!("clients/{client_id}");
        db.expire_raw(&key, 60).await.unwrap();
        let token = format!("tok_{}", nonce());
        db.set_token(&token, &token_meta(&client_id, LOCALPART), 120)
            .await
            .unwrap();

        let _ = userinfo_json(&config_with_server_name(Some(SERVER_NAME)), &db, &token).await;

        assert!(
            db.ttl_raw(&key).await.unwrap() > 60,
            "a used dynamic client gets its lifetime back"
        );
    }

    /// A failed touch is the only sign that a dynamic client may expire while it is in
    /// use, so it is a warning that names the client, not a debug line nobody reads.
    #[test]
    fn a_failed_lifetime_extension_is_logged_at_warn_with_the_client_id() {
        let logs = siwx_oidc::test_support::LogCapture::start();

        log_failed_touch("client-42", &anyhow!("redis went away"));

        let log = logs.output();
        assert!(
            log.contains("WARN"),
            "a failed touch must log at warn: {log}"
        );
        assert!(
            log.contains("client-42"),
            "the line names the client: {log}"
        );
        assert!(
            log.contains("redis went away"),
            "the line carries the error: {log}"
        );
    }

    /// The happy path, and the only place the claim NAME is asserted.
    #[tokio::test]
    async fn the_claim_name_on_the_wire_is_io_inblock_mxid() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("mxid-claim-{}", nonce());
        seed_client(&db, &client_id, false).await.unwrap();
        let token = format!("tok_{}", nonce());
        db.set_token(&token, &token_meta(&client_id, LOCALPART), 120)
            .await
            .unwrap();

        let body = userinfo_json(&config_with_server_name(Some(SERVER_NAME)), &db, &token).await;

        assert_eq!(
            body.get(CLAIM).and_then(|v| v.as_str()),
            Some(format!("@{LOCALPART}:{SERVER_NAME}").as_str()),
            "the Matrix ID must be published under exactly `{CLAIM}`: {body}"
        );
        // Additive, not a replacement: both DID-bearing claims are untouched.
        assert_eq!(
            body.get("sub").and_then(|v| v.as_str()),
            Some(DID),
            "`sub` must still be the exact-case DID"
        );
        assert_eq!(
            body.get("preferred_username").and_then(|v| v.as_str()),
            Some(DID),
            "`preferred_username` must still be the DID"
        );
    }

    /// A standalone deployment has no homeserver, so there is no Matrix ID —
    /// and the key must be ABSENT, not `null`. See this module's doc, point 2.
    #[tokio::test]
    async fn without_a_matrix_server_name_the_claim_is_omitted_not_null() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("mxid-claim-standalone-{}", nonce());
        seed_client(&db, &client_id, false).await.unwrap();
        let token = format!("tok_{}", nonce());
        db.set_token(&token, &token_meta(&client_id, LOCALPART), 120)
            .await
            .unwrap();

        let body = userinfo_json(&config_with_server_name(None), &db, &token).await;

        assert!(
            body.get(CLAIM).is_none(),
            "with no SIWXOIDC_MATRIX_SERVER_NAME the claim must not appear at all \
             (a `null` would make a consumer's `if CLAIM in claims` branch take the \
             wrong turn): {body}"
        );
        assert_eq!(
            body.get("sub").and_then(|v| v.as_str()),
            Some(DID),
            "a standalone deployment still gets the full standard claim set"
        );
    }

    /// A token that records no localpart omits the claim; it is never derived
    /// from the DID, which could name a different account than the one this
    /// session was provisioned under. See `mxid_claim`'s doc.
    #[tokio::test]
    async fn a_token_without_a_recorded_localpart_omits_the_claim_rather_than_deriving_one() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("mxid-claim-no-localpart-{}", nonce());
        seed_client(&db, &client_id, false).await.unwrap();
        let token = format!("tok_{}", nonce());
        db.set_token(&token, &token_meta(&client_id, ""), 120)
            .await
            .unwrap();

        let body = userinfo_json(&config_with_server_name(Some(SERVER_NAME)), &db, &token).await;

        assert!(
            body.get(CLAIM).is_none(),
            "a token with no recorded localpart must not carry a derived Matrix ID: {body}"
        );
        assert_eq!(
            body.get("sub").and_then(|v| v.as_str()),
            Some(DID),
            "`sub` is still the exact-case DID"
        );
    }

    /// Only an access token is a bearer credential at `/userinfo`: an
    /// authorization code and a refresh token are refused like unknown tokens.
    #[tokio::test]
    async fn userinfo_accepts_only_an_access_token() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("mxid-claim-kinds-{}", nonce());
        seed_client(&db, &client_id, false).await.unwrap();
        let config = config_with_server_name(Some(SERVER_NAME));
        let key = EcdsaSigningKey::generate();

        let code = format!("code_{}", nonce());
        db.set_code(
            code.clone(),
            CodeEntry {
                exchange_count: 0,
                did: DID.to_string(),
                nonce: None,
                client_id: client_id.clone(),
                auth_time: Utc::now(),
                code_challenge: None,
                code_challenge_method: None,
                device_id: None,
                localpart: Some(LOCALPART.to_string()),
                scope: None,
                client_class: None,
                resource: None,
            },
        )
        .await
        .unwrap();
        let refresh = format!("tok_{}", nonce());
        db.set_token(
            &refresh,
            &TokenMetadata {
                kind: Some(TokenKind::Refresh),
                ..token_meta(&client_id, LOCALPART)
            },
            120,
        )
        .await
        .unwrap();

        for (what, token) in [
            ("an authorization code", code),
            ("a refresh token", refresh),
        ] {
            let out = userinfo(
                &config,
                &key,
                None,
                UserInfoPayload {
                    access_token: Some(token),
                },
                &db,
            )
            .await;
            assert!(
                matches!(out, Err(CustomError::InvalidToken(ref m)) if m == "Unknown token."),
                "/userinfo must refuse {what} like an unknown token"
            );
        }
    }

    /// The signed-JWT variant must carry the same claim. See this module's doc,
    /// point 3.
    #[tokio::test]
    async fn the_signed_jwt_variant_carries_the_claim_too() {
        let Some(db) = db().await else {
            return;
        };
        let client_id = format!("mxid-claim-jwt-{}", nonce());
        seed_client(&db, &client_id, true).await.unwrap();
        let token = format!("tok_{}", nonce());
        db.set_token(&token, &token_meta(&client_id, LOCALPART), 120)
            .await
            .unwrap();

        let key = EcdsaSigningKey::generate();
        let response = userinfo(
            &config_with_server_name(Some(SERVER_NAME)),
            &key,
            None,
            UserInfoPayload {
                access_token: Some(token.clone()),
            },
            &db,
        )
        .await
        .expect("userinfo must succeed for a live token");

        let jwt = match response {
            UserInfoResponse::Jwt(jwt) => serde_json::to_value(jwt)
                .unwrap()
                .as_str()
                .expect("a signed userinfo response serializes as the compact JWT string")
                .to_string(),
            UserInfoResponse::Json(_) => {
                panic!("a client with userinfo_signed_response_alg must get the JWT variant")
            }
        };

        // Decode the payload of the compact JWS the client actually receives —
        // not a re-serialization of the claims object, which would prove only
        // that serde works.
        let payload = jwt
            .split('.')
            .nth(1)
            .expect("a compact JWS has three parts");
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .expect("the JWS payload is base64url-unpadded"),
        )
        .unwrap();

        assert_eq!(
            payload.get(CLAIM).and_then(|v| v.as_str()),
            Some(format!("@{LOCALPART}:{SERVER_NAME}").as_str()),
            "the signed variant must carry the same Matrix ID as the JSON one: {payload}"
        );
        assert_eq!(
            payload.get("sub").and_then(|v| v.as_str()),
            Some(DID),
            "`sub` is unchanged in the signed variant too"
        );
    }
}

#[cfg(test)]
mod userinfo_mailbox_claim_tests;

#[cfg(test)]
mod signer_backend_tests;

#[cfg(test)]
mod static_client_digest_tests;

/// `sign_in` decides deactivation BEFORE it resolves the login localpart.
///
/// The ordering rule is argued at the gate's call site in [`sign_in`]: the
/// deactivation gate must run before `resolve_identity_or_legacy`, because that
/// resolver is infallible and answers a probe error with a GUESSED legacy
/// localpart. A gate that consumed the guess would ask `query_user` about the
/// wrong account, read the 404 as "no account, nothing to reject", and let a
/// deactivated modern-only account sign straight back in.
///
/// The `webauthn` tests pin the gate in isolation; nothing there can see where
/// `sign_in` calls it. These tests drive `sign_in` itself, with a server-verified
/// DID in the Redis session (the passkey path) and an in-process homeserver that
/// records every request it receives, and pin two things:
///
/// - **the outcome**: a deactivated account is refused, and a probe fault fails
///   closed, before anything is provisioned;
/// - **the order**: the gate's own probes are the ONLY requests `sign_in` makes
///   on those paths. Resolving the localpart first shows up as extra
///   `is_localpart_available` probes ahead of `query_user`, and provisioning
///   first shows up as MAS writes, so moving the gate anywhere later in
///   `sign_in` fails these tests even when the outcome alone would not change.
///
/// Redis-backed like the rest of this file's `sign_in` tests (`e2e_flow`): the
/// session is read and marked signed-in through the real `DBClient`.
#[cfg(test)]
mod sign_in_deactivation_order_tests {
    use super::*;
    use crate::localpart::{legacy_localpart, localpart_for};
    use axum::extract::{Query, State};
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use headers::{HeaderMap, HeaderMapExt, HeaderValue};
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Synthetic; `find_did_method` checks only the `did:key:` prefix, and the
    /// gate never parses the key.
    const DID: &str = "did:key:zDnSIGNINDEACTIVATIONORDER";
    const SERVER_NAME: &str = "example.org";
    const REDIRECT: &str = "https://example.com/callback";

    /// What the homeserver answers, per localpart, and what it was asked.
    #[derive(Default)]
    struct Homeserver {
        /// `is_localpart_available` answers 500: a fault on ONE route, the
        /// partial-outage shape the ordering note describes.
        faulted: HashSet<String>,
        /// `is_localpart_available` answers `400 M_USER_IN_USE`. A deactivated
        /// account's localpart is taken as far as Synapse is concerned.
        taken: HashSet<String>,
        /// `query_user` answers `is_deactivated: true`; any other localpart is
        /// a 404, which `query_user` reads as "no such account".
        deactivated: HashSet<String>,
        /// `upsert_device` answers 500 (SS4 WP6: a device that cannot be provisioned).
        upsert_fails: bool,
        /// Every request, in arrival order.
        log: Mutex<Vec<String>>,
    }

    async fn is_localpart_available(
        State(hs): State<Arc<Homeserver>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        let lp = q.get("localpart").cloned().unwrap_or_default();
        hs.log
            .lock()
            .unwrap()
            .push(format!("is_localpart_available {lp}"));
        if hs.faulted.contains(&lp) {
            (StatusCode::INTERNAL_SERVER_ERROR, "").into_response()
        } else if hs.taken.contains(&lp) {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"errcode": "M_USER_IN_USE", "error": "in use"})),
            )
                .into_response()
        } else {
            (StatusCode::OK, Json(serde_json::json!({"available": true}))).into_response()
        }
    }

    async fn query_user(
        State(hs): State<Arc<Homeserver>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        let lp = q.get("localpart").cloned().unwrap_or_default();
        hs.log.lock().unwrap().push(format!("query_user {lp}"));
        if hs.deactivated.contains(&lp) {
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "user_id": format!("@{lp}:{SERVER_NAME}"),
                    "display_name": null,
                    "avatar_url": null,
                    "is_suspended": false,
                    "is_deactivated": true,
                })),
            )
                .into_response()
        } else {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"errcode": "M_NOT_FOUND", "error": "User not found"})),
            )
                .into_response()
        }
    }

    /// Anything else `sign_in` might send (provisioning, profile reads) is
    /// recorded and answered with an empty 200, so a gate moved past
    /// provisioning shows up in the log instead of as an unrelated error.
    async fn anything_else(
        State(hs): State<Arc<Homeserver>>,
        method: Method,
        uri: Uri,
    ) -> axum::response::Response {
        hs.log
            .lock()
            .unwrap()
            .push(format!("{method} {}", uri.path()));
        if hs.upsert_fails && uri.path().ends_with("/upsert_device") {
            return (StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
        }
        (StatusCode::OK, Json(serde_json::json!({}))).into_response()
    }

    /// Run one passkey-path `sign_in` for [`DID`] against `hs`; return the
    /// outcome and the homeserver's request log, or `None` after a loud skip
    /// when Redis is unavailable (`siwx_oidc::test_support`).
    async fn sign_in_against(
        hs: Homeserver,
    ) -> Option<(Result<(Url, String), CustomError>, Vec<String>)> {
        sign_in_as(hs, DID, None, |_| async {}).await
    }

    /// [`sign_in_against`] for `did`, with the request's `scope` and a `plant` step that
    /// runs against the Redis client before `sign_in` (a guest record, say).
    async fn sign_in_as<F, Fut>(
        hs: Homeserver,
        did: &str,
        scope: Option<&str>,
        plant: F,
    ) -> Option<(Result<(Url, String), CustomError>, Vec<String>)>
    where
        F: FnOnce(RedisClient) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        sign_in_with(hs, did, scope, SignInSetup::default(), plant).await
    }

    /// What [`sign_in_with`] varies beyond [`sign_in_as`]: the bound `response_mode`, the
    /// client's class, and the configuration `sign_in` reads (SS4 flag 2).
    #[derive(Default)]
    struct SignInSetup {
        response_mode: Option<String>,
        generic: bool,
        config: Option<crate::config::Config>,
        /// The client's registration no longer lists the bound redirect_uri.
        stale_redirect: bool,
    }

    async fn sign_in_with<F, Fut>(
        hs: Homeserver,
        did: &str,
        scope: Option<&str>,
        setup: SignInSetup,
        plant: F,
    ) -> Option<(Result<(Url, String), CustomError>, Vec<String>)>
    where
        F: FnOnce(RedisClient) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let hs = Arc::new(hs);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral homeserver port");
        let addr = listener.local_addr().expect("homeserver local_addr");
        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(is_localpart_available),
            )
            .route("/_synapse/mas/query_user", get(query_user))
            .fallback(anything_else)
            .with_state(hs.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("homeserver");
        });
        let synapse = SynapseClient::new(&format!("http://{addr}"), "secret");

        let Some(db) = siwx_oidc::test_support::redis().await else {
            server.abort();
            return None;
        };
        plant(db.clone()).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("deactivation-order-{nonce}");
        let mut client = ClientEntry::new(
            "secret",
            SiwxClientMetadata::new(
                vec![RedirectUrl::new(if setup.stale_redirect {
                    "https://example.com/elsewhere".into()
                } else {
                    REDIRECT.into()
                })
                .unwrap()],
                LogoutClientMetadata::default(),
            ),
            None,
        );
        if setup.generic {
            client.class = ClientClass::Generic;
            client.allowed_scopes = Some(vec!["openid".to_string()]);
        }
        db.set_client(client_id.clone(), client).await.unwrap();
        // The passkey path: the ceremony already verified the DID and stored it
        // in the session, so `sign_in` needs no CAIP-122 cookie.
        let session_id = format!("deactivation-order-{nonce}");
        db.set_session(
            session_id.clone(),
            SessionEntry {
                siwe_nonce: nonce.clone(),
                secret: "secret".into(),
                signin_count: 0,
                verified_did: Some(did.to_string()),
                request: Some(AuthorizationRequest {
                    scope: scope.map(str::to_string),
                    response_mode: setup.response_mode.clone(),
                    ..bound_test_request(&client_id)
                }),
                guest_id: None,
            },
        )
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={session_id}")).unwrap(),
        );
        let cookies = headers.typed_get::<headers::Cookie>().unwrap();

        let result = sign_in(
            &Url::parse("https://example.com").unwrap(),
            &["key".to_string()],
            &[],
            cookies,
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            setup.config.as_ref(),
        )
        .await
        .map(|o| (o.redirect_url, o.did));
        server.abort();
        let log = hs.log.lock().unwrap().clone();
        Some((result, log))
    }

    /// A healthy homeserver and a genuinely deactivated account that exists only
    /// under the MODERN localpart. `sign_in` refuses it with the deactivation
    /// message, and the only requests it made are the gate's own three probes:
    /// legacy is free, modern is taken, and the modern account is deactivated.
    #[tokio::test]
    async fn sign_in_refuses_a_deactivated_account_before_resolving_or_provisioning() {
        let legacy = legacy_localpart(DID);
        let modern = localpart_for(DID);
        let Some((result, log)) = sign_in_against(Homeserver {
            taken: HashSet::from([modern.clone()]),
            deactivated: HashSet::from([modern.clone()]),
            ..Homeserver::default()
        })
        .await
        else {
            return;
        };

        match result {
            Err(CustomError::Unauthorized(msg)) => {
                assert_eq!(msg, crate::webauthn::DEACTIVATED_REJECT_MSG);
            }
            other => panic!("a deactivated account must not sign in, got {other:?}"),
        }
        assert_eq!(
            log,
            vec![
                format!("is_localpart_available {legacy}"),
                format!("is_localpart_available {modern}"),
                format!("query_user {modern}"),
            ],
            "the deactivation gate must be the first and only thing sign_in asks the \
             homeserver on this path: extra availability probes before `query_user` mean \
             the login localpart was resolved first, and anything after it means \
             provisioning ran for an account that is being refused"
        );
    }

    /// The bypass shape from the ordering note: the legacy availability probe
    /// fails while `query_user` would answer, and the deactivated account lives
    /// under the MODERN localpart. `resolve_identity_or_legacy` would answer this
    /// fault with the legacy guess, and `query_user` on that guess is a 404. The
    /// gate must instead fail closed with the "could not check" 503, having sent
    /// nothing but the one failed probe.
    #[tokio::test]
    async fn a_partial_probe_fault_fails_sign_in_closed_before_any_legacy_guess() {
        let legacy = legacy_localpart(DID);
        let modern = localpart_for(DID);
        let Some((result, log)) = sign_in_against(Homeserver {
            faulted: HashSet::from([legacy.clone()]),
            taken: HashSet::from([modern.clone()]),
            deactivated: HashSet::from([modern.clone()]),
            ..Homeserver::default()
        })
        .await
        else {
            return;
        };

        match result {
            Err(CustomError::ServiceUnavailable(msg)) => {
                assert_eq!(msg, crate::webauthn::DEACTIVATION_CHECK_UNAVAILABLE_MSG);
            }
            other => panic!(
                "a probe fault must fail sign-in closed, never fall back to the legacy \
                 guess and let a deactivated modern-only account in; got {other:?}"
            ),
        }
        assert_eq!(
            log,
            vec![format!("is_localpart_available {legacy}")],
            "the gate's failed probe must be the only request: a second probe means the \
             login localpart was resolved (and guessed) before the gate decided"
        );
    }

    // ---- GP-CLM-26: a claimed guest's pre-claim device ids stay refused ----

    const PRE_CLAIM: &str = "PRECLAIMDEV1";

    fn scope_with(device: &str) -> String {
        format!("openid urn:matrix:client:api:* urn:matrix:client:device:{device}")
    }

    /// A fresh DID, so parallel runs and reruns never share a record.
    fn fresh_did() -> String {
        format!("did:key:zDnClm26{}", Uuid::new_v4().simple())
    }

    /// The guest record as the claim script leaves it: `pre_claim_devices` on
    /// `guest:acct/{localpart}` (the field is asserted against the real claim in
    /// `guest::claim`'s tests; here it is planted so only `sign_in` is under test).
    async fn plant_claimed_record(db: &RedisClient, did: &str) {
        db.hset_for_test(
            &siwx_oidc::db::guest_invites::guest_account_key(&localpart_for(did)),
            "pre_claim_devices",
            &format!("OTHERDEV0,{PRE_CLAIM}"),
        )
        .await;
    }

    #[tokio::test]
    async fn sign_in_refuses_a_pre_claim_device_id_before_any_synapse_call() {
        let did = fresh_did();
        let scope = scope_with(PRE_CLAIM);
        let Some((result, log)) = sign_in_as(Homeserver::default(), &did, Some(&scope), |db| {
            let did = did.clone();
            async move { plant_claimed_record(&db, &did).await }
        })
        .await
        else {
            return;
        };
        match result {
            Err(CustomError::BadRequest(msg)) => assert_eq!(msg, PRE_CLAIM_DEVICE_REFUSED_MSG),
            other => panic!("a pre-claim device id must be refused, got {other:?}"),
        }
        assert!(
            log.is_empty(),
            "the refusal must precede every Synapse call (deactivation gate included): {log:?}"
        );
    }

    #[tokio::test]
    async fn sign_in_accepts_no_proposed_id_or_a_fresh_one_for_a_claimed_account() {
        for scope in [
            Some("openid urn:matrix:client:api:*".to_string()),
            Some(scope_with("FRESHDEV99")),
            // A prefix of a listed id is not the id.
            Some(scope_with("PRECLAIMDEV")),
        ] {
            let did = fresh_did();
            let Some((result, _)) =
                sign_in_as(Homeserver::default(), &did, scope.as_deref(), |db| {
                    let did = did.clone();
                    async move { plant_claimed_record(&db, &did).await }
                })
                .await
            else {
                return;
            };
            assert!(result.is_ok(), "{scope:?} must sign in, got {result:?}");
        }
    }

    #[tokio::test]
    async fn sign_in_of_an_ordinary_account_is_unaffected_by_the_proposed_id() {
        let did = fresh_did();
        let scope = scope_with(PRE_CLAIM);
        let Some((result, _)) =
            sign_in_as(Homeserver::default(), &did, Some(&scope), |_| async {}).await
        else {
            return;
        };
        assert!(
            result.is_ok(),
            "an account with no guest record may propose any id, got {result:?}"
        );
    }

    // ---- SS4 WP5: a deleted device id is refused at sign_in (flag 2, 8.1) ----

    const DELETED: &str = "DELETEDDEV1";

    fn flag2(on: bool) -> SignInSetup {
        SignInSetup {
            config: Some(crate::config::Config {
                refuse_deleted_device_ids: on,
                ..crate::config::Config::default()
            }),
            ..SignInSetup::default()
        }
    }

    /// The marker as a delete under flag 2 leaves it, under the localpart `sign_in`
    /// provisions for `did` on a homeserver where no account exists yet (the modern one).
    async fn plant_deleted_marker(db: &RedisClient, did: &str) {
        db.plant_deleted_device_marker(&localpart_for(did), DELETED, 60)
            .await
            .unwrap();
    }

    /// The query (or, with `fragment`, the fragment) of a refusal redirect.
    fn refusal_params(
        result: &Result<(Url, String), CustomError>,
        fragment: bool,
    ) -> HashMap<String, String> {
        let Err(CustomError::Redirect(location)) = result else {
            panic!("the refusal must be a redirect to the client, got {result:?}");
        };
        let url = Url::parse(location).unwrap();
        assert_eq!(
            format!("{}{}", url.origin().ascii_serialization(), url.path()),
            REDIRECT,
            "the refusal goes to the bound redirect_uri, never an issuer page"
        );
        let raw = if fragment {
            assert!(url.query().is_none(), "fragment mode: nothing in the query");
            url.fragment().unwrap_or_default().to_string()
        } else {
            assert!(url.fragment().is_none(), "query mode: no fragment");
            url.query().unwrap_or_default().to_string()
        };
        url::form_urlencoded::parse(raw.as_bytes())
            .into_owned()
            .collect()
    }

    fn is_deleted_device_refusal(result: &Result<(Url, String), CustomError>) -> bool {
        matches!(result, Err(CustomError::Redirect(l)) if l.contains("invalid_scope"))
    }

    #[tokio::test]
    async fn sign_in_refuses_deleted_device_id_redirect_invalid_scope_with_state() {
        let did = fresh_did();
        let scope = scope_with(DELETED);
        let Some((result, log)) = sign_in_with(
            Homeserver::default(),
            &did,
            Some(&scope),
            flag2(true),
            |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            },
        )
        .await
        else {
            return;
        };
        let q = refusal_params(&result, false);
        assert_eq!(q.get("error").map(String::as_str), Some("invalid_scope"));
        assert_eq!(
            q.get("error_description").map(String::as_str),
            Some(DELETED_DEVICE_REFUSED_MSG)
        );
        assert_eq!(
            q.get("state").map(String::as_str),
            Some("state"),
            "state echoed"
        );
        assert!(!q.contains_key("code"), "no code, so no grant");
        assert!(
            !q.contains_key("iss"),
            "no iss: the authorize error redirects add none"
        );
        // No Synapse call at all: no upsert, no cross-signing reset arm, and the refusal
        // precedes the deactivation gate.
        assert!(log.is_empty(), "no homeserver call: {log:?}");
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAuthRefusedDeletedDevice,
            "rust:oidc",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    #[tokio::test]
    async fn sign_in_deleted_device_flag2_off_recreates_as_today() {
        let did = fresh_did();
        let scope = scope_with(DELETED);
        let Some((result, log)) = sign_in_with(
            Homeserver::default(),
            &did,
            Some(&scope),
            flag2(false),
            |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            },
        )
        .await
        else {
            return;
        };
        let (url, _) = result.expect("flag 2 off: the deleted id signs in as today");
        assert!(url.query().unwrap_or_default().contains("code="));
        assert!(
            log.iter().any(|l| l.ends_with("/upsert_device")),
            "flag 2 off: the device is provisioned (recreated): {log:?}"
        );
    }

    #[tokio::test]
    async fn refusal_honours_response_mode_fragment() {
        let did = fresh_did();
        let scope = scope_with(DELETED);
        let setup = SignInSetup {
            response_mode: Some("fragment".to_string()),
            ..flag2(true)
        };
        let Some((result, _)) =
            sign_in_with(Homeserver::default(), &did, Some(&scope), setup, |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            })
            .await
        else {
            return;
        };
        let f = refusal_params(&result, true);
        assert_eq!(f.get("error").map(String::as_str), Some("invalid_scope"));
        assert_eq!(f.get("state").map(String::as_str), Some("state"));
    }

    #[tokio::test]
    async fn refusal_applies_to_matrix_class_clients_only() {
        let did = fresh_did();
        let scope = scope_with(DELETED);
        let setup = SignInSetup {
            generic: true,
            ..flag2(true)
        };
        let Some((result, _)) =
            sign_in_with(Homeserver::default(), &did, Some(&scope), setup, |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            })
            .await
        else {
            return;
        };
        assert!(
            !is_deleted_device_refusal(&result),
            "a generic-class client holds no Matrix device: not refused, got {result:?}"
        );
        // And a Matrix-class client proposing a fresh id is not refused either.
        let did = fresh_did();
        let fresh = scope_with("FRESHDEV99");
        let Some((result, _)) = sign_in_with(
            Homeserver::default(),
            &did,
            Some(&fresh),
            flag2(true),
            |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            },
        )
        .await
        else {
            return;
        };
        assert!(result.is_ok(), "a fresh id signs in, got {result:?}");
    }

    #[tokio::test]
    async fn guest_preclaim_device_refusal_redirects_flag2_on() {
        let did = fresh_did();
        let scope = scope_with(PRE_CLAIM);
        let Some((result, log)) = sign_in_with(
            Homeserver::default(),
            &did,
            Some(&scope),
            flag2(true),
            |db| {
                let did = did.clone();
                async move { plant_claimed_record(&db, &did).await }
            },
        )
        .await
        else {
            return;
        };
        let q = refusal_params(&result, false);
        assert_eq!(q.get("error").map(String::as_str), Some("invalid_scope"));
        assert_eq!(
            q.get("error_description").map(String::as_str),
            Some(PRE_CLAIM_DEVICE_REFUSED_MSG)
        );
        assert_eq!(q.get("state").map(String::as_str), Some("state"));
        assert!(log.is_empty(), "no homeserver call: {log:?}");
    }

    #[tokio::test]
    async fn refusal_logs_hashed_device_id_only() {
        let did = fresh_did();
        let scope = scope_with(DELETED);
        let logs = siwx_oidc::test_support::LogCapture::start();
        let Some((result, _)) = sign_in_with(
            Homeserver::default(),
            &did,
            Some(&scope),
            flag2(true),
            |db| {
                let did = did.clone();
                async move { plant_deleted_marker(&db, &did).await }
            },
        )
        .await
        else {
            return;
        };
        let output = logs.output();
        assert!(is_deleted_device_refusal(&result), "{result:?}");
        let lines: Vec<&str> = output
            .lines()
            .filter(|l| l.contains("deleted_device_refused"))
            .collect();
        assert_eq!(lines.len(), 1, "one security event line: {output}");
        assert!(
            lines[0].contains(&siwx_oidc::redact::fingerprint(DELETED)),
            "the line names the device by its hash: {}",
            lines[0]
        );
        assert!(
            !output.contains(DELETED),
            "the device id never appears in clear: {output}"
        );
    }

    // ---- SS4 WP6: the other sign_in refusals become redirects (flag 2, 8.27) ----

    /// A homeserver on which `did`'s account exists under the modern localpart and is
    /// deactivated (an erased account is deactivated too).
    fn deactivated_for(did: &str) -> Homeserver {
        let modern = localpart_for(did);
        Homeserver {
            taken: HashSet::from([modern.clone()]),
            deactivated: HashSet::from([modern]),
            ..Homeserver::default()
        }
    }

    /// The legacy availability probe answers 500: the deactivation gate cannot decide.
    fn probe_fault_for(did: &str) -> Homeserver {
        Homeserver {
            faulted: HashSet::from([legacy_localpart(did)]),
            ..Homeserver::default()
        }
    }

    fn upsert_fault() -> Homeserver {
        Homeserver {
            upsert_fails: true,
            ..Homeserver::default()
        }
    }

    /// Asserts `result` is a refusal redirect with `error` and `description`, the bound
    /// state and no code.
    fn assert_refusal(result: &Result<(Url, String), CustomError>, error: &str, description: &str) {
        let q = refusal_params(result, false);
        assert_eq!(q.get("error").map(String::as_str), Some(error), "{q:?}");
        assert_eq!(
            q.get("error_description").map(String::as_str),
            Some(description)
        );
        assert_eq!(q.get("state").map(String::as_str), Some("state"));
        assert!(!q.contains_key("code"), "no code, so no grant: {q:?}");
    }

    fn armed_reset(log: &[String]) -> bool {
        log.iter()
            .any(|l| l.ends_with("/allow_cross_signing_reset"))
    }

    // ---- SS4 audit fixes #3 and #7 ----

    /// #7: a refusal never redirects to a bound redirect_uri the client's registration no
    /// longer lists. Flag 2 on, the re-validation (C2 step 3) runs before the refusals, so
    /// a deactivated account or a deleted device id with a stale redirect_uri gets the
    /// re-validation's issuer error, never a redirect.
    #[tokio::test]
    async fn sign_in_refusal_never_redirects_to_an_unregistered_redirect_uri() {
        let did = fresh_did();
        let stale = || SignInSetup {
            stale_redirect: true,
            ..flag2(true)
        };
        let Some((result, log)) =
            sign_in_with(deactivated_for(&did), &did, None, stale(), |_| async {}).await
        else {
            return;
        };
        match result {
            Err(CustomError::BadRequest(msg)) => assert!(msg.contains("not registered"), "{msg}"),
            other => panic!("deactivated, stale redirect_uri: no redirect, got {other:?}"),
        }
        assert!(log.is_empty(), "nothing reached the homeserver: {log:?}");

        let did = fresh_did();
        let scope = scope_with(DELETED);
        let Some((result, _)) =
            sign_in_with(Homeserver::default(), &did, Some(&scope), stale(), |db| {
                let did = did.clone();
                async move {
                    db.plant_deleted_device_marker(&localpart_for(&did), DELETED, 60)
                        .await
                        .unwrap()
                }
            })
            .await
        else {
            return;
        };
        match result {
            Err(CustomError::BadRequest(msg)) => assert!(msg.contains("not registered"), "{msg}"),
            other => panic!("deleted id, stale redirect_uri: no redirect, got {other:?}"),
        }
    }

    /// #3: flag 2 on, a Redis error in the device checks before provisioning (here the
    /// pre-claim lookup, a wrong-type guest record) is a `temporarily_unavailable` redirect
    /// with no code, not an issuer page; nothing reaches the homeserver. Flag 2 off keeps
    /// today's server error.
    #[tokio::test]
    async fn sign_in_device_check_redis_error_redirects_temporarily_unavailable() {
        for on in [true, false] {
            let did = fresh_did();
            let scope = scope_with("DEVICE_A");
            let Some((result, log)) =
                sign_in_with(Homeserver::default(), &did, Some(&scope), flag2(on), |db| {
                    let did = did.clone();
                    async move {
                        db.zadd_for_test(
                            &siwx_oidc::db::guest_invites::guest_account_key(&localpart_for(&did)),
                            1,
                            "not-a-hash",
                        )
                        .await
                    }
                })
                .await
            else {
                return;
            };
            if on {
                assert_refusal(
                    &result,
                    "temporarily_unavailable",
                    DEVICE_CHECK_UNAVAILABLE_MSG,
                );
            } else {
                assert!(
                    !matches!(result, Ok(_) | Err(CustomError::Redirect(_))),
                    "flag 2 off: today's issuer error, got {result:?}"
                );
            }
            assert!(log.is_empty(), "nothing reached the homeserver: {log:?}");
        }
    }

    #[tokio::test]
    async fn sign_in_deactivated_account_redirects_access_denied_flag2_on() {
        let did = fresh_did();
        let Some((result, log)) =
            sign_in_with(deactivated_for(&did), &did, None, flag2(true), |_| async {}).await
        else {
            return;
        };
        assert_refusal(
            &result,
            "access_denied",
            crate::webauthn::DEACTIVATED_REJECT_MSG,
        );
        assert!(
            log.iter().all(|l| !l.starts_with("POST")),
            "nothing provisioned for a refused account: {log:?}"
        );
    }

    #[tokio::test]
    async fn sign_in_deactivated_account_keeps_401_page_flag2_off() {
        let did = fresh_did();
        let Some((result, _)) =
            sign_in_with(deactivated_for(&did), &did, None, flag2(false), |_| async {
            })
            .await
        else {
            return;
        };
        match result {
            Err(CustomError::Unauthorized(msg)) => {
                assert_eq!(msg, crate::webauthn::DEACTIVATED_REJECT_MSG)
            }
            other => panic!("flag 2 off keeps today's 401 page, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sign_in_erased_account_redirects_access_denied() {
        let did = fresh_did();
        let Some((result, log)) =
            sign_in_with(deactivated_for(&did), &did, None, flag2(true), |db| {
                let did = did.clone();
                async move {
                    db.mark_account_erased(&localpart_for(&did), &did)
                        .await
                        .unwrap()
                }
            })
            .await
        else {
            return;
        };
        assert_refusal(
            &result,
            "access_denied",
            crate::webauthn::DEACTIVATED_REJECT_MSG,
        );
        assert!(log.iter().all(|l| !l.starts_with("POST")), "{log:?}");
    }

    #[tokio::test]
    async fn sign_in_deactivation_probe_failure_redirects_temporarily_unavailable_no_grant() {
        let did = fresh_did();
        let Some((result, log)) =
            sign_in_with(probe_fault_for(&did), &did, None, flag2(true), |_| async {}).await
        else {
            return;
        };
        assert_refusal(
            &result,
            "temporarily_unavailable",
            crate::webauthn::DEACTIVATION_CHECK_UNAVAILABLE_MSG,
        );
        assert_eq!(
            log,
            vec![format!("is_localpart_available {}", legacy_localpart(&did))],
            "the failed probe is the only homeserver call"
        );
    }

    #[tokio::test]
    async fn sign_in_upsert_device_failure_redirects_temporarily_unavailable_no_grant() {
        let did = fresh_did();
        let scope = scope_with("DEVICE_A");
        let Some((result, log)) =
            sign_in_with(upsert_fault(), &did, Some(&scope), flag2(true), |_| async {
            })
            .await
        else {
            return;
        };
        assert_refusal(
            &result,
            "temporarily_unavailable",
            DEVICE_PROVISIONING_UNAVAILABLE_MSG,
        );
        assert!(
            log.iter().any(|l| l.ends_with("/upsert_device")),
            "the upsert was tried: {log:?}"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAuthUpsertUnavailable,
            "rust:oidc",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    /// No cross-signing reset window is armed by a sign-in refused as
    /// `temporarily_unavailable`, for either cause. Flag 2 off, an upsert failure stays
    /// today's warning: the grant is issued and the window armed.
    #[tokio::test]
    async fn temporarily_unavailable_redirect_does_not_arm_reset_window() {
        let did = fresh_did();
        let Some((result, log)) =
            sign_in_with(probe_fault_for(&did), &did, None, flag2(true), |_| async {}).await
        else {
            return;
        };
        assert!(
            matches!(result, Err(CustomError::Redirect(_))),
            "{result:?}"
        );
        assert!(!armed_reset(&log), "probe failure: no reset arm: {log:?}");

        for on in [true, false] {
            let did = fresh_did();
            let Some((result, log)) =
                sign_in_with(upsert_fault(), &did, None, flag2(on), |_| async {}).await
            else {
                return;
            };
            if on {
                assert!(
                    matches!(result, Err(CustomError::Redirect(_))),
                    "{result:?}"
                );
                assert!(!armed_reset(&log), "upsert failure: no reset arm: {log:?}");
            } else {
                let (url, _) = result.expect("flag 2 off: the grant is issued as today");
                assert!(url.query().unwrap_or_default().contains("code="));
                assert!(armed_reset(&log), "flag 2 off: armed as today: {log:?}");
            }
        }
    }
}

#[cfg(test)]
mod device_display_name_tests {
    //! The Synapse device a sign-in creates is named after the OAuth client
    //! (its registered `client_name`, else its client id), never after a fixed
    //! brand, and an existing device's name is never overwritten.
    use super::*;
    use crate::config::Config;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use headers::{HeaderMap, HeaderMapExt, HeaderValue};
    use openidconnect::{ClientName, LanguageTag};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Synthetic; `find_did_method` checks only the `did:key:` prefix.
    const DID: &str = "did:key:zDnDEVICEDISPLAYNAMETEST";
    const SERVER_NAME: &str = "example.org";
    const REDIRECT: &str = "https://example.com/callback";
    const USERS_NAME: &str = "Chosen by the user";

    /// A homeserver on which every localpart is taken (an existing, active
    /// account, so nothing is provisioned and no gate refuses), with Synapse
    /// 1.161.0's device semantics: `upsert_device` answers 201 for a device it
    /// inserts and 200 for one it already has, and OVERWRITES an existing
    /// device's name whenever one is sent; `update_device_display_name` sets
    /// the name of a device that exists. `always_200` models a homeserver or
    /// proxy that never says 201.
    struct Homeserver {
        /// device id -> display name
        devices: Mutex<HashMap<String, Option<String>>>,
        upserts: Mutex<Vec<serde_json::Value>>,
        renames: Mutex<Vec<serde_json::Value>>,
        /// Device ids `delete_device` removed.
        deletes: Mutex<Vec<String>>,
        always_200: bool,
    }

    async fn spawn(
        devices: &[&str],
    ) -> (SynapseClient, Arc<Homeserver>, tokio::task::JoinHandle<()>) {
        spawn_with(devices, false).await
    }

    async fn spawn_with(
        devices: &[&str],
        always_200: bool,
    ) -> (SynapseClient, Arc<Homeserver>, tokio::task::JoinHandle<()>) {
        let hs = Arc::new(Homeserver {
            devices: Mutex::new(
                devices
                    .iter()
                    .map(|d| (d.to_string(), Some(USERS_NAME.to_string())))
                    .collect(),
            ),
            upserts: Mutex::new(Vec::new()),
            renames: Mutex::new(Vec::new()),
            deletes: Mutex::new(Vec::new()),
            always_200,
        });
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral homeserver port");
        let addr = listener.local_addr().expect("homeserver local_addr");
        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"errcode": "M_USER_IN_USE", "error": "in use"})),
                    )
                }),
            )
            .route(
                "/_synapse/mas/query_user",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({"errcode": "M_NOT_FOUND", "error": "User not found"})),
                    )
                }),
            )
            .route(
                "/_synapse/mas/upsert_device",
                post(
                    |State(hs): State<Arc<Homeserver>>, Json(body): Json<serde_json::Value>| async move {
                        hs.upserts.lock().unwrap().push(body.clone());
                        let id = body["device_id"].as_str().unwrap().to_string();
                        let name = body["display_name"].as_str().map(str::to_string);
                        let mut devices = hs.devices.lock().unwrap();
                        let created = match devices.get_mut(&id) {
                            None => {
                                devices.insert(id, name);
                                true
                            }
                            Some(existing) => {
                                if name.is_some() {
                                    *existing = name;
                                }
                                false
                            }
                        };
                        let status = if created && !hs.always_200 {
                            StatusCode::CREATED
                        } else {
                            StatusCode::OK
                        };
                        (status, Json(serde_json::json!({})))
                    },
                ),
            )
            .route(
                "/_synapse/mas/update_device_display_name",
                post(
                    |State(hs): State<Arc<Homeserver>>, Json(body): Json<serde_json::Value>| async move {
                        hs.renames.lock().unwrap().push(body.clone());
                        let id = body["device_id"].as_str().unwrap();
                        let name = body["display_name"].as_str().unwrap().to_string();
                        match hs.devices.lock().unwrap().get_mut(id) {
                            Some(existing) => {
                                *existing = Some(name);
                                StatusCode::OK
                            }
                            None => StatusCode::NOT_FOUND,
                        }
                    },
                ),
            )
            .route(
                "/_synapse/mas/delete_device",
                post(
                    |State(hs): State<Arc<Homeserver>>, Json(body): Json<serde_json::Value>| async move {
                        let id = body["device_id"].as_str().unwrap().to_string();
                        let existed = hs.devices.lock().unwrap().remove(&id).is_some();
                        hs.deletes.lock().unwrap().push(id);
                        if existed {
                            StatusCode::NO_CONTENT
                        } else {
                            StatusCode::NOT_FOUND
                        }
                    },
                ),
            )
            // Profile reads, cross-signing reset and anything else: an empty 200.
            .fallback(|| async { (StatusCode::OK, Json(serde_json::json!({}))).into_response() })
            .with_state(hs.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("homeserver");
        });
        (
            SynapseClient::new(&format!("http://{addr}"), "secret"),
            hs,
            server,
        )
    }

    fn client_entry(client_name: Option<&str>) -> ClientEntry {
        let mut metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new(REDIRECT.into()).unwrap()],
            LogoutClientMetadata::default(),
        );
        if let Some(name) = client_name {
            let mut names = LocalizedClaim::new();
            names.insert(None, ClientName::new(name.to_string()));
            metadata = metadata.set_client_name(Some(names));
        }
        ClientEntry::new("secret", metadata, None)
    }

    /// Asserts that exactly one device was upserted, that the upsert carried
    /// no name, and that the device was then named `expected` (`None`: not
    /// named at all). Returns the device id.
    fn the_one_device(hs: &Homeserver, expected: Option<&str>) -> String {
        let upserts = hs.upserts.lock().unwrap().clone();
        assert_eq!(upserts.len(), 1, "exactly one device upsert: {upserts:?}");
        assert!(
            upserts[0].get("display_name").is_none(),
            "an upsert must never carry a name: Synapse would overwrite an existing \
             device's: {}",
            upserts[0]
        );
        let device_id = upserts[0]["device_id"].as_str().unwrap().to_string();
        let renames = hs.renames.lock().unwrap().clone();
        match expected {
            Some(name) => {
                assert_eq!(renames.len(), 1, "exactly one rename: {renames:?}");
                assert_eq!(renames[0]["device_id"], device_id.as_str());
                assert_eq!(renames[0]["display_name"], name);
            }
            None => assert!(
                renames.is_empty(),
                "a device this sign-in did not create must not be renamed: {renames:?}"
            ),
        }
        device_id
    }

    /// Run one passkey-path `sign_in` for [`DID`] through a client registered
    /// with `client_name`, with no device id in the session scope. `None` when
    /// Redis is unavailable (the test then skips, see `test_support`).
    async fn sign_in_through(client_name: Option<&str>) -> Option<(String, Arc<Homeserver>)> {
        let db = siwx_oidc::test_support::redis().await?;
        let (synapse, hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-name-{nonce}");
        db.set_client(client_id.clone(), client_entry(client_name))
            .await
            .unwrap();
        let session_id = format!("device-name-{nonce}");
        db.set_session(
            session_id.clone(),
            SessionEntry {
                siwe_nonce: nonce.clone(),
                secret: "secret".into(),
                signin_count: 0,
                verified_did: Some(DID.to_string()),
                request: Some(bound_test_request(&client_id)),
                guest_id: None,
            },
        )
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={session_id}")).unwrap(),
        );
        sign_in(
            &Url::parse("https://example.com").unwrap(),
            &["key".to_string()],
            &[],
            headers.typed_get::<headers::Cookie>().unwrap(),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("sign_in must succeed against a healthy homeserver");
        server.abort();
        Some((client_id, hs))
    }

    #[test]
    fn the_device_is_named_after_the_registered_client_name() {
        assert_eq!(
            device_display_name("cid", Some(&client_entry(Some("Aqua Agent")))),
            "Aqua Agent"
        );
        assert_eq!(
            device_display_name("cid", Some(&client_entry(Some("  Aqua Agent\n")))),
            "Aqua Agent",
            "surrounding whitespace is not part of a name"
        );
    }

    #[test]
    fn without_a_registered_name_the_device_is_named_after_the_client_id() {
        assert_eq!(device_display_name("my-agent", None), "my-agent");
        assert_eq!(
            device_display_name("my-agent", Some(&client_entry(None))),
            "my-agent"
        );
        assert_eq!(
            device_display_name("my-agent", Some(&client_entry(Some("   ")))),
            "my-agent",
            "a blank client_name names nothing"
        );
    }

    #[test]
    fn a_language_tagged_name_is_used_when_there_is_no_default_one() {
        let mut entry = client_entry(None);
        let mut names = LocalizedClaim::new();
        names.insert(
            Some(LanguageTag::new("de".to_string())),
            ClientName::new("Mein Agent".to_string()),
        );
        entry.metadata = entry.metadata.set_client_name(Some(names));
        assert_eq!(device_display_name("cid", Some(&entry)), "Mein Agent");
    }

    /// The untagged name wins over every tagged one; without it the smallest
    /// tag wins, on every call, although the tagged names sit in a `HashMap`
    /// whose iteration order differs from one instance to the next.
    #[test]
    fn a_language_tagged_name_is_chosen_deterministically() {
        let tagged = [
            ("fr", "Mon Agent"),
            ("nl", "Mijn Agent"),
            ("de", "Mein Agent"),
            ("en-GB", "My Agent"),
        ];
        for default in [None, Some("Agent")] {
            for _ in 0..64 {
                let mut entry = client_entry(None);
                let mut names = LocalizedClaim::new();
                if let Some(name) = default {
                    names.insert(None, ClientName::new(name.to_string()));
                }
                for (tag, name) in tagged {
                    names.insert(
                        Some(LanguageTag::new(tag.to_string())),
                        ClientName::new(name.to_string()),
                    );
                }
                entry.metadata = entry.metadata.set_client_name(Some(names));
                assert_eq!(
                    device_display_name("cid", Some(&entry)),
                    default.unwrap_or("Mein Agent")
                );
            }
        }
    }

    /// Synapse answers `update_device_display_name` with 400 `M_TOO_LARGE` for
    /// a name over 100 code points, and the device would then stay unnamed.
    #[test]
    fn a_long_client_name_is_cut_to_synapses_limit() {
        let long = "é".repeat(150);
        let name = device_display_name("cid", Some(&client_entry(Some(&long))));
        assert_eq!(name.chars().count(), MAX_DEVICE_DISPLAY_NAME_CHARS);
        assert_eq!(MAX_DEVICE_DISPLAY_NAME_CHARS, 100);
        assert_eq!(
            device_display_name(&"c".repeat(150), None).chars().count(),
            100
        );
    }

    #[tokio::test]
    async fn sign_in_names_a_new_device_after_the_registered_client() {
        let Some((_, hs)) = sign_in_through(Some("Aqua Agent")).await else {
            return;
        };
        let device_id = the_one_device(&hs, Some("Aqua Agent"));
        assert!(device_id.starts_with("SIWX_"), "{device_id}");
    }

    #[tokio::test]
    async fn sign_in_names_a_new_device_after_the_client_id_without_a_client_name() {
        let Some((client_id, hs)) = sign_in_through(None).await else {
            return;
        };
        the_one_device(&hs, Some(&client_id));
    }

    fn identity() -> crate::localpart::ResolvedIdentity {
        crate::localpart::ResolvedIdentity {
            localpart: crate::localpart::localpart_for(DID),
            is_new: false,
            degraded: false,
        }
    }

    async fn provision(
        synapse: &SynapseClient,
        device: Option<&str>,
        server_name: Option<&str>,
    ) -> Option<String> {
        provision_synapse_device(
            DID,
            &identity(),
            Some(synapse),
            "Aqua Agent",
            device,
            server_name,
            None,
        )
        .await
    }

    /// A client re-authenticating with its own device id, for a device the
    /// user renamed: the name stays the user's.
    #[tokio::test]
    async fn a_client_supplied_device_that_exists_keeps_its_name() {
        let (synapse, hs, server) = spawn(&["CLIENTDEVICE"]).await;
        let device_id = provision(&synapse, Some("CLIENTDEVICE"), Some(SERVER_NAME)).await;
        server.abort();
        assert_eq!(device_id.as_deref(), Some("CLIENTDEVICE"));
        the_one_device(&hs, None);
        assert_eq!(
            hs.devices.lock().unwrap()["CLIENTDEVICE"].as_deref(),
            Some(USERS_NAME)
        );
    }

    #[tokio::test]
    async fn a_client_supplied_device_that_is_new_gets_the_client_name() {
        let (synapse, hs, server) = spawn(&["SOMEOTHERDEVICE"]).await;
        provision(&synapse, Some("CLIENTDEVICE"), Some(SERVER_NAME)).await;
        server.abort();
        assert_eq!(the_one_device(&hs, Some("Aqua Agent")), "CLIENTDEVICE");
        assert_eq!(
            hs.devices.lock().unwrap()["CLIENTDEVICE"].as_deref(),
            Some("Aqua Agent")
        );
    }

    /// Naming reads nothing about the account, so it needs no MXID: a new
    /// device is named without a server name too.
    #[tokio::test]
    async fn a_new_device_is_named_without_a_server_name() {
        let (synapse, hs, server) = spawn(&[]).await;
        provision(&synapse, Some("CLIENTDEVICE"), None).await;
        server.abort();
        the_one_device(&hs, Some("Aqua Agent"));
    }

    /// Only Synapse's 201 means "this upsert created the device". A homeserver
    /// that answers 200 for everything leaves every device unnamed rather than
    /// risk renaming one the user named.
    #[tokio::test]
    async fn upsert_names_only_a_device_this_sign_in_creates() {
        let (synapse, hs, server) = spawn_with(&[], true).await;
        provision(&synapse, Some("CLIENTDEVICE"), Some(SERVER_NAME)).await;
        provision(&synapse, None, Some(SERVER_NAME)).await;
        server.abort();
        assert_eq!(hs.upserts.lock().unwrap().len(), 2);
        assert!(
            hs.renames.lock().unwrap().is_empty(),
            "without a 201 nothing may be renamed"
        );
    }

    /// The device-code grant signs its ID token through the same path as the
    /// code exchange: with the `socket` signer down it answers the retryable
    /// 503 and no token, and the approved code is not deleted.
    #[tokio::test]
    async fn a_device_grant_with_the_signer_stopped_answers_503_and_no_token() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, _hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-signer-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let device_code = format!("dvc_signer-{nonce}");
        let approved_at = Utc::now().timestamp();
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("SG-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: approved_at,
                auth_ms: Some(approved_at * 1000),
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let signer_service = siwx_oidc::test_support::TestSigner::start(
            EcdsaSigningKey::generate(),
            siwx_oidc::test_support::TestSigner::options(),
        );
        let signer = siwx_oidc::signing::socket::SocketSigner::connect(
            &signer_service.socket,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        signer_service.stop();
        let result = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &signer,
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        server.abort();
        assert!(
            matches!(result, Err(CustomError::ServiceUnavailable(_))),
            "a stopped signer is the retryable 503, never a token: {:?}",
            result.as_ref().err()
        );
        assert!(
            db.get_device_code(&device_code).await.unwrap().is_some(),
            "the approved code is not deleted by a signing failure"
        );
    }

    /// AUDIT PR83 F1: a signing failure in the device-code grant answers the
    /// retryable 503 and keeps the approved code, but leaves the redemption
    /// claim set, so the retry the 503 invites never redeems the code: every
    /// later poll is `authorization_pending` until the code expires. The
    /// failed poll has also provisioned a Matrix device and issued a grant that
    /// nobody holds.
    #[tokio::test]
    async fn audit_pr83_a_device_grant_retried_after_a_signer_outage_is_redeemed() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-signer-retry-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let device_code = format!("dvc_signer-retry-{nonce}");
        let approved_at = Utc::now().timestamp();
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("SR-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: approved_at,
                auth_ms: Some(approved_at * 1000),
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let form = || TokenForm {
            code: None,
            client_id: Some(client_id.clone()),
            client_secret: None,
            grant_type: CoreGrantType::DeviceCode,
            code_verifier: None,
            refresh_token: None,
            device_code: Some(device_code.clone()),
            resource: None,
        };
        let key = EcdsaSigningKey::generate();
        let service = siwx_oidc::test_support::TestSigner::start(
            key.clone(),
            siwx_oidc::test_support::TestSigner::options(),
        );
        let signer = siwx_oidc::signing::socket::SocketSigner::connect(
            &service.socket,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        service.stop();
        let first = token(
            form(),
            ClientCredentials::default(),
            &signer,
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        assert!(matches!(first, Err(CustomError::ServiceUnavailable(_))));
        let devices_after_failure = hs.devices.lock().unwrap().len();
        assert_eq!(
            hs.upserts.lock().unwrap().len(),
            1,
            "the failed poll provisioned one device"
        );
        assert_eq!(
            devices_after_failure, 0,
            "and deleted it again: no phantom device"
        );
        assert_eq!(hs.deletes.lock().unwrap().len(), 1);
        // A client that waits its interval before it polls again.
        let (dref, mut entry) = db.get_device_code(&device_code).await.unwrap().unwrap();
        entry.last_poll = Some(Utc::now().timestamp() - DEVICE_CODE_INTERVAL as i64 - 1);
        db.update_device_code(&dref, &entry).await.unwrap();

        // The signer is back: the retry the 503 asked for.
        let retry = token(
            form(),
            ClientCredentials::default(),
            &key,
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        server.abort();
        assert!(
            retry.is_ok(),
            "the approved code is redeemed once the signer is back, not {:?} \
             (the failed poll left {devices_after_failure} Matrix device(s))",
            retry.as_ref().err()
        );
        assert_eq!(
            hs.devices.lock().unwrap().len(),
            1,
            "one device, the redeemed one"
        );
        assert!(
            db.get_device_code(&device_code).await.unwrap().is_none(),
            "the redeemed code is gone"
        );
    }

    /// AUDIT PR83 F1: a poll that fails to sign for a device the client
    /// proposed and that already existed leaves that device alone (it is the
    /// user's), and the retry redeems the code for the same device.
    #[tokio::test]
    async fn a_failed_poll_never_deletes_a_device_it_did_not_create() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, hs, server) = spawn(&["KEPTDEVICE"]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-signer-keep-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let device_code = format!("dvc_signer-keep-{nonce}");
        let approved_at = Utc::now().timestamp();
        let scope = "openid urn:matrix:client:api:* urn:matrix:client:device:KEPTDEVICE";
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("SK-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: scope.to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: approved_at,
                auth_ms: Some(approved_at * 1000),
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let form = || TokenForm {
            code: None,
            client_id: Some(client_id.clone()),
            client_secret: None,
            grant_type: CoreGrantType::DeviceCode,
            code_verifier: None,
            refresh_token: None,
            device_code: Some(device_code.clone()),
            resource: None,
        };
        let key = EcdsaSigningKey::generate();
        let service = siwx_oidc::test_support::TestSigner::start(
            key.clone(),
            siwx_oidc::test_support::TestSigner::options(),
        );
        let signer = siwx_oidc::signing::socket::SocketSigner::connect(
            &service.socket,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        service.stop();
        let first = token(
            form(),
            ClientCredentials::default(),
            &signer,
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        assert!(matches!(first, Err(CustomError::ServiceUnavailable(_))));
        assert!(
            hs.deletes.lock().unwrap().is_empty(),
            "an existing device is never deleted"
        );
        assert_eq!(
            hs.devices.lock().unwrap()["KEPTDEVICE"].as_deref(),
            Some(USERS_NAME)
        );
        let (dref, mut entry) = db.get_device_code(&device_code).await.unwrap().unwrap();
        entry.last_poll = Some(Utc::now().timestamp() - DEVICE_CODE_INTERVAL as i64 - 1);
        db.update_device_code(&dref, &entry).await.unwrap();
        let retry = token(
            form(),
            ClientCredentials::default(),
            &key,
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        server.abort();
        use openidconnect::OAuth2TokenResponse;
        let response = retry.expect("the retry redeems the code");
        let scopes: Vec<String> = response
            .scopes()
            .unwrap()
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(
            scopes.contains(&"urn:matrix:client:device:KEPTDEVICE".to_string()),
            "{scopes:?}"
        );
    }

    /// The grant of an approved device code counts from the approval, the
    /// authentication, which the approval records on the entry from Redis
    /// `TIME`; not from the poll that redeems it (I6).
    #[tokio::test]
    async fn a_device_grant_counts_its_lifetime_from_the_approval() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, _hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-auth-time-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let device_code = format!("dvc_auth-time-{nonce}");
        let approved_at = Utc::now().timestamp() - 1_000;
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("AT-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: approved_at - 10,
                auth_ms: Some(approved_at * 1000),
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let response = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &config,
            &db,
            Some(&synapse),
        )
        .await
        .expect("an approved device code must be redeemed");
        server.abort();
        let access = openidconnect::OAuth2TokenResponse::access_token(&response);
        let grant = db
            .lookup_access_token(access.secret())
            .await
            .unwrap()
            .expect("the issued access token is live")
            .grant;
        assert_eq!(grant.auth_time, approved_at, "auth_time is the approval");
        assert_eq!(grant.auth_ms, approved_at * 1000, "auth_ms is the approval");
    }

    /// A device code approved before an epoch of its client is refused for good, as a
    /// code exchange is: `invalid_grant`, never the retryable 503 of a store fault.
    #[tokio::test]
    async fn a_device_code_approved_before_an_epoch_is_invalid_grant() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, _hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-epoch-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let approved_at = Utc::now().timestamp() - 1_000;
        let device_code = format!("dvc_epoch-{nonce}");
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("EP-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: approved_at - 10,
                auth_ms: Some(approved_at * 1000),
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        db.set_epoch(siwx_oidc::db::grant::EpochScope::Client(&client_id))
            .await
            .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let outcome = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &config,
            &db,
            Some(&synapse),
        )
        .await;
        server.abort();
        match outcome {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::InvalidGrant)
            }
            Err(other) => panic!("expected invalid_grant, got {other:?}"),
            Ok(_) => panic!("a code approved before the epoch issues nothing"),
        }
    }

    /// The QR / device-code path used to name every device "Element X".
    #[tokio::test]
    async fn the_device_code_grant_names_the_device_after_its_client() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (synapse, hs, server) = spawn(&[]).await;
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("device-name-dc-{nonce}");
        db.set_client(client_id.clone(), client_entry(Some("Pocket Client")))
            .await
            .unwrap();
        let device_code = format!("dvc_device-name-{nonce}");
        db.set_device_code(
            &device_code,
            &DeviceCodeEntry {
                user_code_digest: siwx_oidc::db::tokens::digest(&format!("DN-{nonce}")),
                legacy_user_code: None,
                client_id: client_id.clone(),
                scope: "openid".to_string(),
                status: DeviceCodeStatus::Approved,
                did: Some(DID.to_string()),
                device_id: None,
                last_poll: None,
                created_at: Utc::now().timestamp(),
                auth_ms: None,
                expected_mxid: None,
            },
            DEVICE_CODE_LIFETIME,
        )
        .await
        .unwrap();
        let config = Config {
            mas_shared_secret: Some("secret".to_string()),
            matrix_server_name: Some(SERVER_NAME.to_string()),
            ..Config::default()
        };
        let response = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &config,
            &db,
            Some(&synapse),
        )
        .await
        .expect("an approved device code must be redeemed");
        server.abort();
        let device_id = the_one_device(&hs, Some("Pocket Client"));
        assert!(device_id.starts_with("SIWX_"), "{device_id}");
        let scopes: Vec<String> = openidconnect::OAuth2TokenResponse::scopes(&response)
            .expect("the device-code response carries its scope")
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(
            scopes.contains(&format!("urn:matrix:client:device:{device_id}")),
            "the token must be scoped to the device that was provisioned: {scopes:?}"
        );
    }
}

#[cfg(test)]
mod client_binding_tests {
    //! A refresh token belongs to the client it was issued to (I7), and the
    //! token endpoint authenticates a client the same way for the code exchange
    //! and the refresh grant. Needs Redis.
    use super::*;
    use crate::config::Config;
    use openidconnect::core::CoreClientAuthMethod;

    pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    pub(super) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    pub(super) const SECRET: &str = "the-registered-secret";

    pub(super) fn unique(prefix: &str) -> String {
        format!("{prefix}{}", Uuid::new_v4().simple())
    }

    #[derive(Clone, Copy, Debug)]
    pub(super) enum Registration {
        /// `token_endpoint_auth_method: none`, as Element Web and Element X register.
        Public,
        /// `client_secret_post`.
        Confidential,
        /// No `token_endpoint_auth_method`: confidential when `require_secret`.
        Unset,
    }

    async fn seed_client(db: &RedisClient, registration: Registration) -> String {
        seed_client_with(db, registration, None).await
    }

    /// A client registered with the given grant types (`None`: the registration
    /// names none).
    pub(super) async fn seed_client_with(
        db: &RedisClient,
        registration: Registration,
        grant_types: Option<Vec<CoreGrantType>>,
    ) -> String {
        let id = unique("bind-");
        let mut metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://example.com/cb".into()).unwrap()],
            LogoutClientMetadata::default(),
        );
        metadata = match registration {
            Registration::Public => {
                metadata.set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None))
            }
            Registration::Confidential => metadata
                .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::ClientSecretPost)),
            Registration::Unset => metadata,
        };
        if let Some(grants) = grant_types {
            metadata = metadata.set_grant_types(Some(grants));
        }
        db.set_client(id.clone(), ClientEntry::new(SECRET, metadata, None))
            .await
            .unwrap();
        id
    }

    /// A deviceless grant of `client_id` with a refresh token; returns the token.
    async fn seed_refresh_token(db: &RedisClient, client_id: &str) -> String {
        db.issue_grant(&NewGrant {
            kind: GrantKind::Oidc,
            username: unique("localpart"),
            did: "did:key:zDnBINDING".into(),
            client_id: client_id.into(),
            confidential_client: false,
            device_id: String::new(),
            scope: "openid".into(),
            name: "did:key:zDnBINDING".into(),
            auth_ms: Some(Utc::now().timestamp_millis()),
            access_ttl: ACCESS_TOKEN_TTL,
            refresh_inactivity_secs: Some(REFRESH_TOKEN_TTL),
            absolute_deadline: None,
            resource: None,
        })
        .await
        .unwrap()
        .refresh_token
        .expect("the grant carries a refresh token")
    }

    async fn seed_code(db: &RedisClient, client_id: &str) -> String {
        seed_code_with_scope(db, client_id, None).await
    }

    /// A code `sign_in` issued for an authorization request that asked for `scope`.
    pub(super) async fn seed_code_with_scope(
        db: &RedisClient,
        client_id: &str,
        scope: Option<&str>,
    ) -> String {
        let code = unique("code-");
        db.set_code(
            code.clone(),
            CodeEntry {
                exchange_count: 0,
                did: "did:key:zDnBINDING".into(),
                nonce: None,
                client_id: client_id.into(),
                auth_time: Utc::now(),
                code_challenge: Some(CHALLENGE.into()),
                code_challenge_method: Some("S256".into()),
                device_id: None,
                localpart: Some(unique("localpart")),
                scope: scope.map(str::to_string),
                client_class: None,
                resource: None,
            },
        )
        .await
        .unwrap();
        code
    }

    /// What the caller says about itself: the `client_id` of the form, the
    /// `client_secret` of the form, and a secret from an `Authorization` header.
    #[derive(Clone, Copy)]
    struct Presented<'a> {
        client_id: Option<&'a str>,
        form_secret: Option<&'a str>,
        /// The user name of an `Authorization: Basic` header.
        header_client_id: Option<&'a str>,
        header_secret: Option<&'a str>,
    }

    const NOTHING: Presented<'static> = Presented {
        client_id: None,
        form_secret: None,
        header_client_id: None,
        header_secret: None,
    };

    async fn refresh(
        db: &RedisClient,
        config: &Config,
        refresh_token: &str,
        who: Presented<'_>,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: None,
                client_id: who.client_id.map(str::to_string),
                client_secret: who.form_secret.map(str::to_string),
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(refresh_token.to_string()),
                device_code: None,
                resource: None,
            },
            ClientCredentials {
                basic_client_id: who.header_client_id.map(str::to_string),
                secret: who.header_secret.map(str::to_string),
            },
            &EcdsaSigningKey::generate(),
            config,
            db,
            None,
        )
        .await
    }

    async fn exchange(
        db: &RedisClient,
        config: &Config,
        code: &str,
        who: Presented<'_>,
    ) -> Result<SiwxTokenResponse, CustomError> {
        exchange_with_verifier(db, config, code, who, Some(VERIFIER)).await
    }

    async fn exchange_with_verifier(
        db: &RedisClient,
        config: &Config,
        code: &str,
        who: Presented<'_>,
        verifier: Option<&str>,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: Some(code.to_string()),
                client_id: who.client_id.map(str::to_string),
                client_secret: who.form_secret.map(str::to_string),
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: verifier.map(str::to_string),
                refresh_token: None,
                device_code: None,
                resource: None,
            },
            ClientCredentials {
                basic_client_id: who.header_client_id.map(str::to_string),
                secret: who.header_secret.map(str::to_string),
            },
            &EcdsaSigningKey::generate(),
            config,
            db,
            None,
        )
        .await
    }

    /// The answer, reduced to what a client sees: success, `invalid_grant`
    /// (the grant does not belong to this client), or `invalid_client` (the
    /// client did not authenticate).
    fn outcome(result: &Result<SiwxTokenResponse, CustomError>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(CustomError::BadRequestToken(e)) => match e.error {
                CoreErrorResponseType::InvalidGrant => "invalid_grant".to_string(),
                CoreErrorResponseType::InvalidRequest => "invalid_request".to_string(),
                ref other => format!("{other:?}"),
            },
            Err(CustomError::Unauthorized(message)) => format!("invalid_client: {message}"),
            Err(other) => format!("unexpected: {other:?}"),
        }
    }

    fn refresh_token_of(result: Result<SiwxTokenResponse, CustomError>) -> String {
        use openidconnect::OAuth2TokenResponse;
        result
            .unwrap_or_else(|e| panic!("the refresh must succeed: {e:?}"))
            .refresh_token()
            .expect("a rotation returns a refresh token")
            .secret()
            .clone()
    }

    /// The token's grant exists and was never rotated: a refusal consumed nothing.
    async fn still_exists(db: &RedisClient, refresh_token: &str) -> bool {
        db.peek_refresh_grant(refresh_token)
            .await
            .unwrap()
            .is_some_and(|grant| grant.generation == 0)
    }

    // ---- S5: the guest refresh guard on /token, and `absolute_exp = deadline` ----

    const GUEST_DID: &str = "did:key:zDnGUEST";

    async fn guest_record(db: &RedisClient, state: &str, deadline_in: i64, device: &str) -> String {
        let localpart = unique("guestlp");
        db.put_guest_for_test(&localpart, GUEST_DID, state, deadline_in, &unique("h"))
            .await;
        db.sadd_raw_for_test(
            &siwx_oidc::db::guest_records::devices_key(&localpart),
            device,
        )
        .await;
        localpart
    }

    async fn guest_grant(
        db: &RedisClient,
        client: &str,
        localpart: &str,
        device: &str,
        deadline: Option<i64>,
    ) -> (String, siwx_oidc::db::grant::GrantId) {
        let issued = db
            .issue_grant(&NewGrant {
                kind: GrantKind::MatrixDevice,
                username: localpart.into(),
                did: GUEST_DID.into(),
                client_id: client.into(),
                confidential_client: false,
                device_id: device.into(),
                scope: "openid".into(),
                name: "g".into(),
                auth_ms: None,
                access_ttl: ACCESS_TOKEN_TTL,
                refresh_inactivity_secs: Some(REFRESH_TOKEN_TTL),
                absolute_deadline: deadline,
                resource: None,
            })
            .await
            .unwrap();
        (issued.refresh_token.unwrap(), issued.grant_id)
    }

    fn guest_config(client: &str) -> Config {
        Config {
            guest_client_id: Some(client.into()),
            ..Config::default()
        }
    }

    /// `ok`, `invalid_grant` or `5xx`: what a client sees.
    fn guest_refresh_class(r: Result<SiwxTokenResponse, CustomError>) -> &'static str {
        match r {
            Ok(_) => "ok",
            Err(CustomError::BadRequestToken(t))
                if t.error == CoreErrorResponseType::InvalidGrant =>
            {
                "invalid_grant"
            }
            Err(CustomError::ServiceUnavailable(_)) => "5xx",
            Err(other) => panic!("unexpected {other:?}"),
        }
    }

    /// S5, ST-11 shape: with no reaper running the deadline, `reaping` and an unrecorded
    /// device each refuse a guest's refresh with `invalid_grant`; a live, recorded one
    /// rotates; a Redis read error is a 5xx; a non-guest client is unaffected.
    #[tokio::test]
    async fn st11_the_guest_refresh_guard_refuses_at_the_deadline_reaping_and_an_unrecorded_device()
    {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let guest_client = seed_client(&db, Registration::Public).await;
        let config = guest_config(&guest_client);
        let now = Utc::now().timestamp();
        let go = |rt: String| {
            let (db, config, c) = (db.clone(), config.clone(), guest_client.clone());
            async move {
                guest_refresh_class(
                    refresh(
                        &db,
                        &config,
                        &rt,
                        Presented {
                            client_id: Some(&c),
                            ..NOTHING
                        },
                    )
                    .await,
                )
            }
        };

        // live and recorded: rotates
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let (rt, _) = guest_grant(&db, &guest_client, &lp, "DEV1", Some(now + 600)).await;
        assert_eq!(go(rt).await, "ok");

        // the deadline has passed (the record's; no reaper has run)
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let (rt, _) = guest_grant(&db, &guest_client, &lp, "DEV1", Some(now + 600)).await;
        db.hset_raw_for_test(
            &siwx_oidc::db::guest_invites::guest_account_key(&lp),
            "deadline",
            &(now - 5).to_string(),
        )
        .await;
        assert_eq!(go(rt).await, "invalid_grant");

        // reaping
        let lp = guest_record(&db, "reaping", 600, "DEV1").await;
        let (rt, _) = guest_grant(&db, &guest_client, &lp, "DEV1", Some(now + 600)).await;
        assert_eq!(go(rt).await, "invalid_grant");

        // no record at all (reaped)
        let (rt, _) = guest_grant(&db, &guest_client, &unique("gone"), "DEV1", None).await;
        assert_eq!(go(rt).await, "invalid_grant");

        // a device the record does not list
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let (rt, _) = guest_grant(&db, &guest_client, &lp, "DEV2", Some(now + 600)).await;
        assert_eq!(go(rt).await, "invalid_grant");

        // a read error: the record key has the wrong type; never passed on
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let (rt, _) = guest_grant(&db, &guest_client, &lp, "DEV1", Some(now + 600)).await;
        db.del_raw(&siwx_oidc::db::guest_invites::guest_account_key(&lp))
            .await
            .unwrap();
        db.sadd_raw_for_test(&siwx_oidc::db::guest_invites::guest_account_key(&lp), "x")
            .await;
        assert_eq!(go(rt).await, "5xx");

        // a non-guest client and a non-guest grant are unaffected (no record, no device)
        let other = seed_client(&db, Registration::Public).await;
        let rt = seed_refresh_token(&db, &other).await;
        let r = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&other),
                ..NOTHING
            },
        )
        .await;
        assert_eq!(guest_refresh_class(r), "ok");
    }

    /// S5: `absolute_exp = deadline` is written into a guest's grant only (the code
    /// exchange of the guest client with a live record), and the rotation script itself
    /// refuses past it, independent of the guard.
    #[tokio::test]
    async fn s5_absolute_exp_is_the_deadline_for_a_guest_grant_only() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let guest_client = seed_client(&db, Registration::Public).await;
        let other_client = seed_client(&db, Registration::Public).await;
        let config = guest_config(&guest_client);
        let now = Utc::now().timestamp();
        let exp_of = |db: RedisClient, id: siwx_oidc::db::grant::GrantId| async move {
            db.hgetall_for_test(&format!("grant/{}", id.as_str()))
                .await
                .get("absolute_exp")
                .cloned()
        };
        let exchange_code = |client: String, localpart: String| {
            let (db, config) = (db.clone(), config.clone());
            async move {
                let code = unique("code-");
                db.set_code(
                    code.clone(),
                    CodeEntry {
                        exchange_count: 0,
                        did: GUEST_DID.into(),
                        nonce: None,
                        client_id: client.clone(),
                        auth_time: Utc::now(),
                        code_challenge: Some(CHALLENGE.into()),
                        code_challenge_method: Some("S256".into()),
                        device_id: None,
                        localpart: Some(localpart),
                        scope: Some("openid offline_access".into()),
                        client_class: None,
                        resource: None,
                    },
                )
                .await
                .unwrap();
                let r = exchange(
                    &db,
                    &config,
                    &code,
                    Presented {
                        client_id: Some(&client),
                        ..NOTHING
                    },
                )
                .await;
                let rt = refresh_token_of(r);
                match db.peek_refresh_token(&rt).await.unwrap() {
                    RefreshPeek::Grant(g) => g,
                    _ => panic!("no grant"),
                }
            }
        };

        // the guest client with a live record: the grant ends at the record's deadline
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let record_deadline = db
            .guest_grant_deadline(&lp)
            .await
            .unwrap()
            .expect("a live record has a deadline");
        let g = exchange_code(guest_client.clone(), lp.clone()).await;
        assert_eq!(g.absolute_exp, Some(record_deadline));
        assert!(record_deadline >= now + 590 && record_deadline <= now + 610);

        // another client with the very same live record: no absolute_exp
        let g = exchange_code(other_client.clone(), lp.clone()).await;
        assert_eq!(g.absolute_exp, None);

        // the guest client without a record (or claimed): unchanged, the guard decides
        let g = exchange_code(guest_client.clone(), unique("norecord")).await;
        assert_eq!(g.absolute_exp, None);
        let claimed = guest_record(&db, "claimed", 600, "DEV1").await;
        assert_eq!(db.guest_grant_deadline(&claimed).await.unwrap(), None);

        // a deadline already past refuses the issue (the code is then invalid_grant)
        let late = guest_record(&db, "active", -5, "DEV1").await;
        let late_deadline = db.guest_grant_deadline(&late).await.unwrap().unwrap();
        assert!(late_deadline < now);
        let err = db
            .issue_grant(&NewGrant {
                kind: GrantKind::MatrixDevice,
                username: late,
                did: GUEST_DID.into(),
                client_id: guest_client.clone(),
                confidential_client: false,
                device_id: "DEV1".into(),
                scope: "openid".into(),
                name: "g".into(),
                auth_ms: None,
                access_ttl: ACCESS_TOKEN_TTL,
                refresh_inactivity_secs: Some(REFRESH_TOKEN_TTL),
                absolute_deadline: Some(late_deadline),
                resource: None,
            })
            .await
            .unwrap_err();
        assert!(err.is::<siwx_oidc::db::grant::IssueRevoked>());

        // the rotation script refuses past `absolute_exp` on its own: the record says
        // "live" (deadline far away), the GRANT says two seconds.
        let lp = guest_record(&db, "active", 600, "DEV1").await;
        let (rt, id) = guest_grant(&db, &guest_client, &lp, "DEV1", Some(now + 2)).await;
        assert_eq!(exp_of(db.clone(), id).await, Some((now + 2).to_string()));
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let r = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&guest_client),
                ..NOTHING
            },
        )
        .await;
        assert_ne!(
            guest_refresh_class(r),
            "ok",
            "a refresh past absolute_exp rotates nothing"
        );
    }

    /// Another client, even one that authenticates correctly as itself, cannot
    /// refresh the token. A refusal leaves the token alone.
    #[tokio::test]
    async fn a_refresh_token_is_refused_to_a_client_it_was_not_issued_to() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let owner = seed_client(&db, Registration::Public).await;
        let other = seed_client(&db, Registration::Confidential).await;
        let rt = seed_refresh_token(&db, &owner).await;

        let stolen = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&other),
                form_secret: Some(SECRET),
                header_client_id: None,
                header_secret: None,
            },
        )
        .await;
        assert_eq!(outcome(&stolen), "invalid_grant");
        assert!(
            still_exists(&db, &rt).await,
            "a refusal never deletes the token"
        );

        let own = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&owner),
                ..NOTHING
            },
        )
        .await;
        assert_eq!(outcome(&own), "ok", "the owner still refreshes it");
    }

    /// Every path that authenticates a client compares digests: the code
    /// exchange and the refresh grant (the secret) and `/client/{id}`
    /// management (the registration access token). A client entry the previous
    /// build stored in the clear authenticates with its secret and token, and
    /// a digest read out of Redis is refused everywhere.
    #[tokio::test]
    async fn every_client_authentication_compares_digests_of_what_is_presented() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let id = unique("prev-client-");
        let metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://example.com/cb".into()).unwrap()],
            LogoutClientMetadata::default(),
        )
        .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::ClientSecretBasic));
        let previous_build = serde_json::json!({
            "secret": SECRET,
            "metadata": metadata,
            "access_token": "the-registration-token",
        });
        db.set_ex_raw(&format!("clients/{id}"), &previous_build.to_string(), 600)
            .await
            .unwrap();
        let bearer = |token: &str| Some(headers::Authorization::bearer(token).unwrap().0);
        let outcome = |r: Result<(), CustomError>| match r {
            Ok(()) => "ok".to_string(),
            Err(CustomError::Unauthorized(message)) => format!("invalid_client: {message}"),
            Err(other) => format!("{other:?}"),
        };

        // The previous build's entry: the plaintext credentials authenticate.
        let code = authenticate_code_client(&id, None, Some(SECRET), &config, &db).await;
        assert_eq!(outcome(code.map(|_| ())), "ok");
        let stored = db.get_client(id.clone()).await.unwrap().unwrap();
        assert!(!db
            .get_raw(&format!("clients/{id}"))
            .await
            .unwrap()
            .unwrap()
            .contains(SECRET));
        let refresh = authenticate_refresh_client(&id, None, Some(SECRET), &config, &db).await;
        assert_eq!(outcome(refresh), "ok");
        let manage = client_access(id.clone(), bearer("the-registration-token"), &db).await;
        assert_eq!(outcome(manage.map(|_| ())), "ok");

        // What Redis holds is no credential.
        let secret_digest = stored.secret_digest.as_str();
        let token_digest = stored.access_token_digest.clone().unwrap();
        let code = authenticate_code_client(&id, None, Some(secret_digest), &config, &db).await;
        assert_eq!(outcome(code.map(|_| ())), "invalid_client: Bad secret.");
        let refresh =
            authenticate_refresh_client(&id, None, Some(secret_digest), &config, &db).await;
        assert_eq!(outcome(refresh), "invalid_client: Bad secret.");
        let manage = client_access(id.clone(), bearer(&token_digest), &db).await;
        assert_eq!(
            outcome(manage.map(|_| ())),
            "invalid_client: Bad access token."
        );
        db.del_raw(&format!("clients/{id}")).await.unwrap();
    }

    /// A confidential client authenticates at the refresh grant exactly as it
    /// does at the code exchange: with the secret in the form or in a header.
    #[tokio::test]
    async fn a_confidential_client_must_authenticate_to_refresh() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let client = seed_client(&db, Registration::Confidential).await;
        let rt = seed_refresh_token(&db, &client).await;

        for (what, who, expected) in [
            (
                "no credentials",
                NOTHING,
                "invalid_client: Secret required.",
            ),
            (
                "a client_id and no secret",
                Presented {
                    client_id: Some(&client),
                    ..NOTHING
                },
                "invalid_client: Secret required.",
            ),
            (
                "a wrong form secret",
                Presented {
                    client_id: Some(&client),
                    form_secret: Some("wrong"),
                    header_client_id: None,
                    header_secret: None,
                },
                "invalid_client: Bad secret.",
            ),
            (
                "a wrong header secret",
                Presented {
                    header_secret: Some("wrong"),
                    ..NOTHING
                },
                "invalid_client: Bad secret.",
            ),
        ] {
            let result = refresh(&db, &config, &rt, who).await;
            assert_eq!(outcome(&result), expected, "{what}");
            assert!(
                still_exists(&db, &rt).await,
                "{what}: the token is untouched"
            );
        }

        let with_form_secret = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&client),
                form_secret: Some(SECRET),
                header_client_id: None,
                header_secret: None,
            },
        )
        .await;
        let rt2 = refresh_token_of(with_form_secret);
        let with_header_secret = refresh(
            &db,
            &config,
            &rt2,
            Presented {
                header_secret: Some(SECRET),
                ..NOTHING
            },
        )
        .await;
        assert_eq!(outcome(&with_header_secret), "ok");
    }

    /// A refresh token written before the grant record (`token/{raw}`), as the
    /// previous build left it for `client_id`. Returns the raw token.
    async fn seed_legacy_refresh_token(db: &RedisClient, client_id: &str) -> String {
        seed_legacy_device_refresh_token(db, client_id, "").await
    }

    /// [`seed_legacy_refresh_token`] for a Matrix device: the scope names the
    /// Matrix API and the device, as the previous build wrote an agent's token
    /// (`device_id` empty: a deviceless token with the `openid` scope).
    async fn seed_legacy_device_refresh_token(
        db: &RedisClient,
        client_id: &str,
        device_id: &str,
    ) -> String {
        let raw = format!("mcr_{}", Uuid::new_v4().simple());
        let now = Utc::now().timestamp();
        let scope = if device_id.is_empty() {
            "openid".to_string()
        } else {
            format!("openid urn:matrix:client:api:* urn:matrix:client:device:{device_id}")
        };
        db.set_token(
            &raw,
            &TokenMetadata {
                username: unique("localpart"),
                device_id: device_id.into(),
                scope,
                client_id: client_id.into(),
                iat: now,
                exp: now + REFRESH_TOKEN_TTL as i64,
                did: "did:key:zDnBINDING".into(),
                name: "did:key:zDnBINDING".into(),
                kind: Some(TokenKind::Refresh),
                grant_kind: None,
            },
            REFRESH_TOKEN_TTL,
        )
        .await
        .unwrap();
        raw
    }

    /// Item 10 at `POST /token`: a legacy refresh token is lifted into a grant
    /// and answered with a pair in the current format, but only for its own
    /// client, authenticated exactly like any refresh; a refused request leaves
    /// the legacy entry alone. The lifted grant records whether its client is
    /// confidential by the one rule (`client_is_confidential`), so the Matrix
    /// endpoint refuses its tokens exactly when this endpoint demands a secret.
    #[tokio::test]
    async fn a_legacy_refresh_token_is_lifted_for_its_own_client_with_its_confidentiality() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let other = seed_client(&db, Registration::Public).await;
        for registration in [Registration::Confidential, Registration::Public] {
            let client = seed_client(&db, registration).await;
            let legacy = seed_legacy_refresh_token(&db, &client).await;
            let named_other = refresh(
                &db,
                &config,
                &legacy,
                Presented {
                    client_id: Some(&other),
                    ..NOTHING
                },
            )
            .await;
            assert_eq!(
                outcome(&named_other),
                "invalid_grant",
                "{registration:?}: another client"
            );
            let confidential = matches!(registration, Registration::Confidential);
            if confidential {
                let no_secret = refresh(
                    &db,
                    &config,
                    &legacy,
                    Presented {
                        client_id: Some(&client),
                        ..NOTHING
                    },
                )
                .await;
                assert_eq!(outcome(&no_secret), "invalid_client: Secret required.");
            }
            assert!(
                db.get_token(&legacy).await.unwrap().is_some(),
                "{registration:?}: a refused request leaves the legacy entry"
            );

            let lifted = refresh(
                &db,
                &config,
                &legacy,
                Presented {
                    client_id: Some(&client),
                    form_secret: confidential.then_some(SECRET),
                    ..NOTHING
                },
            )
            .await;
            let new_rt = refresh_token_of(lifted);
            assert!(
                siwx_oidc::db::tokens::parse_refresh_token(&new_rt).is_some(),
                "{registration:?}: the answer is in the current format"
            );
            assert!(
                db.get_token(&legacy).await.unwrap().is_none(),
                "{registration:?}: the legacy entry is gone"
            );
            let grant = db.peek_refresh_grant(&new_rt).await.unwrap().unwrap();
            assert_eq!(grant.client_id, client);
            assert_eq!(
                grant.confidential_client, confidential,
                "{registration:?}: the lifted grant records the client's confidentiality"
            );
            assert_eq!(grant.generation, 1);
        }
    }

    /// A public client authenticates nothing: it may name itself or not. Naming
    /// is optional because `siwx-oidc-auth` and Matrix clients send the id but
    /// an older agent may not (provisional: see docs/matrix-integration.md).
    #[tokio::test]
    async fn a_public_client_refreshes_with_or_without_naming_itself() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let client = seed_client(&db, Registration::Public).await;
        let rt = seed_refresh_token(&db, &client).await;

        let named = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&client),
                ..NOTHING
            },
        )
        .await;
        let rt2 = refresh_token_of(named);
        let anonymous = refresh(&db, &config, &rt2, NOTHING).await;
        assert_eq!(outcome(&anonymous), "ok");
    }

    /// A client registered without an authentication method is confidential
    /// when `require_secret` is on and public when it is off, the same rule the
    /// code exchange applies.
    #[tokio::test]
    async fn an_unset_authentication_method_follows_require_secret() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client(&db, Registration::Unset).await;
        let strict = Config {
            require_secret: true,
            ..Config::default()
        };
        let lax = Config {
            require_secret: false,
            ..Config::default()
        };

        let rt = seed_refresh_token(&db, &client).await;
        assert_eq!(
            outcome(&refresh(&db, &strict, &rt, NOTHING).await),
            "invalid_client: Secret required."
        );
        assert_eq!(outcome(&refresh(&db, &lax, &rt, NOTHING).await), "ok");
    }

    /// A refresh token outlives its client's registration (a registration lasts
    /// 30 days, a refresh token 90 days from its last use). Refusing every such
    /// token would sign out every session older than a registration, so the
    /// token keeps refreshing when the request names the same client or none.
    /// What cannot be done: name another client, or present a secret that can
    /// no longer be checked. Provisional: a deployment decision for the
    /// maintainers (see docs/matrix-integration.md).
    #[tokio::test]
    async fn a_token_outlives_its_clients_registration_but_not_its_binding() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let gone = seed_client(&db, Registration::Public).await;
        let other = seed_client(&db, Registration::Public).await;
        let rt = seed_refresh_token(&db, &gone).await;
        db.delete_client(gone.clone()).await.unwrap();

        assert_eq!(
            outcome(
                &refresh(
                    &db,
                    &config,
                    &rt,
                    Presented {
                        client_id: Some(&other),
                        ..NOTHING
                    }
                )
                .await
            ),
            "invalid_grant",
            "another client is refused"
        );
        assert_eq!(
            outcome(
                &refresh(
                    &db,
                    &config,
                    &rt,
                    Presented {
                        client_id: Some(&gone),
                        form_secret: Some(SECRET),
                        header_client_id: None,
                        header_secret: None
                    }
                )
                .await
            ),
            "invalid_client: Unrecognised client id.",
            "a secret that cannot be checked is refused"
        );
        let named = refresh(
            &db,
            &config,
            &rt,
            Presented {
                client_id: Some(&gone),
                ..NOTHING
            },
        )
        .await;
        let rt2 = refresh_token_of(named);
        assert_eq!(
            outcome(&refresh(&db, &config, &rt2, NOTHING).await),
            "ok",
            "the same client, or none, still refreshes"
        );
    }

    /// The same at the lift: a LEGACY refresh token (`token/{raw}`, written by
    /// a build before the grant record) whose client registration is gone is
    /// lifted and answered in the current format, whether the request names
    /// the client or not, and stays bound to that client. This is the shape of
    /// most refresh tokens a long-running deployment holds at the upgrade (an
    /// agent's registration expires after 30 days, its refresh token lives 90
    /// days from its last use). A registration that is gone counts as public
    /// under either `require_secret` (`client_is_confidential(None)`).
    #[tokio::test]
    async fn a_legacy_token_whose_registration_is_gone_is_lifted_at_the_token_endpoint() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let other = seed_client(&db, Registration::Public).await;
        for require_secret in [true, false] {
            let config = Config {
                require_secret,
                ..Config::default()
            };
            for (device, names_itself) in [
                ("", true),
                ("AQUA_LIFTGONE", true),
                ("AQUA_LIFTGONE", false),
            ] {
                let what = format!(
                    "require_secret={require_secret} device={device:?} names_itself={names_itself}"
                );
                let gone = seed_client(&db, Registration::Public).await;
                let legacy = seed_legacy_device_refresh_token(&db, &gone, device).await;
                db.delete_client(gone.clone()).await.unwrap();

                let foreign = refresh(
                    &db,
                    &config,
                    &legacy,
                    Presented {
                        client_id: Some(&other),
                        ..NOTHING
                    },
                )
                .await;
                assert_eq!(outcome(&foreign), "invalid_grant", "{what}: another client");
                assert!(
                    db.get_token(&legacy).await.unwrap().is_some(),
                    "{what}: a refused request leaves the legacy entry"
                );

                let lifted = refresh(
                    &db,
                    &config,
                    &legacy,
                    Presented {
                        client_id: names_itself.then_some(gone.as_str()),
                        ..NOTHING
                    },
                )
                .await;
                let new_rt = refresh_token_of(lifted);
                assert!(
                    siwx_oidc::db::tokens::parse_refresh_token(&new_rt).is_some(),
                    "{what}: the answer is in the current format"
                );
                assert!(
                    db.get_token(&legacy).await.unwrap().is_none(),
                    "{what}: the legacy entry is gone"
                );
                let grant = db.peek_refresh_grant(&new_rt).await.unwrap().unwrap();
                assert_eq!(grant.client_id, gone, "{what}: still bound to its client");
                assert!(
                    !grant.confidential_client,
                    "{what}: a registration that is gone is public"
                );
                assert_eq!(grant.generation, 1, "{what}");
                assert_eq!(grant.device_id, device, "{what}: the device is kept");

                assert_eq!(
                    outcome(
                        &refresh(
                            &db,
                            &config,
                            &new_rt,
                            Presented {
                                client_id: Some(&other),
                                ..NOTHING
                            }
                        )
                        .await
                    ),
                    "invalid_grant",
                    "{what}: the lifted grant is bound to its client"
                );
                assert_eq!(
                    outcome(&refresh(&db, &config, &new_rt, NOTHING).await),
                    "ok",
                    "{what}: the lifted token rotates"
                );
            }
        }
    }

    /// An HTTP Basic header names the client in its user name, and that is
    /// checked exactly like a `client_id` in the form, at both grants. A form
    /// and a header that name different clients are a malformed request.
    #[tokio::test]
    async fn a_basic_header_names_the_client_like_the_form_does() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let owner = seed_client(&db, Registration::Confidential).await;
        let other = seed_client(&db, Registration::Confidential).await;
        let rt = seed_refresh_token(&db, &owner).await;

        let someone_else = Presented {
            header_client_id: Some(&other),
            header_secret: Some(SECRET),
            ..NOTHING
        };
        assert_eq!(
            outcome(&refresh(&db, &config, &rt, someone_else).await),
            "invalid_grant"
        );
        let spent = seed_code(&db, &owner).await;
        assert_eq!(
            outcome(&exchange(&db, &config, &spent, someone_else).await),
            "invalid_grant"
        );

        // A form and a header that name different clients are malformed, and
        // refused before the code is spent.
        let split = Presented {
            client_id: Some(&owner),
            header_client_id: Some(&other),
            header_secret: Some(SECRET),
            ..NOTHING
        };
        let intact = seed_code(&db, &owner).await;
        assert_eq!(
            outcome(&refresh(&db, &config, &rt, split).await),
            "invalid_request"
        );
        assert_eq!(
            outcome(&exchange(&db, &config, &intact, split).await),
            "invalid_request"
        );
        assert!(
            still_exists(&db, &rt).await,
            "refusals leave the token alone"
        );

        let own = Presented {
            header_client_id: Some(&owner),
            header_secret: Some(SECRET),
            ..NOTHING
        };
        assert_eq!(
            outcome(&exchange(&db, &config, &intact, own).await),
            "ok",
            "the malformed request did not spend the code"
        );
        assert_eq!(outcome(&refresh(&db, &config, &rt, own).await), "ok");
    }

    /// The replay of a lost response (I4) hands out the successor pair, so it
    /// needs the same client binding as a fresh rotation: anyone holding the old
    /// token must not get the new pair without the client's credentials.
    #[tokio::test]
    async fn a_replay_is_bound_to_the_client_too() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let client = seed_client(&db, Registration::Confidential).await;
        let other = seed_client(&db, Registration::Confidential).await;
        let old = seed_refresh_token(&db, &client).await;
        let credentials = Presented {
            client_id: Some(&client),
            form_secret: Some(SECRET),
            header_client_id: None,
            header_secret: None,
        };

        let successor = refresh_token_of(refresh(&db, &config, &old, credentials).await);
        assert_eq!(
            outcome(&refresh(&db, &config, &old, NOTHING).await),
            "invalid_client: Secret required.",
            "a replay without credentials gets no successor pair"
        );
        assert_eq!(
            outcome(
                &refresh(
                    &db,
                    &config,
                    &old,
                    Presented {
                        client_id: Some(&other),
                        form_secret: Some(SECRET),
                        header_client_id: None,
                        header_secret: None
                    }
                )
                .await
            ),
            "invalid_grant",
            "a replay by another client gets no successor pair"
        );
        let replay = refresh_token_of(refresh(&db, &config, &old, credentials).await);
        assert_eq!(
            replay, successor,
            "the client itself still recovers the same pair while it is unused"
        );
    }

    /// A replay returns the successor pair only while that pair is live and
    /// unused. Once the successor has been rotated away or its grant revoked,
    /// handing the pair out would answer a lost-response retry with tokens that
    /// do not work. The replay is `invalid_grant`, like any unknown token.
    #[tokio::test]
    async fn a_replay_whose_successor_has_been_rotated_or_revoked_is_refused() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let client = seed_client(&db, Registration::Public).await;

        // Rotated: the client received the successor and has since used it.
        let old = seed_refresh_token(&db, &client).await;
        let successor = refresh_token_of(refresh(&db, &config, &old, NOTHING).await);
        assert_eq!(
            refresh_token_of(refresh(&db, &config, &old, NOTHING).await),
            successor,
            "while the successor is live the replay returns it"
        );
        let next = refresh_token_of(refresh(&db, &config, &successor, NOTHING).await);
        assert_ne!(next, successor);
        assert_eq!(
            outcome(&refresh(&db, &config, &old, NOTHING).await),
            "invalid_grant",
            "a replay whose successor was rotated gets no pair"
        );

        // Revoked: the successor was deleted before the client used it.
        let old = seed_refresh_token(&db, &client).await;
        let successor = refresh_token_of(refresh(&db, &config, &old, NOTHING).await);
        db.revoke_grant_of_token(&successor)
            .await
            .unwrap()
            .expect("the successor's grant is revoked");
        assert_eq!(
            outcome(&refresh(&db, &config, &old, NOTHING).await),
            "invalid_grant",
            "a replay whose successor was revoked gets no pair"
        );
    }

    /// H2 (I4, I5 phase A): the lost-response decision reads state, never a
    /// clock. With the grant's recorded timestamps moved an hour into the past,
    /// a replay of the previous refresh token still returns the same pair; once
    /// the new access token has been accepted (as introspection or `/userinfo`
    /// accepts it), the same replay is reuse: `invalid_grant`, one security
    /// event with fingerprints only, and nothing revoked.
    #[tokio::test]
    async fn a_replay_an_hour_later_returns_the_same_pair_and_after_use_is_reuse() {
        use bb8_redis::redis::AsyncCommands;
        use openidconnect::OAuth2TokenResponse;
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let client = seed_client(&db, Registration::Public).await;
        let old = seed_refresh_token(&db, &client).await;
        let first = refresh(&db, &config, &old, NOTHING).await.unwrap();
        let pair = (
            first.access_token().secret().clone(),
            refresh_token_of(Ok(first)),
        );

        let grant = db.peek_refresh_grant(&old).await.unwrap().unwrap();
        let key = format!(
            "{}/{}",
            siwx_oidc::db::grant::KV_GRANT_PREFIX,
            grant.grant_id.as_str()
        );
        let mut conn =
            siwx_oidc::test_support::raw_connection(&siwx_oidc::test_support::redis_url())
                .await
                .unwrap();
        for field in ["last_used", "auth_time"] {
            let _: i64 = conn.hincr(&key, field, -3600).await.unwrap();
        }

        let replay = refresh(&db, &config, &old, NOTHING).await.unwrap();
        assert_eq!(
            (
                replay.access_token().secret().clone(),
                refresh_token_of(Ok(replay))
            ),
            pair,
            "an hour later the replay returns the SAME pair"
        );

        assert!(
            db.lookup_access_token(&pair.0).await.unwrap().is_some(),
            "the new access token is accepted"
        );
        let logs = siwx_oidc::test_support::LogCapture::start();
        assert_eq!(
            outcome(&refresh(&db, &config, &old, NOTHING).await),
            "invalid_grant",
            "after first use the replay is reuse, answered like an unknown token"
        );
        let output = logs.output();
        let events: Vec<&str> = output
            .lines()
            .filter(|l| l.contains(siwx_oidc::db::grant::REUSE_EVENT_MESSAGE))
            .collect();
        assert_eq!(events.len(), 1, "exactly one reuse event: {output}");
        let event = events[0];
        for field in [
            "security_event=\"refresh_token_reuse\"",
            "branch=\"previous_after_use\"",
            "grant_kind=oidc",
            "generation=1",
            "grant_revoked=false",
        ] {
            assert!(event.contains(field), "the event carries {field}: {event}");
        }
        assert!(
            event.contains(grant.grant_id.fingerprint()),
            "the event names the grant by its fingerprint: {event}"
        );
        for secret in [&old, &pair.0, &pair.1] {
            assert!(
                !output.contains(secret.as_str()),
                "no token in the logs: {output}"
            );
        }
        assert_eq!(
            outcome(&refresh(&db, &config, &pair.1, NOTHING).await),
            "ok",
            "phase A revokes nothing: the live chain keeps working"
        );
    }

    /// I5 phase B at `POST /token`, with `reuse_revokes_grant` on: a superseded
    /// refresh token gets exactly the answer an unknown token gets, the reuse
    /// event records that the grant was revoked, and the grant is gone, so the
    /// current holder's refresh token is refused too and the RP is sent one
    /// back-channel logout token.
    #[tokio::test]
    async fn with_reuse_enforcement_a_superseded_token_at_the_token_endpoint_ends_its_grant() {
        let Some(base) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let db = base.clone().with_reuse_enforcement(true);
        let config = Config::default();
        let client = seed_client(&db, Registration::Public).await;
        let first = seed_refresh_token(&db, &client).await;
        let grant = db.peek_refresh_grant(&first).await.unwrap().unwrap();
        let second = refresh_token_of(refresh(&db, &config, &first, NOTHING).await);
        let current = refresh_token_of(refresh(&db, &config, &second, NOTHING).await);

        let unknown = refresh(&db, &config, "mcr_not_a_token", NOTHING).await;
        let logs = siwx_oidc::test_support::LogCapture::start();
        let reused = refresh(&db, &config, &first, NOTHING).await;
        assert_eq!(outcome(&reused), "invalid_grant");
        assert_eq!(
            format!("{reused:?}"),
            format!("{unknown:?}"),
            "reuse is answered exactly like an unknown token"
        );
        let output = logs.output();
        let events: Vec<&str> = output
            .lines()
            .filter(|l| l.contains(siwx_oidc::db::grant::REUSE_EVENT_MESSAGE))
            .collect();
        assert_eq!(events.len(), 1, "exactly one reuse event: {output}");
        assert!(
            events[0].contains("grant_revoked=true"),
            "the event records the revocation: {}",
            events[0]
        );

        assert!(
            db.peek_refresh_grant(&current).await.unwrap().is_none(),
            "the grant is gone"
        );
        assert_eq!(
            outcome(&refresh(&db, &config, &current, NOTHING).await),
            "invalid_grant",
            "the current holder is refused at its next refresh"
        );
        let queued = db
            .pending_logout_entries()
            .await
            .unwrap()
            .into_iter()
            .filter(|(e, _)| e.grant == grant.grant_id.as_str())
            .count();
        assert_eq!(queued, 1, "one back-channel logout entry for the RP");
    }

    /// A grant records its client as confidential exactly when `POST /token`
    /// demands that client's secret: the one rule (`client_is_confidential`)
    /// behind both, so `POST /_matrix/client/v3/refresh`, which refuses a
    /// confidential client's grant, refuses exactly the grants it could not
    /// authenticate.
    #[tokio::test]
    async fn a_grant_records_its_client_as_confidential_exactly_when_token_demands_a_secret() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let strict = Config {
            require_secret: true,
            ..Config::default()
        };
        let lax = Config {
            require_secret: false,
            ..Config::default()
        };
        for (registration, config, label, confidential) in [
            (Registration::Public, &strict, "public", false),
            (Registration::Confidential, &lax, "confidential", true),
            (Registration::Unset, &strict, "unset, secret required", true),
            (Registration::Unset, &lax, "unset, secret optional", false),
        ] {
            let client = seed_client(&db, registration).await;
            let code = seed_code_with_scope(&db, &client, Some("openid offline_access")).await;
            let with_secret = Presented {
                client_id: Some(&client),
                form_secret: Some(SECRET),
                header_client_id: None,
                header_secret: None,
            };
            let rt = refresh_token_of(exchange(&db, config, &code, with_secret).await);
            let grant = db.peek_refresh_grant(&rt).await.unwrap().unwrap();
            assert_eq!(
                grant.confidential_client, confidential,
                "{label}: the flag the grant records"
            );
            let named_only = Presented {
                client_id: Some(&client),
                ..NOTHING
            };
            let demanded = outcome(&refresh(&db, config, &rt, named_only).await)
                == "invalid_client: Secret required.";
            assert_eq!(
                grant.confidential_client, demanded,
                "{label}: the recorded flag and the secret /token demands agree"
            );
        }
    }

    /// The two grants authenticate the client through the same helpers, so
    /// they cannot drift: every way a request can present itself gets the same
    /// answer from the code exchange and the refresh grant.
    #[tokio::test]
    async fn the_code_exchange_and_the_refresh_grant_authenticate_clients_identically() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let strict = Config {
            require_secret: true,
            ..Config::default()
        };
        let lax = Config {
            require_secret: false,
            ..Config::default()
        };
        let other = seed_client(&db, Registration::Confidential).await;

        for (registration, config, label) in [
            (Registration::Public, &strict, "public"),
            (Registration::Confidential, &strict, "confidential"),
            (Registration::Unset, &strict, "unset, secret required"),
            (Registration::Unset, &lax, "unset, secret optional"),
        ] {
            let client = seed_client(&db, registration).await;
            for (what, who) in [
                ("nothing", NOTHING),
                (
                    "its id",
                    Presented {
                        client_id: Some(&client),
                        ..NOTHING
                    },
                ),
                (
                    "its id and secret",
                    Presented {
                        client_id: Some(&client),
                        form_secret: Some(SECRET),
                        header_client_id: None,
                        header_secret: None,
                    },
                ),
                (
                    "its id and a wrong secret",
                    Presented {
                        client_id: Some(&client),
                        form_secret: Some("wrong"),
                        header_client_id: None,
                        header_secret: None,
                    },
                ),
                (
                    "a header secret",
                    Presented {
                        header_secret: Some(SECRET),
                        ..NOTHING
                    },
                ),
                (
                    "another client's id and secret",
                    Presented {
                        client_id: Some(&other),
                        form_secret: Some(SECRET),
                        header_client_id: None,
                        header_secret: None,
                    },
                ),
            ] {
                let code = seed_code(&db, &client).await;
                let rt = seed_refresh_token(&db, &client).await;
                let by_code = outcome(&exchange(&db, config, &code, who).await);
                let by_refresh = outcome(&refresh(&db, config, &rt, who).await);
                assert_eq!(
                    by_refresh, by_code,
                    "{label} client presenting {what}: the refresh grant answered \
                     `{by_refresh}`, the code exchange `{by_code}`"
                );
            }
        }
    }

    /// A code exchange that fails a check (the client it names, its secret,
    /// the PKCE verifier) changes nothing: the code stays for the client it was
    /// issued to, which then redeems it, once. Whoever learns a code without
    /// that client's secret and verifier can neither redeem it nor spend it.
    #[tokio::test]
    async fn a_refused_code_exchange_leaves_the_code_for_its_client() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config {
            require_secret: true,
            ..Config::default()
        };
        let client = seed_client(&db, Registration::Confidential).await;
        let other = seed_client(&db, Registration::Confidential).await;
        let genuine = Presented {
            client_id: Some(&client),
            form_secret: Some(SECRET),
            header_client_id: None,
            header_secret: None,
        };
        let code = seed_code(&db, &client).await;

        for (what, who, verifier, expected) in [
            (
                "a wrong verifier",
                genuine,
                Some("a-verifier-the-client-never-made"),
                "invalid_grant",
            ),
            ("no verifier", genuine, None, "invalid_grant"),
            (
                "a wrong secret",
                Presented {
                    form_secret: Some("wrong"),
                    ..genuine
                },
                Some(VERIFIER),
                "invalid_client: Bad secret.",
            ),
            (
                "no secret",
                Presented {
                    client_id: Some(&client),
                    ..NOTHING
                },
                Some(VERIFIER),
                "invalid_client: Secret required.",
            ),
            (
                "another client's id and secret",
                Presented {
                    client_id: Some(&other),
                    ..genuine
                },
                Some(VERIFIER),
                "invalid_grant",
            ),
        ] {
            let result = exchange_with_verifier(&db, &config, &code, who, verifier).await;
            assert_eq!(outcome(&result), expected, "{what}");
            assert!(
                db.peek_code(&code).await.unwrap().is_some(),
                "{what}: the refused request left the code in place"
            );
        }

        let redeemed = exchange(&db, &config, &code, genuine).await;
        assert_eq!(
            outcome(&redeemed),
            "ok",
            "its client redeems the code after every refusal"
        );
        assert!(
            db.peek_code(&code).await.unwrap().is_none(),
            "the redeemed code is gone"
        );
        assert_eq!(
            outcome(&exchange(&db, &config, &code, genuine).await),
            "invalid_grant",
            "the code is redeemed once"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedGrantCodePeekedFault,
            "rust:oidc",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    /// Every accepted use of a dynamic client restores its lifetime, and only the client
    /// the grant or the code belongs to is touched. The store tests pin that a static
    /// client never gets an expiry; these pin the call sites.
    mod client_lifetime {
        use super::*;

        /// The client's registration key, with one minute of lifetime left.
        async fn aged(db: &RedisClient, client_id: &str) -> String {
            let key = format!("clients/{client_id}");
            db.expire_raw(&key, 60).await.unwrap();
            key
        }

        async fn restored(db: &RedisClient, key: &str) -> bool {
            db.ttl_raw(key).await.unwrap() > 60
        }

        #[tokio::test]
        async fn an_accepted_refresh_extends_a_dynamic_client() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let client = seed_client(&db, Registration::Public).await;
            let rt = seed_refresh_token(&db, &client).await;
            let key = aged(&db, &client).await;

            refresh_token_of(refresh(&db, &Config::default(), &rt, NOTHING).await);

            assert!(
                restored(&db, &key).await,
                "a refreshed session's dynamic client gets its lifetime back"
            );
        }

        /// The touch follows an accepted refresh and names the grant's client: a refusal
        /// touches nobody, and neither does a request that names another client.
        #[tokio::test]
        async fn a_refused_refresh_extends_no_client() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let owner = seed_client(&db, Registration::Public).await;
            let other = seed_client(&db, Registration::Confidential).await;
            let rt = seed_refresh_token(&db, &owner).await;
            let owner_key = aged(&db, &owner).await;
            let other_key = aged(&db, &other).await;

            let refused = refresh(
                &db,
                &Config::default(),
                &rt,
                Presented {
                    client_id: Some(&other),
                    form_secret: Some(SECRET),
                    header_client_id: None,
                    header_secret: None,
                },
            )
            .await;

            assert_eq!(outcome(&refused), "invalid_grant");
            assert!(!restored(&db, &owner_key).await, "the grant's client");
            assert!(
                !restored(&db, &other_key).await,
                "the client the request named"
            );
        }

        /// A registration-management update must not give a static client an expiry. A
        /// static client is a client key with no TTL, and the update rewrites the entry in
        /// place.
        #[tokio::test]
        async fn updating_a_static_client_leaves_it_without_an_expiry() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let metadata_for = |redirect: &str| {
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new(redirect.into()).unwrap()],
                    LogoutClientMetadata::default(),
                )
            };
            let client_id = unique("update-static-");
            let key = format!("clients/{client_id}");
            let entry = ClientEntry::new(
                SECRET,
                metadata_for("https://example.com/cb"),
                Some("registration-token"),
            );
            db.set_raw(&key, &serde_json::to_string(&entry).unwrap())
                .await
                .unwrap();
            assert_eq!(
                db.ttl_raw(&key).await.unwrap(),
                -1,
                "precondition: a static client has no expiry"
            );

            client_update(
                client_id.clone(),
                metadata_for("https://updated.example.org/cb"),
                Some(
                    headers::Authorization::bearer("registration-token")
                        .unwrap()
                        .0,
                ),
                &db,
                &RegistrationPolicy::default(),
            )
            .await
            .expect("the update is accepted");

            assert_eq!(
                db.ttl_raw(&key).await.unwrap(),
                -1,
                "an update must not give a static client an expiry"
            );
            let stored = db.get_client(client_id).await.unwrap().unwrap();
            assert_eq!(
                stored.metadata.redirect_uris()[0].as_str(),
                "https://updated.example.org/cb",
                "the update itself is stored"
            );
            db.del_raw(&key).await.ok();
        }

        #[tokio::test]
        async fn a_code_exchange_extends_a_dynamic_client() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let client = seed_client(&db, Registration::Public).await;
            let code = seed_code(&db, &client).await;
            let key = aged(&db, &client).await;

            let exchanged = exchange(&db, &Config::default(), &code, NOTHING).await;

            assert_eq!(outcome(&exchanged), "ok");
            assert!(
                restored(&db, &key).await,
                "a client whose code was exchanged gets its lifetime back"
            );
        }

        #[tokio::test]
        async fn a_device_code_exchange_extends_a_dynamic_client() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let client = seed_client(&db, Registration::Public).await;
            let device_code = unique("dvc_");
            db.set_device_code(
                &device_code,
                &DeviceCodeEntry {
                    user_code_digest: siwx_oidc::db::tokens::digest(&unique("UC-")),
                    legacy_user_code: None,
                    client_id: client.clone(),
                    scope: "openid".to_string(),
                    status: DeviceCodeStatus::Approved,
                    did: Some("did:key:zDnBINDING".to_string()),
                    device_id: None,
                    last_poll: None,
                    created_at: Utc::now().timestamp(),
                    auth_ms: None,
                    expected_mxid: None,
                },
                DEVICE_CODE_LIFETIME,
            )
            .await
            .unwrap();
            let key = aged(&db, &client).await;
            let config = Config {
                mas_shared_secret: Some("not-a-secret-test-fixture".to_string()),
                ..Config::default()
            };

            let exchanged = token(
                TokenForm {
                    code: None,
                    client_id: Some(client.clone()),
                    client_secret: None,
                    grant_type: CoreGrantType::DeviceCode,
                    code_verifier: None,
                    refresh_token: None,
                    device_code: Some(device_code),
                    resource: None,
                },
                ClientCredentials::default(),
                &EcdsaSigningKey::generate(),
                &config,
                &db,
                None,
            )
            .await;

            assert_eq!(outcome(&exchanged), "ok");
            assert!(
                restored(&db, &key).await,
                "a client whose device code was exchanged gets its lifetime back"
            );
        }

        /// `authorize` is the one touch that names the client the request carries, because
        /// the request has no grant yet. It follows every check the request must pass: a
        /// refused request extends no client, an accepted one extends the client it names.
        #[tokio::test]
        async fn an_authorization_request_extends_the_client_it_names_only_once_accepted() {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let client = seed_client(&db, Registration::Public).await;
            let key = aged(&db, &client).await;
            let request = |redirect_uri: &str, challenge: Option<&str>| AuthorizeParams {
                client_id: client.clone(),
                redirect_uri: RedirectUrl::new(redirect_uri.into()).unwrap(),
                scope: Scope::new("openid".to_string()),
                response_type: Some(CoreResponseType::Code),
                state: Some("state".into()),
                nonce: None,
                prompt: None,
                request_uri: None,
                request: None,
                code_challenge: challenge.map(Into::into),
                code_challenge_method: Some("S256".into()),
                response_mode: None,
                resource: None,
            };

            let unregistered = request("https://other.example.org/cb", Some(CHALLENGE));
            assert!(authorize(unregistered, &db).await.is_err());
            assert!(!restored(&db, &key).await, "an unregistered redirect URI");

            let no_challenge = request("https://example.com/cb", None);
            assert!(authorize(no_challenge, &db).await.is_err());
            assert!(
                !restored(&db, &key).await,
                "a request without a PKCE challenge"
            );

            let accepted = request("https://example.com/cb", Some(CHALLENGE));
            authorize(accepted, &db).await.unwrap();
            assert!(
                restored(&db, &key).await,
                "an accepted request extends the client it names"
            );
        }
    }
}

#[cfg(test)]
mod scope_grant_tests {
    //! What the code exchange issues for the scope that was requested.
    //!
    //! Generic mode (no MAS shared secret) grants only what was asked for and
    //! allowed, and issues a refresh token only for `offline_access` to a client
    //! whose registration allows the refresh grant (I10). Matrix mode is
    //! unchanged: the Matrix scope for the device and a refresh token, whatever
    //! was requested. Needs Redis.
    use super::client_binding_tests::{
        seed_client_with, seed_code_with_scope, unique, Registration, VERIFIER,
    };
    use super::*;
    use crate::config::Config;
    use openidconnect::OAuth2TokenResponse;

    fn generic() -> Config {
        Config::default()
    }

    fn matrix() -> Config {
        Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            ..Config::default()
        }
    }

    fn may_refresh() -> Option<Vec<CoreGrantType>> {
        Some(vec![
            CoreGrantType::AuthorizationCode,
            CoreGrantType::RefreshToken,
        ])
    }

    fn code_grant_only() -> Option<Vec<CoreGrantType>> {
        Some(vec![CoreGrantType::AuthorizationCode])
    }

    /// Redeem a code for a public client that sends no secret.
    async fn exchange(
        db: &RedisClient,
        config: &Config,
        client_id: &str,
        code: &str,
    ) -> SiwxTokenResponse {
        token(
            TokenForm {
                code: Some(code.to_string()),
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: Some(VERIFIER.to_string()),
                refresh_token: None,
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            config,
            db,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("the exchange must succeed: {e:?}"))
    }

    /// A public client, a code that asked for `scope`, and the exchange.
    async fn issue(
        db: &RedisClient,
        config: &Config,
        grants: Option<Vec<CoreGrantType>>,
        scope: Option<&str>,
    ) -> SiwxTokenResponse {
        let client = seed_client_with(db, Registration::Public, grants).await;
        let code = seed_code_with_scope(db, &client, scope).await;
        exchange(db, config, &client, &code).await
    }

    fn scope_of(response: &SiwxTokenResponse) -> Option<String> {
        response.scopes().map(|scopes| {
            scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
    }

    async fn recorded_scope(db: &RedisClient, response: &SiwxTokenResponse) -> String {
        db.check_access_token(response.access_token().secret())
            .await
            .unwrap()
            .expect("the access token is stored")
            .scope
    }

    /// Without `offline_access` there is no refresh token: a client that did
    /// not ask for one does not hold a credential that outlives its session.
    #[tokio::test]
    async fn generic_mode_issues_a_refresh_token_only_for_offline_access() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };

        let without = issue(&db, &generic(), may_refresh(), Some("openid profile")).await;
        assert!(
            without.refresh_token().is_none(),
            "no offline_access, no refresh token"
        );
        assert_eq!(recorded_scope(&db, &without).await, "openid profile");
        assert_eq!(
            scope_of(&without),
            None,
            "the granted scope equals the requested one, so the response omits it"
        );

        let with = issue(
            &db,
            &generic(),
            may_refresh(),
            Some("openid profile offline_access"),
        )
        .await;
        assert!(with.refresh_token().is_some(), "offline_access asked for");
        assert_eq!(
            recorded_scope(&db, &with).await,
            "openid profile offline_access"
        );
        assert_eq!(scope_of(&with), None, "granted as requested");
    }

    /// `offline_access` also needs the client's registration to allow the
    /// refresh grant. The scope that is not granted is not in the issued scope,
    /// and the response says what was granted because it differs.
    #[tokio::test]
    async fn generic_mode_grants_offline_access_only_to_a_client_that_may_refresh() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };

        let refused = issue(
            &db,
            &generic(),
            code_grant_only(),
            Some("openid offline_access"),
        )
        .await;
        assert!(
            refused.refresh_token().is_none(),
            "the registration lists no refresh_token grant"
        );
        assert_eq!(recorded_scope(&db, &refused).await, "openid");
        assert_eq!(
            scope_of(&refused).as_deref(),
            Some("openid"),
            "the response names the granted scope, which differs from the request"
        );

        // Provisional: a registration that names no grant types is not a
        // restriction. A client that never listed any would otherwise lose
        // refresh tokens it was entitled to under the registration it made.
        let unspecified = issue(&db, &generic(), None, Some("openid offline_access")).await;
        assert!(unspecified.refresh_token().is_some());
        assert_eq!(
            recorded_scope(&db, &unspecified).await,
            "openid offline_access"
        );
    }

    /// The issued scope reflects the request intersected with what generic mode
    /// supports; Matrix scopes mean nothing there and are not granted.
    #[tokio::test]
    async fn generic_mode_issues_the_scope_that_was_requested_and_supported() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };

        let openid_only = issue(&db, &generic(), may_refresh(), Some("openid")).await;
        assert_eq!(recorded_scope(&db, &openid_only).await, "openid");

        let mixed = issue(
            &db,
            &generic(),
            may_refresh(),
            Some("openid email urn:matrix:client:api:* profile"),
        )
        .await;
        assert_eq!(
            recorded_scope(&db, &mixed).await,
            "openid profile",
            "supported scopes only, in a fixed order"
        );
        assert_eq!(
            scope_of(&mixed).as_deref(),
            Some("openid profile"),
            "the granted scope differs from the request, so the response says so"
        );

        // Nothing supported was asked for: the exchange still issues an ID
        // token, so `openid` is what is granted (provisional).
        let matrix_only = issue(
            &db,
            &generic(),
            may_refresh(),
            Some("urn:matrix:client:api:*"),
        )
        .await;
        assert_eq!(recorded_scope(&db, &matrix_only).await, "openid");
    }

    /// A code written before the scope travelled with it (an earlier build, for
    /// the 300 s a code lives) is exchanged as it was then: `openid profile`
    /// and a refresh token.
    #[tokio::test]
    async fn generic_mode_exchanges_a_code_with_no_recorded_scope_as_before() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let legacy = issue(&db, &generic(), may_refresh(), None).await;
        assert!(legacy.refresh_token().is_some());
        assert_eq!(recorded_scope(&db, &legacy).await, "openid profile");
        assert_eq!(scope_of(&legacy), None);
    }

    /// Matrix mode is unchanged: whatever the request asked for, the code grant
    /// records the Matrix scope for the device and issues a refresh token, and
    /// the response carries no `scope`.
    /// The claims of a response's ID token, decoded without verification.
    pub(super) fn id_token_claims(response: &SiwxTokenResponse) -> serde_json::Value {
        let jws = response
            .extra_fields()
            .id_token()
            .expect("the code exchange returns an ID token")
            .to_string();
        let payload = jws.split('.').nth(1).expect("a compact JWS");
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }

    /// One raw `GET` on the test Redis.
    pub(super) async fn raw_get(key: &str) -> Option<String> {
        let url = siwx_oidc::test_support::redis_url();
        let mut conn = siwx_oidc::test_support::raw_connection(&url).await.unwrap();
        bb8_redis::redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap()
    }

    /// The grant id an access token belongs to, read from the store.
    async fn grant_of_access_token(access: &str) -> Option<String> {
        let url = siwx_oidc::test_support::redis_url();
        let mut conn = siwx_oidc::test_support::raw_connection(&url).await.unwrap();
        let key = format!(
            "{}/{}",
            siwx_oidc::db::grant::KV_ACCESS_TOKEN_PREFIX,
            siwx_oidc::db::tokens::digest(access)
        );
        bb8_redis::redis::cmd("HGET")
            .arg(key)
            .arg("grant")
            .query_async(&mut conn)
            .await
            .unwrap()
    }

    /// Every ID token carries the `sid` of the grant the exchange created (I8),
    /// in both modes, and two exchanges get two different sids.
    #[tokio::test]
    async fn every_id_token_carries_the_sid_of_its_grant() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let mut sids = Vec::new();
        for config in [generic(), generic(), matrix()] {
            let response = issue(&db, &config, may_refresh(), Some("openid offline_access")).await;
            let claims = id_token_claims(&response);
            let sid = claims["sid"]
                .as_str()
                .unwrap_or_else(|| panic!("the ID token carries a sid: {claims}"))
                .to_string();
            let grant = grant_of_access_token(response.access_token().secret())
                .await
                .expect("the access token names its grant");
            assert_eq!(
                raw_get(&format!(
                    "{}/{sid}",
                    siwx_oidc::db::grant::KV_GRANT_SID_IDX_PREFIX
                ))
                .await
                .as_deref(),
                Some(grant.as_str()),
                "the sid names the grant of this exchange"
            );
            assert!(!sids.contains(&sid), "each grant has its own sid");
            sids.push(sid);
        }
    }

    #[tokio::test]
    async fn matrix_mode_issues_the_matrix_scope_and_a_refresh_token_whatever_was_requested() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for requested in [
            None,
            Some("openid"),
            Some("openid profile"),
            Some("openid offline_access"),
            Some("urn:matrix:client:api:*"),
        ] {
            let client = seed_client_with(&db, Registration::Public, code_grant_only()).await;
            let code = seed_code_with_scope(&db, &client, requested).await;
            // Give the code a device, as provisioning does.
            let mut entry = db.try_consume_code(code).await.unwrap().unwrap();
            entry.device_id = Some("SIWX_ABCD1234".to_string());
            let code = unique("code-");
            db.set_code(code.clone(), entry).await.unwrap();

            let response = exchange(&db, &matrix(), &client, &code).await;
            assert!(
                response.refresh_token().is_some(),
                "Matrix mode issues a refresh token (requested {requested:?})"
            );
            assert_eq!(
                recorded_scope(&db, &response).await,
                "openid urn:matrix:client:api:* urn:matrix:client:device:SIWX_ABCD1234",
                "requested {requested:?}"
            );
            assert_eq!(
                scope_of(&response),
                None,
                "Matrix mode never put a scope in the token response (requested {requested:?})"
            );
            assert!(
                response.access_token().secret().starts_with("mat_")
                    && response
                        .refresh_token()
                        .unwrap()
                        .secret()
                        .starts_with("mcr_"),
                "Matrix token prefixes are unchanged"
            );
        }
    }

    fn registration(grants: Option<Vec<CoreGrantType>>) -> ClientEntry {
        let mut metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://example.com/cb".into()).unwrap()],
            LogoutClientMetadata::default(),
        );
        if let Some(grants) = grants {
            metadata = metadata.set_grant_types(Some(grants));
        }
        ClientEntry::new("secret", metadata, None)
    }

    /// The pure decision, without Redis: ordering and duplicates do not matter,
    /// the response names the scope only when it differs from the request.
    #[test]
    fn the_generic_grant_follows_the_request_and_the_registration() {
        let grant =
            |requested: Option<&str>, grants| generic_grant(requested, &registration(grants));
        let expect = |scope: &str, refresh_token: bool, report_scope: bool| GenericGrant {
            scope: scope.to_string(),
            refresh_token,
            report_scope,
        };

        assert_eq!(
            grant(Some("profile  openid openid"), None),
            expect("openid profile", false, false),
            "order, spacing and repeats of the request are immaterial"
        );
        assert_eq!(
            grant(Some("offline_access openid"), may_refresh()),
            expect("openid offline_access", true, false)
        );
        assert_eq!(
            grant(Some("openid offline_access"), code_grant_only()),
            expect("openid", false, true),
            "offline_access needs the refresh grant in the registration"
        );
        assert_eq!(
            grant(Some("openid email"), None),
            expect("openid", false, true),
            "a scope generic mode does not know is not granted"
        );
        assert_eq!(
            grant(Some(""), None),
            expect("openid", false, true),
            "nothing requested: openid, because an ID token is issued"
        );
        assert_eq!(
            grant(None, code_grant_only()),
            expect("openid profile", true, false),
            "a code with no recorded scope is exchanged as it was before the scope travelled"
        );
    }

    /// Discovery says `offline_access` is a scope this provider honours.
    #[test]
    fn discovery_advertises_offline_access() {
        let value = provider_metadata_value(&Config::default(), false).unwrap();
        let scopes: Vec<&str> = value["scopes_supported"]
            .as_array()
            .expect("scopes_supported is an array")
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert!(scopes.contains(&"offline_access"), "{scopes:?}");
        for kept in ["openid", "profile", "urn:matrix:client:api:*"] {
            assert!(scopes.contains(&kept), "{kept} is still advertised");
        }
    }
}

#[cfg(test)]
mod end_session_tests {
    //! RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): the
    //! `id_token_hint` check, the exact `post_logout_redirect_uri` match, the
    //! registration metadata and discovery. Redis-backed tests skip without it.
    use super::client_binding_tests::{unique, VERIFIER};
    use super::scope_grant_tests::id_token_claims;
    use super::*;
    use crate::config::Config;
    use openidconnect::{OAuth2TokenResponse, PostLogoutRedirectUrl, PrivateSigningKey};

    fn issuer() -> IssuerUrl {
        IssuerUrl::from_url(Config::default().base_url)
    }

    /// An ID token for `client_id` and `did` carrying `sid`, signed by `key`,
    /// issued `age` seconds ago and valid for `ttl` seconds from then.
    fn id_token(
        key: &EcdsaSigningKey,
        client_id: &str,
        did: &str,
        sid: Option<&str>,
        age: i64,
        ttl: i64,
    ) -> String {
        let iat = Utc::now() - Duration::seconds(age);
        let claims = SiwxIdTokenClaims::new(
            issuer(),
            vec![Audience::new(client_id.to_string())],
            iat + Duration::seconds(ttl),
            iat,
            StandardClaims::new(SubjectIdentifier::new(did.to_string())),
            SidClaims {
                sid: sid.map(str::to_string),
                guest: None,
            },
        );
        SiwxIdToken::new(
            claims,
            key,
            CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            None,
            None,
        )
        .unwrap()
        .to_string()
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn an_id_token_hint_verifies_with_the_live_or_a_retired_key_expired_or_not() {
        let live = EcdsaSigningKey::generate();
        let fresh = id_token(&live, "rp", "did:key:zDnLive", Some("SID1"), 0, 300);
        let expired = id_token(&live, "rp", "did:key:zDnLive", Some("SID1"), 7200, 300);
        for hint in [&fresh, &expired] {
            assert_eq!(
                verify_id_token_hint(hint, &live, &[], &issuer()),
                Ok(HintClaims {
                    sub: "did:key:zDnLive".into(),
                    aud: vec!["rp".into()],
                    sid: Some("SID1".into()),
                })
            );
        }
        let old = EcdsaSigningKey::generate();
        let by_old = id_token(&old, "rp", "did:key:zDnOld", None, 0, 300);
        assert_eq!(
            verify_id_token_hint(&by_old, &live, &[old.as_verification_key()], &issuer())
                .map(|c| c.sid),
            Ok(None),
            "a retired key still verifies; a hint without a sid names nothing"
        );
        assert_eq!(
            verify_id_token_hint(&by_old, &live, &[], &issuer()),
            Err(HintError::UnknownKid)
        );
    }

    #[test]
    fn a_tampered_foreign_unsigned_or_misissued_hint_is_refused() {
        let live = EcdsaSigningKey::generate();
        let hint = id_token(&live, "rp", "did:key:zDnLive", Some("SID1"), 0, 300);
        let parts: Vec<&str> = hint.split('.').collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        claims["sid"] = serde_json::json!("SID2");
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            b64(claims.to_string().as_bytes()),
            parts[2]
        );
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let foreign_key = EcdsaSigningKey::generate();
        let input = format!("{}.{}", parts[0], parts[1]);
        let foreign = format!("{input}.{}", b64(&foreign_key.sign_es256(input.as_bytes())));
        let with_alg = |alg: &str| {
            let mut h = header.clone();
            h["alg"] = serde_json::json!(alg);
            format!(
                "{}.{}.{}",
                b64(h.to_string().as_bytes()),
                parts[1],
                parts[2]
            )
        };
        let mut no_kid = header.clone();
        no_kid.as_object_mut().unwrap().remove("kid");
        let no_kid = format!(
            "{}.{}.{}",
            b64(no_kid.to_string().as_bytes()),
            parts[1],
            parts[2]
        );
        let other_issuer = IssuerUrl::new("https://other.example.org/".into()).unwrap();
        for (what, hint, issuer, expected) in [
            (
                "a tampered payload",
                tampered,
                issuer(),
                HintError::Signature,
            ),
            (
                "another key under our kid",
                foreign,
                issuer(),
                HintError::Signature,
            ),
            ("alg none", with_alg("none"), issuer(), HintError::Algorithm),
            (
                "alg HS256",
                with_alg("HS256"),
                issuer(),
                HintError::Algorithm,
            ),
            ("no kid", no_kid, issuer(), HintError::UnknownKid),
            (
                "another issuer",
                hint.clone(),
                other_issuer,
                HintError::Issuer,
            ),
            (
                "four parts",
                format!("{hint}.x"),
                issuer(),
                HintError::Malformed,
            ),
            (
                "garbage",
                "garbage".to_string(),
                issuer(),
                HintError::Malformed,
            ),
        ] {
            assert_eq!(
                verify_id_token_hint(&hint, &live, &[], &issuer),
                Err(expected),
                "{what}"
            );
        }
    }

    fn client_metadata(post_logout: &[&str]) -> SiwxClientMetadata {
        SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://rp.example.org/cb".into()).unwrap()],
            LogoutClientMetadata {
                post_logout_redirect_uris: Some(
                    post_logout
                        .iter()
                        .map(|u| PostLogoutRedirectUrl::new(u.to_string()).unwrap())
                        .collect(),
                ),
                ..Default::default()
            },
        )
        .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None))
        .set_grant_types(Some(vec![
            CoreGrantType::AuthorizationCode,
            CoreGrantType::RefreshToken,
        ]))
    }

    #[test]
    fn post_logout_redirect_uri_matching_is_exact() {
        let client = ClientEntry::new(
            "s",
            client_metadata(&["https://rp.example.org/bye?x=1"]),
            None,
        );
        let is = |u: &str| post_logout_redirect_uri_is_registered(&client, &Url::parse(u).unwrap());
        assert!(is("https://rp.example.org/bye?x=1"));
        for other in [
            "https://rp.example.org/bye",
            "https://rp.example.org/bye?x=1&y=2",
            "https://rp.example.org/bye?x=2",
            "https://rp.example.org/bye/?x=1",
            "http://rp.example.org/bye?x=1",
            "https://rp.example.org.evil.example/bye?x=1",
        ] {
            assert!(!is(other), "{other}");
        }
        let none = ClientEntry::new("s", client_metadata(&[]), None);
        assert!(!post_logout_redirect_uri_is_registered(
            &none,
            &Url::parse("https://rp.example.org/bye?x=1").unwrap()
        ));
    }

    #[test]
    fn discovery_advertises_the_end_session_endpoint() {
        for config in [
            Config::default(),
            Config {
                mas_shared_secret: Some("s".into()),
                ..Config::default()
            },
        ] {
            let value = provider_metadata_value(&config, false).unwrap();
            assert_eq!(
                value["end_session_endpoint"],
                "http://127.0.0.1:8000/end_session"
            );
        }
    }

    #[tokio::test]
    async fn registration_stores_and_echoes_post_logout_redirect_uris_and_refuses_a_fragment() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = Config::default().base_url;
        let response = register(
            client_metadata(&["https://rp.example.org/bye"]),
            base.clone(),
            &db,
            &RegistrationPolicy::default(),
        )
        .await
        .expect("registration succeeds");
        let echoed = serde_json::to_value(&response).unwrap();
        assert_eq!(
            echoed["post_logout_redirect_uris"],
            serde_json::json!(["https://rp.example.org/bye"])
        );
        let stored = db
            .get_client(response.client_id().to_string())
            .await
            .unwrap()
            .expect("stored");
        assert!(post_logout_redirect_uri_is_registered(
            &stored,
            &Url::parse("https://rp.example.org/bye").unwrap()
        ));
        let refused = register(
            client_metadata(&["https://rp.example.org/bye#f"]),
            base,
            &db,
            &RegistrationPolicy::default(),
        )
        .await;
        match refused {
            Err(CustomError::BadRequestRegister(e)) => assert_eq!(
                serde_json::to_value(&e).unwrap()["error"],
                "invalid_client_metadata"
            ),
            other => panic!("a fragment must be refused, got {other:?}"),
        }
    }

    /// `/register` is the only client-creation path a caller without credentials can reach,
    /// so no member of the request may select the generic class or grant scopes.
    #[tokio::test]
    async fn a_dynamically_registered_client_is_always_matrix_class() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let payload: SiwxClientMetadata = serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://app.example.org/callback"],
            "class": "generic",
            "allowed_scopes": ["openid", "io.inblock.mail"],
            "always_granted_scopes": ["io.inblock.mail"],
        }))
        .unwrap();
        let response = register(
            payload,
            Config::default().base_url,
            &db,
            &RegistrationPolicy::default(),
        )
        .await
        .unwrap();
        let id = response.client_id().to_string();
        let entry = db
            .get_client(id.clone())
            .await
            .unwrap()
            .expect("registered");
        db.delete_client(id).await.ok();
        assert_eq!(
            entry.class,
            ClientClass::Matrix,
            "/register can never create a generic client"
        );
        assert_eq!(entry.allowed_scopes, None);
        assert!(entry.always_granted_scopes.is_empty());
    }

    /// End-to-end in process, generic mode: an `oidc` grant from a real code
    /// exchange is ended by its ID token, and the RP is sent back to its exact
    /// registered URI with `state`; an expired hint naming another grant ends
    /// that one; nothing else ends.
    #[tokio::test]
    async fn end_session_ends_the_named_oidc_grant_and_redirects_with_state() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let key = EcdsaSigningKey::generate();
        let client_id = unique("endsess-");
        db.set_client(
            client_id.clone(),
            ClientEntry::new("s", client_metadata(&["https://rp.example.org/bye"]), None),
        )
        .await
        .unwrap();
        let code = super::client_binding_tests::seed_code_with_scope(
            &db,
            &client_id,
            Some("openid offline_access"),
        )
        .await;
        let response = token(
            TokenForm {
                code: Some(code),
                client_id: Some(client_id.clone()),
                client_secret: None,
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: Some(VERIFIER.to_string()),
                refresh_token: None,
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &key,
            &config,
            &db,
            None,
        )
        .await
        .expect("the exchange succeeds");
        let hint = response.extra_fields().id_token().unwrap().to_string();
        let did = id_token_claims(&response)["sub"]
            .as_str()
            .unwrap()
            .to_string();
        let access = response.access_token().secret().clone();
        let refresh = response
            .refresh_token()
            .expect("offline_access")
            .secret()
            .clone();

        // A second grant of the same client and user, named by an expired hint.
        let other = db
            .issue_grant(&NewGrant {
                kind: GrantKind::Oidc,
                username: unique("lp"),
                did: did.clone(),
                client_id: client_id.clone(),
                confidential_client: false,
                device_id: String::new(),
                scope: "openid".into(),
                name: did.clone(),
                auth_ms: None,
                access_ttl: ACCESS_TOKEN_TTL,
                refresh_inactivity_secs: None,
                absolute_deadline: None,
                resource: None,
            })
            .await
            .unwrap();
        let expired = id_token(&key, &client_id, &did, other.sid.as_deref(), 7200, 300);

        let params = |hint: &str, uri: Option<&str>| EndSessionParams {
            id_token_hint: Some(hint.to_string()),
            client_id: None,
            post_logout_redirect_uri: uri.map(str::to_string),
            state: Some("s 1&2".into()),
        };
        let refused = end_session(
            params(&hint, Some("https://rp.example.org/bye/")),
            &key,
            &[],
            &config,
            &db,
        )
        .await;
        assert!(
            matches!(refused, Err(CustomError::BadRequest(_))),
            "{refused:?}"
        );
        assert!(
            db.check_access_token(&access).await.unwrap().is_some(),
            "a refused request ends nothing"
        );

        let outcome = end_session(
            params(&hint, Some("https://rp.example.org/bye")),
            &key,
            &[],
            &config,
            &db,
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            EndSessionOutcome::Redirect(
                Url::parse("https://rp.example.org/bye?state=s+1%262").unwrap()
            )
        );
        assert!(
            db.check_access_token(&access).await.unwrap().is_none(),
            "the access token is inactive"
        );
        assert!(
            matches!(
                db.peek_refresh_token(&refresh).await.unwrap(),
                RefreshPeek::Unknown
            ),
            "the refresh token names nothing"
        );
        assert!(
            db.check_access_token(&other.access_token)
                .await
                .unwrap()
                .is_some(),
            "only the named grant ended"
        );

        let outcome = end_session(params(&expired, None), &key, &[], &config, &db)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            EndSessionOutcome::SignedOut { ended: true },
            "an expired hint still names its grant"
        );
        assert!(db
            .check_access_token(&other.access_token)
            .await
            .unwrap()
            .is_none());
        let again = end_session(params(&expired, None), &key, &[], &config, &db)
            .await
            .unwrap();
        assert_eq!(again, EndSessionOutcome::SignedOut { ended: false });
    }

    /// A store fault on the way is a retryable 503, never an answer about the
    /// request: a fault while ending the grant the hint's `sid` names is not
    /// "nothing to end" (200), and a fault while reading the client for its
    /// `post_logout_redirect_uri` is not "not registered" (400). Each fault is a
    /// value of the wrong type at the key the step reads.
    #[tokio::test]
    async fn a_store_fault_while_ending_the_grant_or_reading_the_client_is_a_503() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let config = Config::default();
        let key = EcdsaSigningKey::generate();
        let did = "did:key:zDnEndSessionFault";
        let params = |hint: String, uri: Option<&str>| EndSessionParams {
            id_token_hint: Some(hint),
            client_id: None,
            post_logout_redirect_uri: uri.map(str::to_string),
            state: None,
        };

        // Ending the grant: the sid index is not a string.
        let client_id = unique("endsess-fault-grant-");
        let sid = unique("SIDFAULT");
        let sid_idx = format!("{}/{sid}", siwx_oidc::db::grant::KV_GRANT_SID_IDX_PREFIX);
        db.sadd_raw(&sid_idx, "x").await.unwrap();
        let hint = id_token(&key, &client_id, did, Some(&sid), 0, 300);
        let outcome = end_session(params(hint, None), &key, &[], &config, &db).await;
        db.del_raw(&sid_idx).await.ok();
        assert!(
            matches!(outcome, Err(CustomError::ServiceUnavailable(_))),
            "a fault ending the grant is a 503, got {outcome:?}"
        );

        // Reading the client: its registration is not a string.
        let client_id = unique("endsess-fault-client-");
        let client_key = format!("clients/{client_id}");
        db.sadd_raw(&client_key, "x").await.unwrap();
        let hint = id_token(&key, &client_id, did, Some(&unique("SID")), 0, 300);
        let outcome = end_session(
            params(hint, Some("https://rp.example.org/bye")),
            &key,
            &[],
            &config,
            &db,
        )
        .await;
        db.del_raw(&client_key).await.ok();
        assert!(
            matches!(outcome, Err(CustomError::ServiceUnavailable(_))),
            "a fault reading the client is a 503, got {outcome:?}"
        );
    }
}

#[cfg(test)]
mod backchannel_registration_tests {
    //! OpenID Connect Back-Channel Logout 1.0: the registration metadata, the
    //! SSRF guard at registration, the D4 switch and discovery.
    use super::*;
    use crate::config::Config;

    fn payload(extra: serde_json::Value) -> SiwxClientMetadata {
        let mut doc = serde_json::json!({ "redirect_uris": ["https://rp.example.org/cb"] });
        for (k, v) in extra.as_object().unwrap() {
            doc[k] = v.clone();
        }
        serde_json::from_value(doc).unwrap()
    }

    fn refused_as_metadata(result: Result<impl std::fmt::Debug, CustomError>, what: &str) {
        match result {
            Err(CustomError::BadRequestRegister(e)) => assert_eq!(
                serde_json::to_value(&e).unwrap()["error"],
                "invalid_client_metadata",
                "{what}"
            ),
            other => panic!("{what} must be refused as invalid_client_metadata, got {other:?}"),
        }
    }

    /// AUDIT PR83 F6: under `signing_backend = socket` a client asks for no
    /// signed userinfo or for ES256; any other algorithm would make every
    /// userinfo response of that client a signer refusal. Registration and the
    /// client update refuse it; the other backends accept it as before.
    #[tokio::test]
    async fn socket_mode_refuses_a_userinfo_alg_other_than_es256_at_registration() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let socket = Config {
            signing_backend: Some(crate::config::SigningBackendKind::Socket),
            signer_socket: Some("/run/signer/signer.sock".into()),
            ..Config::default()
        };
        let policy = RegistrationPolicy::from_config(&socket);
        assert!(policy.es256_userinfo_only);
        assert!(!RegistrationPolicy::from_config(&Config::default()).es256_userinfo_only);
        let base = Config::default().base_url;
        let rs256 = || payload(serde_json::json!({ "userinfo_signed_response_alg": "RS256" }));
        refused_as_metadata(
            register(rs256(), base.clone(), &db, &policy).await,
            "RS256 under the socket backend",
        );
        let accepted = register(
            payload(serde_json::json!({ "userinfo_signed_response_alg": "ES256" })),
            base.clone(),
            &db,
            &policy,
        )
        .await
        .expect("ES256 is what the signer signs");
        register(payload(serde_json::json!({})), base.clone(), &db, &policy)
            .await
            .expect("no signed userinfo at all");
        let client_id = accepted.client_id().to_string();
        let token = accepted
            .registration_access_token()
            .unwrap()
            .secret()
            .clone();
        refused_as_metadata(
            client_update(
                client_id.clone(),
                rs256(),
                Some(headers::Authorization::bearer(&token).unwrap().0),
                &db,
                &policy,
            )
            .await,
            "RS256 in a client update",
        );
        register(rs256(), base, &db, &RegistrationPolicy::default())
            .await
            .expect("the in-process backends accept what they accepted before");
        db.delete_client(client_id).await.ok();
    }

    #[tokio::test]
    async fn registration_stores_backchannel_logout_metadata_and_refuses_an_unsafe_uri() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = Config::default().base_url;
        let open = RegistrationPolicy::default();
        let response = register(
            payload(serde_json::json!({
                "backchannel_logout_uri": "https://192.0.2.10/bcl?rp=1",
                "backchannel_logout_session_required": true,
            })),
            base.clone(),
            &db,
            &open,
        )
        .await
        .expect("a public https URI is accepted");
        let echoed = serde_json::to_value(&response).unwrap();
        assert_eq!(
            echoed["backchannel_logout_uri"],
            "https://192.0.2.10/bcl?rp=1"
        );
        assert_eq!(echoed["backchannel_logout_session_required"], true);
        let stored = db
            .get_client(response.client_id().to_string())
            .await
            .unwrap()
            .expect("stored");
        let extra = stored.metadata.additional_metadata();
        assert_eq!(
            extra.backchannel_logout_uri.as_ref().map(Url::as_str),
            Some("https://192.0.2.10/bcl?rp=1")
        );
        assert_eq!(extra.backchannel_logout_session_required, Some(true));

        for uri in [
            "http://192.0.2.10/bcl",
            "https://192.0.2.10/bcl#f",
            "https://127.0.0.1/bcl",
            "https://[::1]/bcl",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/bcl",
            "https://[fd00::1]/bcl",
            "https://100.64.0.1/bcl",
            "https://localhost/bcl",
        ] {
            let result = register(
                payload(serde_json::json!({ "backchannel_logout_uri": uri })),
                base.clone(),
                &db,
                &open,
            )
            .await;
            refused_as_metadata(result, uri);
        }

        let listed = RegistrationPolicy {
            guard: crate::backchannel::UriGuard::new(&["localhost".to_string()]),
            ..RegistrationPolicy::default()
        };
        register(
            payload(serde_json::json!({ "backchannel_logout_uri": "http://localhost:9/bcl" })),
            base.clone(),
            &db,
            &listed,
        )
        .await
        .expect("an allowlisted host is accepted");

        let id = response.client_id().to_string();
        let token = response
            .registration_access_token()
            .unwrap()
            .secret()
            .clone();
        let update = client_update(
            id,
            payload(serde_json::json!({ "backchannel_logout_uri": "https://127.0.0.1/bcl" })),
            Some(headers::Authorization::bearer(&token).unwrap().0),
            &db,
            &open,
        )
        .await;
        refused_as_metadata(update, "an update to a loopback URI");
    }

    #[tokio::test]
    async fn the_d4_switch_requires_a_backchannel_uri_from_a_client_that_may_refresh() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let generic_on = Config {
            backchannel_logout_required_for_refresh: true,
            ..Config::default()
        };
        let matrix_on = Config {
            mas_shared_secret: Some("s".into()),
            ..generic_on.clone()
        };
        let base = Config::default().base_url;
        let required = RegistrationPolicy::from_config(&generic_on);
        assert!(required.require_backchannel_for_refresh);
        for (what, extra) in [
            ("no grant_types (refresh allowed)", serde_json::json!({})),
            (
                "grant_types with refresh_token",
                serde_json::json!({"grant_types": ["authorization_code", "refresh_token"]}),
            ),
        ] {
            let result = register(payload(extra), base.clone(), &db, &required).await;
            refused_as_metadata(result, what);
        }
        for (what, extra, policy) in [
            (
                "a client that may not refresh",
                serde_json::json!({"grant_types": ["authorization_code"]}),
                required.clone(),
            ),
            (
                "a client with a back-channel URI",
                serde_json::json!({"backchannel_logout_uri": "https://192.0.2.10/bcl"}),
                required.clone(),
            ),
            (
                "the switch off",
                serde_json::json!({}),
                RegistrationPolicy::from_config(&Config::default()),
            ),
            (
                "Matrix mode",
                serde_json::json!({}),
                RegistrationPolicy::from_config(&matrix_on),
            ),
        ] {
            register(payload(extra), base.clone(), &db, &policy)
                .await
                .unwrap_or_else(|e| panic!("{what} registers: {e:?}"));
        }
    }

    #[test]
    fn discovery_advertises_backchannel_logout_only_in_generic_mode() {
        let generic = provider_metadata_value(&Config::default(), false).unwrap();
        assert_eq!(generic["backchannel_logout_supported"], true);
        assert_eq!(generic["backchannel_logout_session_supported"], true);
        let matrix = provider_metadata_value(
            &Config {
                mas_shared_secret: Some("s".into()),
                ..Config::default()
            },
            true,
        )
        .unwrap();
        assert!(
            matrix.get("backchannel_logout_supported").is_none()
                && matrix.get("backchannel_logout_session_supported").is_none(),
            "Matrix mode sends no logout token, so it advertises none: {matrix}"
        );
    }
}

/// The generic client class: what a generic-class sign-in does, and that a Matrix-class
/// client still does exactly what it did before classes existed. The recording homeserver
/// extends the one in `sign_in_deactivation_order_tests` with a fault that starts at a
/// given call, which is the only way to hit the window between the deactivation gate's
/// probe and the sign-in's own resolution.
#[cfg(test)]
mod generic_client_tests {
    use super::client_binding_tests::{CHALLENGE, VERIFIER};
    use super::scope_grant_tests::{id_token_claims, raw_get};
    use super::*;
    use crate::config::Config;
    use crate::localpart::{legacy_localpart, localpart_for};
    use axum::extract::{Query, State};
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use headers::{HeaderMap, HeaderMapExt, HeaderValue};
    use openidconnect::OAuth2TokenResponse;
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Synthetic: `find_did_method` checks only the `did:key:` prefix, and nothing here
    /// parses the key.
    const DID: &str = "did:key:zDnGENERICCLIENTCLASSTEST";
    const SERVER_NAME: &str = "example.org";
    const REDIRECT: &str = "https://mail.example.org/callback";
    /// What a mail client asks for, including a Matrix scope it must never get.
    const MAIL_REQUEST: &str = "openid io.inblock.mail urn:matrix:client:api:*";
    const DEVICE_CALLS: [&str; 3] = [
        "POST /_synapse/mas/upsert_device",
        "POST /_synapse/mas/update_device_display_name",
        "POST /_synapse/mas/allow_cross_signing_reset",
    ];

    #[derive(Default)]
    struct Homeserver {
        /// `is_localpart_available` answers `400 M_USER_IN_USE`.
        taken: HashSet<String>,
        /// `is_localpart_available` answers 500 for this localpart from its Nth call on
        /// (1-based); earlier calls are answered normally.
        fault_from_call: HashMap<String, usize>,
        calls: Mutex<HashMap<String, usize>>,
        log: Mutex<Vec<String>>,
    }

    async fn is_localpart_available(
        State(hs): State<Arc<Homeserver>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        let lp = q.get("localpart").cloned().unwrap_or_default();
        hs.log
            .lock()
            .unwrap()
            .push(format!("is_localpart_available {lp}"));
        let n = {
            let mut calls = hs.calls.lock().unwrap();
            let count = calls.entry(lp.clone()).or_insert(0);
            *count += 1;
            *count
        };
        if hs.fault_from_call.get(&lp).is_some_and(|from| n >= *from) {
            return (StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
        }
        if hs.taken.contains(&lp) {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"errcode": "M_USER_IN_USE", "error": "in use"})),
            )
                .into_response()
        } else {
            (StatusCode::OK, Json(serde_json::json!({"available": true}))).into_response()
        }
    }

    /// No account here is deactivated: `query_user` answers 404, which the deactivation
    /// gate reads as "no such account, nothing to reject".
    async fn query_user(
        State(hs): State<Arc<Homeserver>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        let lp = q.get("localpart").cloned().unwrap_or_default();
        hs.log.lock().unwrap().push(format!("query_user {lp}"));
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"errcode": "M_NOT_FOUND", "error": "User not found"})),
        )
            .into_response()
    }

    /// Everything else (provisioning, profile reads) is recorded and answered `200 {}`.
    async fn anything_else(
        State(hs): State<Arc<Homeserver>>,
        method: Method,
        uri: Uri,
    ) -> axum::response::Response {
        hs.log
            .lock()
            .unwrap()
            .push(format!("{method} {}", uri.path()));
        (StatusCode::OK, Json(serde_json::json!({}))).into_response()
    }

    async fn spawn(
        hs: Homeserver,
    ) -> (Arc<Homeserver>, SynapseClient, tokio::task::JoinHandle<()>) {
        let hs = Arc::new(hs);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral homeserver port");
        let addr = listener.local_addr().expect("homeserver local_addr");
        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(is_localpart_available),
            )
            .route("/_synapse/mas/query_user", get(query_user))
            .fallback(anything_else)
            .with_state(hs.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("homeserver");
        });
        (
            hs,
            SynapseClient::new(&format!("http://{addr}"), "secret"),
            server,
        )
    }

    /// The account half provisions a NEW identity's Synapse account and touches no device
    /// and no cross-signing state.
    #[tokio::test]
    async fn the_account_half_provisions_the_account_and_creates_no_device() {
        let (hs, synapse, server) = spawn(Homeserver::default()).await;
        let resolved = crate::localpart::resolve_identity(DID, Some(&synapse))
            .await
            .expect("a healthy homeserver resolves");
        assert!(resolved.is_new);

        provision_synapse_account(DID, &resolved, &synapse, Some(SERVER_NAME), None).await;

        server.abort();
        let log = hs.log.lock().unwrap().clone();
        assert!(
            log.iter().any(|l| l == "POST /_synapse/mas/provision_user"),
            "{log:?}"
        );
        for forbidden in DEVICE_CALLS {
            assert!(
                !log.iter().any(|l| l == forbidden),
                "{forbidden} must not run: {log:?}"
            );
        }
    }

    fn nonce() -> String {
        Uuid::new_v4().simple().to_string()
    }

    /// A public client (no secret at the token endpoint) registered for [`REDIRECT`] as
    /// `class`, with `allowed` as its scope policy.
    fn client_entry(class: ClientClass, allowed: Option<&[&str]>) -> ClientEntry {
        ClientEntry {
            class,
            allowed_scopes: allowed.map(|a| a.iter().map(|s| s.to_string()).collect()),
            ..ClientEntry::new(
                "client-secret",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new(REDIRECT.into()).unwrap()],
                    LogoutClientMetadata::default(),
                )
                .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None)),
                None,
            )
        }
    }

    fn generic_client() -> ClientEntry {
        client_entry(ClientClass::Generic, Some(&["openid", "io.inblock.mail"]))
    }

    /// A generic client that cannot ask for the mail scope and is always given it.
    fn generic_client_always_granted_mail() -> ClientEntry {
        ClientEntry {
            always_granted_scopes: vec!["io.inblock.mail".to_string()],
            ..generic_client()
        }
    }

    fn matrix_client() -> ClientEntry {
        client_entry(ClientClass::Matrix, None)
    }

    /// Whether the homeserver was asked to change anything.
    fn wrote_anything(log: &[String]) -> bool {
        log.iter()
            .any(|l| l.starts_with("POST ") || l.starts_with("PUT "))
    }

    /// Whether the log holds the write of the `io.inblock.did` profile field of `localpart`.
    fn published_the_did_field_of(log: &[String], localpart: &str) -> bool {
        log.iter().any(|l| {
            l.starts_with("PUT /_matrix/client/v3/profile/")
                && l.contains(localpart)
                && l.ends_with("/io.inblock.did")
        })
    }

    /// One passkey-path `sign_in` for [`DID`] through `client`, for a session that `/authorize`
    /// bound to a request for `scope`, on a provider that publishes the DID field. Returns the
    /// outcome, the stored `CodeEntry` (when a code was issued) and the homeserver's request
    /// log; `None` after a loud skip without Redis.
    async fn sign_in_with(
        client: ClientEntry,
        scope: &str,
        hs: Homeserver,
    ) -> Option<(
        Result<(Url, String), CustomError>,
        Option<CodeEntry>,
        Vec<String>,
    )> {
        let (hs, synapse, server) = spawn(hs).await;
        let Some(db) = siwx_oidc::test_support::redis().await else {
            server.abort();
            return None;
        };
        let synapse = synapse.with_admin_mint(db.clone(), "siwx-admin".to_string(), 300);
        let n = nonce();
        let client_id = format!("generic-class-{n}");
        db.set_client(client_id.clone(), client).await.unwrap();
        let session_id = format!("generic-class-{n}");
        db.set_session(
            session_id.clone(),
            SessionEntry {
                siwe_nonce: n.clone(),
                secret: "secret".into(),
                signin_count: 0,
                verified_did: Some(DID.to_string()),
                request: Some(AuthorizationRequest {
                    redirect_uri: REDIRECT.to_string(),
                    scope: Some(scope.to_string()),
                    ..bound_test_request(&client_id)
                }),
                guest_id: None,
            },
        )
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={session_id}")).unwrap(),
        );
        let cookies = headers.typed_get::<headers::Cookie>().unwrap();
        let key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem())
            .expect("test PEM must load");
        let publication = DidPublication {
            key: &key,
            issuer: "https://siwx.example.org",
        };
        let result = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookies,
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            Some(&publication),
            None,
        )
        .await
        .map(|o| (o.redirect_url, o.did));
        server.abort();
        let code_entry = match &result {
            Ok((url, _)) => {
                let code = url
                    .query_pairs()
                    .find(|(k, _)| k == "code")
                    .map(|(_, v)| v.into_owned())
                    .expect("a successful sign_in redirects with a code");
                db.try_consume_code(code).await.unwrap()
            }
            Err(_) => None,
        };
        let log = hs.log.lock().unwrap().clone();
        Some((result, code_entry, log))
    }

    /// `/authorize` for a client registered as `client`, requesting `scope`: the login page
    /// URL on success. `None` after a loud skip without Redis.
    async fn authorize_with(
        client: ClientEntry,
        scope: &str,
    ) -> Option<Result<String, CustomError>> {
        let db = siwx_oidc::test_support::redis().await?;
        let client_id = format!("generic-authorize-{}", nonce());
        db.set_client(client_id.clone(), client).await.unwrap();
        let params = AuthorizeParams {
            client_id,
            redirect_uri: RedirectUrl::new(REDIRECT.into()).unwrap(),
            scope: Scope::new(scope.into()),
            response_type: Some(CoreResponseType::Code),
            state: Some("state".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
            resource: None,
        };
        Some(authorize(params, &db).await.map(|(url, _cookie)| url))
    }

    fn assert_invalid_scope_redirect(outcome: Result<String, CustomError>) {
        match outcome {
            Err(CustomError::Redirect(url)) => {
                assert!(url.contains("error=invalid_scope"), "{url}");
                assert!(url.contains("state=state"), "{url}");
            }
            other => panic!("expected an invalid_scope redirect, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn generic_sign_in_creates_no_device_and_arms_no_reset() {
        let Some((result, code, log)) =
            sign_in_with(generic_client(), MAIL_REQUEST, Homeserver::default()).await
        else {
            return;
        };
        result.expect("a healthy generic sign-in succeeds");
        let code = code.expect("the code entry is stored");
        assert_eq!(
            code.device_id, None,
            "a generic sign-in provisions no Synapse device"
        );
        assert_eq!(code.localpart.as_deref(), Some(localpart_for(DID).as_str()));
        assert_eq!(
            code.client_class,
            Some(ClientClass::Generic),
            "the code records the branch sign-in took"
        );
        assert_eq!(
            code.scope.as_deref(),
            Some(MAIL_REQUEST),
            "the code carries the bound scope, from which the exchange decides the grant"
        );
        assert!(
            log.iter().any(|l| l == "POST /_synapse/mas/provision_user"),
            "a new identity still gets its Synapse account: {log:?}"
        );
        for forbidden in DEVICE_CALLS {
            assert!(
                !log.iter().any(|l| l == forbidden),
                "{forbidden} must not run for a generic client: {log:?}"
            );
        }
    }

    /// The device half is skipped; the DID tier is not. A generic account carries the same
    /// provider-signed binding as any other, written for the localpart the sign-in resolved.
    #[tokio::test]
    async fn a_generic_sign_in_still_publishes_the_did_field() {
        let Some((result, _code, log)) =
            sign_in_with(generic_client(), MAIL_REQUEST, Homeserver::default()).await
        else {
            return;
        };
        result.expect("a healthy generic sign-in succeeds");
        assert!(
            published_the_did_field_of(&log, &localpart_for(DID)),
            "{log:?}"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAuthCodeIssued,
            "rust:oidc",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    #[tokio::test]
    async fn matrix_sign_in_still_provisions_a_device_and_arms_the_reset() {
        let Some((result, code, log)) =
            sign_in_with(matrix_client(), "openid", Homeserver::default()).await
        else {
            return;
        };
        result.expect("a healthy Matrix sign-in succeeds");
        let code = code.expect("the code entry is stored");
        assert!(code.device_id.is_some());
        assert_eq!(code.client_class, Some(ClientClass::Matrix));
        for expected in [
            "POST /_synapse/mas/provision_user",
            "POST /_synapse/mas/upsert_device",
            "POST /_synapse/mas/allow_cross_signing_reset",
        ] {
            assert!(
                log.iter().any(|l| l == expected),
                "{expected} must still run: {log:?}"
            );
        }
        assert!(
            published_the_did_field_of(&log, &localpart_for(DID)),
            "{log:?}"
        );
        siwx_oidc::state::emit_state_marker(
            siwx_oidc::state::CanonicalState::OwnedAuthCodeIssued,
            "rust:oidc",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }

    /// The modern localpart's probe answers the deactivation gate (call 1) and faults from
    /// call 2 on: the residual window `sign_in`'s ordering note describes. A generic
    /// sign-in must fail closed there, without provisioning or publishing anything.
    #[tokio::test]
    async fn generic_client_fails_closed() {
        let hs = Homeserver {
            fault_from_call: HashMap::from([(localpart_for(DID), 2)]),
            ..Homeserver::default()
        };
        let Some((result, code, log)) = sign_in_with(generic_client(), MAIL_REQUEST, hs).await
        else {
            return;
        };
        match result {
            Err(CustomError::ServiceUnavailable(msg)) => {
                assert_eq!(msg, GENERIC_IDENTITY_UNAVAILABLE_MSG)
            }
            other => {
                panic!("a fault after the gate must fail a generic sign-in closed, got {other:?}")
            }
        }
        assert!(code.is_none(), "no code may be issued");
        assert!(
            !wrote_anything(&log),
            "nothing may be provisioned or published on an unconfirmed localpart: {log:?}"
        );
    }

    /// The contrast that gives the test above its meaning: the same fault lets a Matrix
    /// sign-in through on the legacy guess, the documented fail-safe for Matrix accounts.
    #[tokio::test]
    async fn matrix_sign_in_still_degrades_to_the_legacy_guess_on_the_same_fault() {
        let hs = Homeserver {
            fault_from_call: HashMap::from([(localpart_for(DID), 2)]),
            ..Homeserver::default()
        };
        let Some((result, code, _log)) = sign_in_with(matrix_client(), "openid", hs).await else {
            return;
        };
        result.expect("a Matrix sign-in degrades instead of failing");
        assert_eq!(
            code.expect("the code entry is stored").localpart.as_deref(),
            Some(legacy_localpart(DID).as_str())
        );
    }

    /// `/authorize` refuses such a request first; this is the second check, for a session
    /// bound before the client's policy changed. It runs before anything is provisioned.
    #[tokio::test]
    async fn a_generic_sign_in_without_openid_is_refused() {
        let Some((result, code, log)) =
            sign_in_with(generic_client(), "io.inblock.mail", Homeserver::default()).await
        else {
            return;
        };
        assert!(
            matches!(result, Err(CustomError::BadRequest(_))),
            "{result:?}"
        );
        assert!(code.is_none());
        assert!(!wrote_anything(&log), "{log:?}");
    }

    /// An always-granted scope is added to a grant, never a grant of its own: a request
    /// that names no `openid` is refused at /authorize and again at /sign_in, and no code
    /// is stored for it.
    #[tokio::test]
    async fn an_always_granted_scope_does_not_make_up_for_a_missing_openid() {
        let Some(outcome) = authorize_with(
            generic_client_always_granted_mail(),
            "urn:matrix:client:api:*",
        )
        .await
        else {
            return;
        };
        assert_invalid_scope_redirect(outcome);

        let Some((result, code, log)) = sign_in_with(
            generic_client_always_granted_mail(),
            "urn:matrix:client:api:*",
            Homeserver::default(),
        )
        .await
        else {
            return;
        };
        assert!(
            matches!(result, Err(CustomError::BadRequest(_))),
            "{result:?}"
        );
        assert!(code.is_none());
        assert!(!wrote_anything(&log), "{log:?}");
    }

    #[tokio::test]
    async fn authorize_refuses_a_generic_request_that_grants_no_openid() {
        // Passes the "openid or a Matrix scope" check, and grants nothing a generic client
        // may have.
        let Some(outcome) =
            authorize_with(generic_client(), "urn:matrix:client:api:* io.inblock.mail").await
        else {
            return;
        };
        assert_invalid_scope_redirect(outcome);
    }

    #[tokio::test]
    async fn authorize_accepts_a_generic_request_that_grants_openid() {
        let Some(outcome) = authorize_with(generic_client(), MAIL_REQUEST).await else {
            return;
        };
        let url = outcome.expect("a request that grants openid reaches the login page");
        assert!(url.starts_with("/?nonce="), "{url}");
    }

    /// A Matrix-class client never had its scope checked against an allowed list: a request
    /// with a Matrix scope and no `openid` still reaches the login page.
    #[tokio::test]
    async fn authorize_leaves_a_matrix_client_request_without_openid_alone() {
        let Some(outcome) = authorize_with(matrix_client(), "urn:matrix:client:api:*").await else {
            return;
        };
        let url = outcome.expect("a Matrix-class request is accepted as before");
        assert!(url.starts_with("/?nonce="), "{url}");
    }

    // -- The code exchange ----------------------------------------------------------------

    /// Delegated-auth mode (a MAS shared secret): the only mode that serves a generic-class
    /// client.
    fn delegated() -> Config {
        Config {
            mas_shared_secret: Some("mas-secret".into()),
            ens_api_url: None,
            eth_provider: None,
            ..Config::default()
        }
    }

    /// Generic mode: no MAS shared secret.
    fn standalone() -> Config {
        Config {
            ens_api_url: None,
            eth_provider: None,
            ..Config::default()
        }
    }

    /// A generic-class client whose policy allows exactly `allowed`.
    fn generic_allowing(allowed: &[&str]) -> ClientEntry {
        client_entry(ClientClass::Generic, Some(allowed))
    }

    /// The entry `sign_in` stores for `did` and a client of class `issued_to` (`None`: a
    /// code written before the class was recorded).
    fn code_entry_for(
        did: &str,
        client_id: &str,
        issued_to: Option<ClientClass>,
        device_id: Option<&str>,
        scope: Option<&str>,
    ) -> CodeEntry {
        CodeEntry {
            exchange_count: 0,
            did: did.to_string(),
            nonce: None,
            client_id: client_id.to_string(),
            auth_time: Utc::now(),
            code_challenge: Some(CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            device_id: device_id.map(str::to_string),
            localpart: Some(localpart_for(did)),
            scope: scope.map(str::to_string),
            client_class: issued_to,
            resource: None,
        }
    }

    async fn store_client(db: &RedisClient, client: ClientEntry) -> String {
        let client_id = format!("exchange-{}", nonce());
        db.set_client(client_id.clone(), client).await.unwrap();
        client_id
    }

    async fn store_code(db: &RedisClient, entry: CodeEntry) -> String {
        let code = format!("code-{}", nonce());
        db.set_code(code.clone(), entry).await.unwrap();
        code
    }

    async fn redeem(
        db: &RedisClient,
        config: &Config,
        client_id: &str,
        code: &str,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: Some(code.to_string()),
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: Some(VERIFIER.to_string()),
                refresh_token: None,
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            config,
            db,
            None,
        )
        .await
    }

    /// Register `client`, store the code `sign_in` would have issued to a client of class
    /// `issued_to` for a request that asked for `scope`, and redeem it.
    async fn exchange_for(
        db: &RedisClient,
        config: &Config,
        client: ClientEntry,
        issued_to: Option<ClientClass>,
        scope: Option<&str>,
    ) -> Result<SiwxTokenResponse, CustomError> {
        let client_id = store_client(db, client).await;
        let code = store_code(db, code_entry_for(DID, &client_id, issued_to, None, scope)).await;
        redeem(db, config, &client_id, &code).await
    }

    /// The grant behind the access token of `response`, as stored.
    async fn grant_of(
        db: &RedisClient,
        response: &SiwxTokenResponse,
    ) -> siwx_oidc::db::grant::GrantView {
        db.lookup_access_token(response.access_token().secret())
            .await
            .unwrap()
            .expect("the access token resolves to its grant")
            .grant
    }

    /// The scope the token response names, when it names one.
    fn reported_scope(response: &SiwxTokenResponse) -> Option<Vec<String>> {
        response
            .scopes()
            .map(|scopes| scopes.iter().map(|s| s.as_str().to_string()).collect())
    }

    fn assert_invalid_grant<T: std::fmt::Debug>(outcome: Result<T, CustomError>) {
        match outcome {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::InvalidGrant)
            }
            other => panic!("expected invalid_grant, got {other:?}"),
        }
    }

    /// Whether the test Redis holds `key`: one `EXISTS` on a key the caller computed.
    async fn raw_exists(key: &str) -> bool {
        let url = siwx_oidc::test_support::redis_url();
        let mut conn = siwx_oidc::test_support::raw_connection(&url).await.unwrap();
        bb8_redis::redis::cmd("EXISTS")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap()
    }

    /// `sign_in` for `client` asking for `scope`, then the exchange of the code it stored.
    /// `None` after a loud skip without Redis.
    async fn sign_in_then_exchange(
        client: ClientEntry,
        scope: &str,
    ) -> Option<(SiwxTokenResponse, siwx_oidc::db::grant::GrantView)> {
        let (result, code_entry, _log) = sign_in_with(client, scope, Homeserver::default()).await?;
        result.expect("a healthy generic sign-in succeeds");
        let entry = code_entry.expect("the code entry is stored");
        let db = siwx_oidc::test_support::redis()
            .await
            .expect("Redis answered a moment ago");
        let client_id = entry.client_id.clone();
        let code = store_code(&db, entry).await;
        let response = redeem(&db, &delegated(), &client_id, &code)
            .await
            .expect("the exchange succeeds");
        let grant = grant_of(&db, &response).await;
        Some((response, grant))
    }

    /// Every combination of deployment mode, the class a code was issued to and the class of
    /// the client presenting it, in one place.
    #[test]
    fn the_exchange_decides_by_mode_and_by_the_class_of_the_code_and_the_client() {
        let issued = |class: Option<ClientClass>, device: Option<&str>, scope: Option<&str>| {
            code_entry_for(DID, "c", class, device, scope)
        };
        let matrix = Some(ClientClass::Matrix);
        let generic = Some(ClientClass::Generic);

        let session = exchange_issuance(
            true,
            &matrix_client(),
            &issued(matrix, Some("SIWX_X"), None),
        )
        .expect("a Matrix client redeeming a Matrix code");
        assert_eq!(
            session,
            Issuance {
                kind: GrantKind::MatrixDevice,
                device_id: "SIWX_X".into(),
                scope: "openid urn:matrix:client:api:* urn:matrix:client:device:SIWX_X".into(),
                refresh_token: true,
                report_scope: false,
                resource: None,
            }
        );
        assert_eq!(
            exchange_issuance(true, &matrix_client(), &issued(None, Some("SIWX_X"), None)).unwrap(),
            session,
            "a code written before the class was recorded came from the Matrix branch"
        );

        let standalone_grant = exchange_issuance(
            false,
            &matrix_client(),
            &issued(matrix, None, Some("openid profile offline_access")),
        )
        .expect("a Matrix client redeeming a Matrix code in generic mode");
        assert_eq!(
            standalone_grant,
            Issuance {
                kind: GrantKind::Oidc,
                device_id: String::new(),
                scope: "openid profile offline_access".into(),
                refresh_token: true,
                report_scope: false,
                resource: None,
            }
        );

        let mail = exchange_issuance(
            true,
            &generic_client(),
            &issued(generic, Some("SIWX_STRAY"), Some(MAIL_REQUEST)),
        )
        .expect("a generic client redeeming a generic code");
        assert_eq!(
            mail,
            Issuance {
                kind: GrantKind::Oidc,
                device_id: String::new(),
                scope: "openid io.inblock.mail".into(),
                refresh_token: false,
                report_scope: true,
                resource: None,
            },
            "no device, and only what the policy allows of what the request bound"
        );

        assert_invalid_grant(exchange_issuance(
            false,
            &generic_client(),
            &issued(generic, None, Some("openid")),
        ));
        for delegated in [true, false] {
            // A generic code redeemed after the client became Matrix-class.
            assert_invalid_grant(exchange_issuance(
                delegated,
                &matrix_client(),
                &issued(generic, None, Some("openid io.inblock.mail")),
            ));
            // A Matrix code, or one from before the class, redeemed after the client became
            // generic. The request grants `openid`, so the class is the only reason to refuse.
            assert_invalid_grant(exchange_issuance(
                delegated,
                &generic_client(),
                &issued(matrix, Some("SIWX_X"), Some("openid")),
            ));
            assert_invalid_grant(exchange_issuance(
                delegated,
                &generic_client(),
                &issued(None, Some("SIWX_X"), Some("openid")),
            ));
        }
    }

    #[tokio::test]
    async fn a_generic_exchange_writes_an_oidc_grant_with_a_sid_no_device_index_and_the_granted_scope(
    ) {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, generic_client()).await;
        // An identity of its own, so that no other grant is indexed under this localpart
        // and the absence of a device index below means this grant has none.
        let did = format!("did:key:zDnEXCHANGE{}", nonce());
        // The request names a Matrix scope the client may never have, and the code carries
        // a stray device: the class decides, not the code.
        let code = store_code(
            &db,
            code_entry_for(
                &did,
                &client_id,
                Some(ClientClass::Generic),
                Some("SIWX_STRAY"),
                Some(MAIL_REQUEST),
            ),
        )
        .await;

        let response = redeem(&db, &delegated(), &client_id, &code)
            .await
            .expect("the exchange succeeds");

        let grant = grant_of(&db, &response).await;
        assert_eq!(grant.kind, GrantKind::Oidc);
        assert_eq!(grant.scope, "openid io.inblock.mail");
        assert_eq!(grant.device_id, "");
        assert_eq!(grant.client_id, client_id);
        assert_eq!(grant.username, localpart_for(&did));
        let sid = grant.sid.clone().expect("an oidc grant has a session id");
        assert_eq!(id_token_claims(&response)["sid"], sid.as_str());
        assert_eq!(
            raw_get(&format!(
                "{}/{sid}",
                siwx_oidc::db::grant::KV_GRANT_SID_IDX_PREFIX
            ))
            .await
            .as_deref(),
            Some(grant.grant_id.as_str()),
            "the sid names the grant of this exchange"
        );
        let device_index = siwx_oidc::db::grant::KV_GRANT_DEVICE_IDX_PREFIX;
        for device in ["", "SIWX_STRAY"] {
            assert!(
                !raw_exists(&format!("{device_index}/{}/{device}", grant.username)).await,
                "a generic grant is indexed under no device ({device:?})"
            );
        }
        assert!(
            raw_exists(&format!(
                "{}/{}",
                siwx_oidc::db::grant::KV_GRANT_USER_IDX_PREFIX,
                grant.username
            ))
            .await,
            "the user index still names it"
        );
        let metadata = db
            .check_access_token(response.access_token().secret())
            .await
            .unwrap()
            .expect("the access token is stored");
        assert_eq!(metadata.grant_kind, Some(GrantKind::Oidc));
        assert!(
            response.refresh_token().is_none(),
            "no offline_access was granted, so no refresh token"
        );
    }

    #[tokio::test]
    async fn generic_code_exchange_grants_only_the_allowed_scope() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let response = exchange_for(
            &db,
            &delegated(),
            generic_client(),
            Some(ClientClass::Generic),
            Some(MAIL_REQUEST),
        )
        .await
        .expect("the exchange succeeds");

        assert_eq!(
            grant_of(&db, &response).await.scope,
            "openid io.inblock.mail"
        );
        assert_eq!(
            reported_scope(&response),
            Some(vec!["openid".to_string(), "io.inblock.mail".to_string()]),
            "the granted scope differs from the request, so the response names it"
        );
    }

    /// The grant is computed from the scope the request bound, never from everything the
    /// client's policy would allow: a client that asked for less than it may have gets less.
    #[tokio::test]
    async fn a_generic_grant_follows_the_bound_request_not_the_clients_allowed_scopes() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let response = exchange_for(
            &db,
            &delegated(),
            generic_client(),
            Some(ClientClass::Generic),
            Some("openid"),
        )
        .await
        .expect("the exchange succeeds");

        assert_eq!(grant_of(&db, &response).await.scope, "openid");
        assert_eq!(reported_scope(&response), None, "granted as requested");
    }

    /// Whether a token has a Synapse device is the class's decision, not the code's.
    #[tokio::test]
    async fn a_generic_token_never_carries_a_device() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, generic_client()).await;
        let code = store_code(
            &db,
            code_entry_for(
                DID,
                &client_id,
                Some(ClientClass::Generic),
                Some("SIWX_STRAY"),
                Some("openid"),
            ),
        )
        .await;

        let response = redeem(&db, &delegated(), &client_id, &code)
            .await
            .expect("the exchange succeeds");

        let grant = grant_of(&db, &response).await;
        assert_eq!(grant.device_id, "");
        assert!(!grant.scope.contains("SIWX_STRAY"), "{}", grant.scope);
    }

    /// A refresh token goes with a granted `offline_access` and with nothing else, however
    /// the scope came to be granted.
    #[tokio::test]
    async fn a_generic_grant_issues_a_refresh_token_only_for_a_granted_offline_access() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let all = ["openid", "io.inblock.mail", "offline_access"];
        let generic = Some(ClientClass::Generic);

        let with = exchange_for(
            &db,
            &delegated(),
            generic_allowing(&all),
            generic,
            Some("openid io.inblock.mail offline_access"),
        )
        .await
        .expect("the exchange succeeds");
        assert!(
            with.refresh_token().is_some(),
            "offline_access asked for and allowed"
        );
        assert_eq!(
            grant_of(&db, &with).await.scope,
            "openid io.inblock.mail offline_access"
        );
        assert_eq!(reported_scope(&with), None, "granted as requested");

        let without = exchange_for(
            &db,
            &delegated(),
            generic_allowing(&all),
            generic,
            Some("openid io.inblock.mail"),
        )
        .await
        .expect("the exchange succeeds");
        assert!(
            without.refresh_token().is_none(),
            "allowed but not asked for: the client holds no credential that outlives its session"
        );

        let not_allowed = exchange_for(
            &db,
            &delegated(),
            generic_client(),
            generic,
            Some("openid offline_access"),
        )
        .await
        .expect("the exchange succeeds");
        assert!(
            not_allowed.refresh_token().is_none(),
            "asked for, not allowed"
        );
        assert_eq!(
            reported_scope(&not_allowed),
            Some(vec!["openid".to_string()]),
            "the response names what was granted, which differs from the request"
        );

        let always_granted = ClientEntry {
            always_granted_scopes: vec!["offline_access".to_string()],
            ..generic_allowing(&all)
        };
        let always = exchange_for(&db, &delegated(), always_granted, generic, Some("openid"))
            .await
            .expect("the exchange succeeds");
        assert!(
            always.refresh_token().is_some(),
            "granted without being asked for"
        );
        assert_eq!(grant_of(&db, &always).await.scope, "openid offline_access");

        let mut code_grant_only = generic_allowing(&all);
        code_grant_only.metadata = code_grant_only
            .metadata
            .set_grant_types(Some(vec![CoreGrantType::AuthorizationCode]));
        let refused = exchange_for(
            &db,
            &delegated(),
            code_grant_only,
            generic,
            Some("openid offline_access"),
        )
        .await
        .expect("the exchange succeeds");
        assert!(
            refused.refresh_token().is_none(),
            "the registration lists no refresh_token grant"
        );
        assert_eq!(grant_of(&db, &refused).await.scope, "openid");
    }

    /// What the exchange issues for a generic-class client is an ordinary `oidc` grant: its
    /// refresh token rotates at the token endpoint, for the client it was issued to.
    #[tokio::test]
    async fn a_generic_grants_refresh_token_rotates_at_the_token_endpoint() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(
            &db,
            generic_allowing(&["openid", "io.inblock.mail", "offline_access"]),
        )
        .await;
        let code = store_code(
            &db,
            code_entry_for(
                DID,
                &client_id,
                Some(ClientClass::Generic),
                None,
                Some("openid io.inblock.mail offline_access"),
            ),
        )
        .await;
        let issued = redeem(&db, &delegated(), &client_id, &code)
            .await
            .expect("the exchange succeeds");
        let refresh_token = issued
            .refresh_token()
            .expect("offline_access was granted")
            .secret()
            .clone();

        let rotated = token(
            TokenForm {
                code: None,
                client_id: Some(client_id.clone()),
                client_secret: None,
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(refresh_token),
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated(),
            &db,
            None,
        )
        .await
        .expect("the refresh token rotates");

        let before = grant_of(&db, &issued).await;
        let after = grant_of(&db, &rotated).await;
        assert_eq!(after.grant_id, before.grant_id, "the same grant");
        assert_eq!(after.kind, GrantKind::Oidc);
        assert_eq!(after.scope, "openid io.inblock.mail offline_access");
        assert_eq!(after.device_id, "");
        assert!(
            rotated.scopes().is_none(),
            "a refresh response names no scope: the grant's scope is fixed at issuance"
        );
    }

    /// What the exchange issues to a generic-class client is not a Matrix session. In a
    /// delegated-auth deployment introspection answers inactive for its access token (a
    /// Matrix client's stays active), every Matrix bearer route and the Matrix refresh
    /// endpoint refuse it and touch nothing, and the token endpoint still rotates its
    /// refresh token.
    #[tokio::test]
    async fn a_generic_clients_tokens_are_refused_by_the_matrix_side_and_rotate_at_the_token_endpoint(
    ) {
        use crate::compat::{self, CompatState, DeleteDevicesRequest, RefreshRequest};
        use axum_extra::headers::Authorization;
        use axum_extra::TypedHeader;

        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let did = format!("did:key:zRelyingParty{}", nonce());
        let exchange = |client: ClientEntry, class: ClientClass, scope: &'static str| {
            let (db, did) = (db.clone(), did.clone());
            async move {
                let client_id = store_client(&db, client).await;
                let code = store_code(
                    &db,
                    code_entry_for(&did, &client_id, Some(class), None, Some(scope)),
                )
                .await;
                let response = redeem(&db, &delegated(), &client_id, &code)
                    .await
                    .expect("the exchange succeeds");
                (client_id, response)
            }
        };
        let (mail_id, mail) = exchange(
            generic_allowing(&["openid", "io.inblock.mail", "offline_access"]),
            ClientClass::Generic,
            "openid io.inblock.mail offline_access",
        )
        .await;
        let (_, matrix) = exchange(
            client_entry(ClientClass::Matrix, None),
            ClientClass::Matrix,
            "openid",
        )
        .await;
        let mail_access = mail.access_token().secret().clone();
        let mail_refresh = mail
            .refresh_token()
            .expect("offline_access was granted")
            .secret()
            .clone();
        let matrix_access = matrix.access_token().secret().clone();

        let introspect = |token: String| {
            let db = db.clone();
            async move {
                crate::introspect::introspect(
                    State(crate::axum_lib::IntrospectState {
                        mas_shared_secret: delegated().mas_shared_secret,
                        redis_client: db,
                    }),
                    Some(TypedHeader(Authorization::bearer("mas-secret").unwrap())),
                    axum::extract::Form(crate::introspect::IntrospectForm {
                        token,
                        token_type_hint: None,
                        client_id: None,
                        client_secret: None,
                    }),
                )
                .await
                .expect("a 200")
                .0
            }
        };
        assert_eq!(
            introspect(mail_access.clone()).await,
            serde_json::json!({"active": false}),
            "the access token of a generic-class client is not a Matrix session"
        );
        assert_eq!(
            introspect(matrix_access.clone()).await["active"],
            true,
            "a Matrix client's access token stays active"
        );

        let matrix_side = CompatState::new(db.clone(), None, &delegated());
        let bearer = |token: &str| Some(TypedHeader(Authorization::bearer(token).unwrap()));
        let answers = [
            (
                "logout",
                compat::logout(State(matrix_side.clone()), bearer(&mail_access))
                    .await
                    .into_response()
                    .status(),
            ),
            (
                "logout/all",
                compat::logout_all(State(matrix_side.clone()), bearer(&mail_access))
                    .await
                    .into_response()
                    .status(),
            ),
            (
                "DELETE /devices/{id}",
                compat::delete_device(
                    State(matrix_side.clone()),
                    axum::extract::Path("ANY".to_string()),
                    bearer(&mail_access),
                )
                .await
                .into_response()
                .status(),
            ),
            (
                "POST /delete_devices",
                compat::delete_devices(
                    State(matrix_side.clone()),
                    bearer(&mail_access),
                    Json(DeleteDevicesRequest {
                        devices: vec!["ANY".to_string()],
                    }),
                )
                .await
                .into_response()
                .status(),
            ),
            (
                "POST /_matrix/client/v3/refresh",
                compat::refresh(
                    State(matrix_side.clone()),
                    Json(RefreshRequest {
                        refresh_token: mail_refresh.clone(),
                    }),
                )
                .await
                .into_response()
                .status(),
            ),
        ];
        for (route, status) in answers {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}");
        }
        assert!(
            db.lookup_access_token(&matrix_access)
                .await
                .unwrap()
                .is_some(),
            "no refusal ended the Matrix client's session"
        );
        let untouched = db
            .resolve_refresh_token(&mail_refresh)
            .await
            .unwrap()
            .expect("the refusals left the refresh token current");
        assert_eq!(untouched.generation, 0, "and rotated nothing");

        let rotated = token(
            TokenForm {
                code: None,
                client_id: Some(mail_id.clone()),
                client_secret: None,
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(mail_refresh),
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated(),
            &db,
            None,
        )
        .await
        .expect("the token endpoint still rotates the refused refresh token");
        let after = grant_of(&db, &rotated).await;
        assert_eq!(after.grant_id, untouched.grant_id, "the same grant");
        assert_eq!(after.kind, GrantKind::Oidc);
    }

    // -- A static client's configuration changes at start-up ------------------------------
    //
    // Each test syncs through a client from `test_support`, which records static clients in a
    // set of its own, and names its own client ids, so none prunes or ends the grants of a
    // stack that shares this Redis. A client carries one set: a test that needs the starts of
    // several independent clients takes a fresh client for each.

    const MAIL_CLIENT_SCOPES: [&str; 3] = ["openid", "io.inblock.mail", "offline_access"];
    const MAIL_CLIENT_REQUEST: &str = "openid io.inblock.mail offline_access";

    /// One start of the server: the static clients in Redis become `clients`.
    async fn start_server_with(db: &RedisClient, clients: Vec<(&str, ClientEntry)>) {
        let clients = clients
            .into_iter()
            .map(|(id, entry)| (id.to_string(), entry))
            .collect();
        db.sync_static_clients(clients)
            .await
            .expect("the start-up sync succeeds");
    }

    fn static_id() -> String {
        format!("static-{}", nonce())
    }

    /// The tokens of a sign-in at `client_id`, as the class its code was issued to.
    async fn sign_in_at(
        db: &RedisClient,
        client_id: &str,
        class: ClientClass,
        scope: &str,
    ) -> SiwxTokenResponse {
        let code = store_code(
            db,
            code_entry_for(DID, client_id, Some(class), None, Some(scope)),
        )
        .await;
        redeem(db, &delegated(), client_id, &code)
            .await
            .expect("the exchange succeeds")
    }

    /// The client epoch of `client_id`, in Unix milliseconds; `None` when none was set.
    async fn client_epoch(db: &RedisClient, client_id: &str) -> Option<i64> {
        db.get_raw(&siwx_oidc::db::grant::EpochScope::Client(client_id).key())
            .await
            .unwrap()
            .map(|epoch| epoch.parse().expect("an epoch is a number"))
    }

    /// A sign-in in the first millisecond after the client's epoch: the earliest moment at
    /// which a new grant can exist. (The exchange takes the grant's authentication time from
    /// the code, and an epoch refuses a grant authenticated in its own millisecond.)
    async fn sign_in_after_the_epoch(
        db: &RedisClient,
        client_id: &str,
        class: ClientClass,
        scope: &str,
    ) -> SiwxTokenResponse {
        let epoch = client_epoch(db, client_id)
            .await
            .expect("the change set the client epoch");
        let entry = CodeEntry {
            auth_time: chrono::DateTime::<Utc>::from_timestamp_millis(epoch + 1).unwrap(),
            ..code_entry_for(DID, client_id, Some(class), None, Some(scope))
        };
        let code = store_code(db, entry).await;
        redeem(db, &delegated(), client_id, &code)
            .await
            .expect("the exchange succeeds")
    }

    async fn refresh_at_the_token_endpoint(
        db: &RedisClient,
        client_id: &str,
        grant: &SiwxTokenResponse,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: None,
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(
                    grant
                        .refresh_token()
                        .expect("the grant carries a refresh token")
                        .secret()
                        .clone(),
                ),
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated(),
            db,
            None,
        )
        .await
    }

    async fn userinfo_of(
        db: &RedisClient,
        grant: &SiwxTokenResponse,
    ) -> Result<UserInfoResponse, CustomError> {
        userinfo(
            &delegated(),
            &EcdsaSigningKey::generate(),
            None,
            UserInfoPayload {
                access_token: Some(grant.access_token().secret().clone()),
            },
            db,
        )
        .await
    }

    /// Both places a grant is presented refuse it: userinfo its access token (asked first,
    /// because a refused refresh deletes the grant) and the token endpoint its refresh token.
    async fn assert_grant_ended(
        db: &RedisClient,
        client_id: &str,
        grant: &SiwxTokenResponse,
        what: &str,
    ) {
        assert!(
            matches!(
                userinfo_of(db, grant).await,
                Err(CustomError::InvalidToken(_))
            ),
            "{what}: userinfo must refuse the access token"
        );
        match refresh_at_the_token_endpoint(db, client_id, grant).await {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::InvalidGrant, "{what}")
            }
            Err(other) => panic!("{what}: expected invalid_grant, got {other:?}"),
            Ok(_) => panic!("{what}: the token endpoint must refuse the refresh token"),
        }
    }

    /// Userinfo serves the grant's access token and the token endpoint rotates its refresh
    /// token.
    async fn assert_grant_works(
        db: &RedisClient,
        client_id: &str,
        grant: &SiwxTokenResponse,
        what: &str,
    ) {
        if let Err(e) = userinfo_of(db, grant).await {
            panic!("{what}: userinfo refuses the access token: {e:?}");
        }
        if let Err(e) = refresh_at_the_token_endpoint(db, client_id, grant).await {
            panic!("{what}: the token endpoint refuses the refresh token: {e:?}");
        }
    }

    /// A restart that finds the configuration it left behind ends no session: not with the
    /// entry written again, and not with the same scopes in another order.
    #[tokio::test]
    async fn a_restart_with_an_unchanged_configuration_keeps_a_generic_grant_working() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        start_server_with(
            &db,
            vec![(&client_id, generic_allowing(&MAIL_CLIENT_SCOPES))],
        )
        .await;
        let older = sign_in_at(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST).await;

        let mut reordered = MAIL_CLIENT_SCOPES;
        reordered.reverse();
        for scopes in [MAIL_CLIENT_SCOPES, reordered] {
            start_server_with(&db, vec![(&client_id, generic_allowing(&scopes))]).await;
        }

        assert_eq!(client_epoch(&db, &client_id).await, None);
        assert_grant_works(&db, &client_id, &older, "a grant from before the restarts").await;
    }

    /// Removing a generic client from the configuration ends the grants it issued, though a
    /// public client presents no secret to refresh with and its registration is gone. When the
    /// id is configured again, what was issued before stays refused and a new sign-in works.
    #[tokio::test]
    async fn an_older_generic_grant_is_refused_after_its_client_is_removed() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        let mail = generic_allowing(&MAIL_CLIENT_SCOPES);
        start_server_with(&db, vec![(&client_id, mail.clone())]).await;
        let older = sign_in_at(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST).await;
        if let Err(e) = userinfo_of(&db, &older).await {
            panic!("precondition: userinfo serves the grant: {e:?}");
        }

        start_server_with(&db, Vec::new()).await;
        assert_grant_ended(&db, &client_id, &older, "after the removal").await;

        start_server_with(&db, vec![(&client_id, mail)]).await;
        let newer =
            sign_in_after_the_epoch(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST)
                .await;
        assert_grant_works(&db, &client_id, &newer, "a sign-in after the removal").await;
    }

    /// A class change ends the grants of the client's old class, in either direction, and a
    /// sign-in as the new class works at once.
    #[tokio::test]
    async fn an_older_grant_is_refused_after_a_class_change_in_either_direction() {
        let cases = [
            (
                "generic to Matrix",
                (generic_allowing(&MAIL_CLIENT_SCOPES), ClientClass::Generic),
                (matrix_client(), ClientClass::Matrix),
                (MAIL_CLIENT_REQUEST, "openid"),
            ),
            (
                "Matrix to generic",
                (matrix_client(), ClientClass::Matrix),
                (generic_allowing(&MAIL_CLIENT_SCOPES), ClientClass::Generic),
                ("openid", MAIL_CLIENT_REQUEST),
            ),
        ];
        for (what, (before, was), (after, becomes), (old_scope, new_scope)) in cases {
            let Some(db) = siwx_oidc::test_support::redis().await else {
                return;
            };
            let client_id = static_id();
            start_server_with(&db, vec![(&client_id, before)]).await;
            let older = sign_in_at(&db, &client_id, was, old_scope).await;

            start_server_with(&db, vec![(&client_id, after)]).await;
            assert_grant_ended(&db, &client_id, &older, what).await;

            let newer = sign_in_after_the_epoch(&db, &client_id, becomes, new_scope).await;
            assert_grant_works(&db, &client_id, &newer, what).await;
        }
    }

    /// Narrowing the scopes a generic client may be granted ends the grants issued under the
    /// wider policy, and a sign-in under the narrower one works at once.
    #[tokio::test]
    async fn an_older_generic_grant_is_refused_after_the_allowed_scopes_change() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        start_server_with(
            &db,
            vec![(&client_id, generic_allowing(&MAIL_CLIENT_SCOPES))],
        )
        .await;
        let older = sign_in_at(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST).await;

        let narrower = ["openid", "offline_access"];
        start_server_with(&db, vec![(&client_id, generic_allowing(&narrower))]).await;
        assert_grant_ended(&db, &client_id, &older, "after the narrowing").await;

        let newer =
            sign_in_after_the_epoch(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST)
                .await;
        assert_eq!(
            grant_of(&db, &newer).await.scope,
            "openid offline_access",
            "the new grant is held to the narrower policy"
        );
        assert_grant_works(&db, &client_id, &newer, "a sign-in after the narrowing").await;
    }

    /// A generic-class client whose registration lists exactly `grants`.
    fn generic_registered_for(grants: Vec<CoreGrantType>) -> ClientEntry {
        let mut entry = generic_allowing(&MAIL_CLIENT_SCOPES);
        entry.metadata = entry.metadata.set_grant_types(Some(grants));
        entry
    }

    /// A registration that stops allowing the refresh grant ends the grants issued while it
    /// did: their refresh tokens would otherwise keep rotating under a registration that no
    /// longer allows them. A sign-in afterwards gets an access token and no refresh token.
    #[tokio::test]
    async fn an_older_generic_grant_is_refused_after_the_refresh_grant_is_withdrawn() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        let refreshing = generic_registered_for(vec![
            CoreGrantType::AuthorizationCode,
            CoreGrantType::RefreshToken,
        ]);
        let code_only = generic_registered_for(vec![CoreGrantType::AuthorizationCode]);
        start_server_with(&db, vec![(&client_id, refreshing)]).await;
        let older = sign_in_at(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST).await;
        assert!(
            older.refresh_token().is_some(),
            "precondition: the grant carries a refresh token"
        );

        start_server_with(&db, vec![(&client_id, code_only)]).await;
        assert_grant_ended(
            &db,
            &client_id,
            &older,
            "after the refresh grant was withdrawn",
        )
        .await;

        let newer =
            sign_in_after_the_epoch(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST)
                .await;
        assert!(
            newer.refresh_token().is_none(),
            "the registration no longer allows a refresh token"
        );
        if let Err(e) = userinfo_of(&db, &newer).await {
            panic!("a sign-in after the withdrawal gets a working access token: {e:?}");
        }
    }

    /// A restart that lists the same refresh permission, in another form, ends nothing.
    #[tokio::test]
    async fn a_restart_that_keeps_the_refresh_permission_keeps_a_generic_grant_working() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        start_server_with(
            &db,
            vec![(&client_id, generic_allowing(&MAIL_CLIENT_SCOPES))],
        )
        .await;
        let older = sign_in_at(&db, &client_id, ClientClass::Generic, MAIL_CLIENT_REQUEST).await;

        let listing_it = generic_registered_for(vec![CoreGrantType::RefreshToken]);
        start_server_with(&db, vec![(&client_id, listing_it)]).await;

        assert_eq!(client_epoch(&db, &client_id).await, None);
        assert_grant_works(&db, &client_id, &older, "after listing the refresh grant").await;
    }

    /// A Matrix-class client's sessions are Matrix sessions: removing the client from the
    /// configuration ends none, and they keep refreshing as before.
    #[tokio::test]
    async fn removing_a_matrix_class_static_client_leaves_its_sessions_refreshing() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = static_id();
        start_server_with(&db, vec![(&client_id, matrix_client())]).await;
        let session = sign_in_at(&db, &client_id, ClientClass::Matrix, "openid").await;

        start_server_with(&db, Vec::new()).await;

        assert_eq!(client_epoch(&db, &client_id).await, None);
        refresh_at_the_token_endpoint(&db, &client_id, &session)
            .await
            .unwrap_or_else(|e| panic!("a Matrix session keeps refreshing: {e:?}"));
    }

    /// RFC 6749 section 5.1: the `scope` of a token response is the grant when it differs
    /// from the request. This client asked for `openid profile`, may not have `profile`, and
    /// is always given the mail scope, from the sign-in that bound the request to the
    /// exchange that issued the grant.
    #[tokio::test]
    async fn the_token_response_reports_a_grant_that_differs_from_the_request() {
        let Some((response, _grant)) =
            sign_in_then_exchange(generic_client_always_granted_mail(), "openid profile").await
        else {
            return;
        };

        assert_eq!(
            reported_scope(&response),
            Some(vec!["openid".to_string(), "io.inblock.mail".to_string()])
        );
    }

    /// A client that cannot ask for the mail scope still gets it: the scopes its
    /// configuration always grants are appended to what it requested and is allowed. The
    /// request below names `profile`, which this client may not have, so that is dropped.
    #[tokio::test]
    async fn a_generic_sign_in_is_granted_its_always_granted_scopes_without_requesting_them() {
        let Some((_response, grant)) =
            sign_in_then_exchange(generic_client_always_granted_mail(), "openid profile").await
        else {
            return;
        };

        assert_eq!(grant.scope, "openid io.inblock.mail");
        assert_eq!(grant.kind, GrantKind::Oidc);
        assert_eq!(grant.device_id, "");
    }

    #[tokio::test]
    async fn matrix_code_exchange_keeps_the_matrix_scope() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for issued_to in [Some(ClientClass::Matrix), None] {
            let client_id = store_client(&db, matrix_client()).await;
            let code = store_code(
                &db,
                code_entry_for(DID, &client_id, issued_to, Some("SIWX_KEEP"), None),
            )
            .await;

            let response = redeem(&db, &delegated(), &client_id, &code)
                .await
                .expect("the exchange succeeds");

            let grant = grant_of(&db, &response).await;
            assert_eq!(grant.kind, GrantKind::MatrixDevice);
            assert_eq!(
                grant.scope,
                "openid urn:matrix:client:api:* urn:matrix:client:device:SIWX_KEEP"
            );
            assert_eq!(grant.device_id, "SIWX_KEEP");
            assert!(
                response.refresh_token().is_some(),
                "a Matrix session always carries a refresh token"
            );
            assert!(
                reported_scope(&response).is_none(),
                "the Matrix token response is unchanged"
            );
        }
    }

    /// Without delegated auth a Matrix-class client gets generic mode's grant, and a
    /// generic-class client is refused: it has no Synapse to supply its localpart.
    #[tokio::test]
    async fn code_exchange_outside_delegated_auth_follows_the_class_too() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let response = exchange_for(
            &db,
            &standalone(),
            matrix_client(),
            Some(ClientClass::Matrix),
            Some("openid profile"),
        )
        .await
        .expect("the Matrix-class exchange succeeds");
        let grant = grant_of(&db, &response).await;
        assert_eq!(grant.kind, GrantKind::Oidc);
        assert_eq!(grant.scope, "openid profile");

        assert_invalid_grant(
            exchange_for(
                &db,
                &standalone(),
                generic_client(),
                Some(ClientClass::Generic),
                Some("openid"),
            )
            .await,
        );
    }

    /// A request that grants no `openid` has no grant to issue, whatever the sign-in did
    /// when the request was bound.
    #[tokio::test]
    async fn a_generic_code_whose_request_grants_no_openid_is_refused() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for scope in [
            Some("io.inblock.mail"),
            Some("urn:matrix:client:api:*"),
            None,
        ] {
            assert_invalid_grant(
                exchange_for(
                    &db,
                    &delegated(),
                    generic_client(),
                    Some(ClientClass::Generic),
                    scope,
                )
                .await,
            );
        }
    }

    #[tokio::test]
    async fn a_generic_code_redeemed_after_the_client_became_matrix_class_is_refused() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        assert_invalid_grant(
            exchange_for(
                &db,
                &delegated(),
                matrix_client(),
                Some(ClientClass::Generic),
                Some("openid io.inblock.mail"),
            )
            .await,
        );
    }

    /// The other direction, and the code of a build from before the class was recorded.
    #[tokio::test]
    async fn a_matrix_code_redeemed_after_the_client_became_generic_is_refused() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for issued_to in [Some(ClientClass::Matrix), None] {
            assert_invalid_grant(
                exchange_for(
                    &db,
                    &delegated(),
                    generic_client(),
                    issued_to,
                    Some("openid"),
                )
                .await,
            );
        }
    }

    #[tokio::test]
    async fn a_generic_client_that_allows_no_scopes_is_refused_at_exchange() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        assert_invalid_grant(
            exchange_for(
                &db,
                &delegated(),
                client_entry(ClientClass::Generic, None),
                Some(ClientClass::Generic),
                Some("openid"),
            )
            .await,
        );
    }

    // -- ENS lookups ----------------------------------------------------------------------

    /// An ENS HTTP API stand-in that counts lookups and names every address `alice.eth`.
    async fn spawn_ens() -> (
        Arc<std::sync::atomic::AtomicUsize>,
        Url,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().fallback(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({ "ens_primary": "alice.eth" }))
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (hits, url, server)
    }

    /// An EIP-55 specification test vector, not anyone's wallet.
    const EIP155_DID: &str = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

    #[tokio::test]
    async fn generic_clients_trigger_no_ens_lookup() {
        use std::sync::atomic::Ordering;
        let (hits, url, server) = spawn_ens().await;
        let config = Config {
            ens_api_url: Some(url),
            eth_provider: None,
            ..Config::default()
        };

        let generic = resolve_claims(&config, EIP155_DID, ClientClass::Generic).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a generic client's claims must not send the address to an ENS API"
        );
        assert!(generic.name().is_none());

        let matrix = resolve_claims(&config, EIP155_DID, ClientClass::Matrix).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a Matrix client keeps the configured lookup"
        );
        assert!(matrix.name().is_some());
        server.abort();
    }

    /// The two endpoints a generic client's claims come from, each with an ENS API
    /// configured: the code exchange (ID token claims, and the `name` stored on the grant)
    /// and userinfo. A Matrix-class client's exchange is the control: it does look up.
    #[tokio::test]
    async fn a_generic_clients_exchange_and_userinfo_trigger_no_ens_lookup() {
        use std::sync::atomic::Ordering;
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (hits, url, server) = spawn_ens().await;
        let config = Config {
            ens_api_url: Some(url),
            ..delegated()
        };
        let generic_id = store_client(&db, generic_client()).await;
        let matrix_id = store_client(&db, matrix_client()).await;

        let code = store_code(
            &db,
            code_entry_for(
                EIP155_DID,
                &generic_id,
                Some(ClientClass::Generic),
                None,
                Some("openid io.inblock.mail"),
            ),
        )
        .await;
        let response = redeem(&db, &config, &generic_id, &code)
            .await
            .expect("the generic exchange succeeds");
        userinfo(
            &config,
            &EcdsaSigningKey::generate(),
            None,
            UserInfoPayload {
                access_token: Some(response.access_token().secret().clone()),
            },
            &db,
        )
        .await
        .map(|_| ())
        .unwrap_or_else(|e| panic!("userinfo succeeds for the generic token: {e}"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "neither the exchange nor userinfo may send a generic client's address to an ENS API"
        );

        let code = store_code(
            &db,
            code_entry_for(
                EIP155_DID,
                &matrix_id,
                Some(ClientClass::Matrix),
                Some("SIWX_ENS"),
                None,
            ),
        )
        .await;
        redeem(&db, &config, &matrix_id, &code)
            .await
            .expect("the Matrix exchange succeeds");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a Matrix-class exchange keeps the configured lookup"
        );
        server.abort();
    }

    // -- The device-code grant ------------------------------------------------------------

    async fn device_authorization_for(
        db: &RedisClient,
        client_id: String,
    ) -> Result<crate::device_auth::DeviceAuthResponse, CustomError> {
        crate::device_auth::device_authorization(
            &delegated(),
            db,
            crate::device_auth::DeviceAuthRequest {
                client_id,
                scope: Some("openid".into()),
                login_hint: None,
            },
        )
        .await
    }

    #[tokio::test]
    async fn generic_client_cannot_start_a_device_grant() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, generic_client()).await;
        match device_authorization_for(&db, client_id).await {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::UnauthorizedClient)
            }
            other => panic!("expected unauthorized_client, got {:?}", other.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn a_matrix_class_client_still_starts_a_device_grant() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, matrix_client()).await;
        device_authorization_for(&db, client_id)
            .await
            .map(|_| ())
            .expect("a Matrix-class client starts the device-code grant as before");
    }

    /// The second way into the device grant: a code issued while the client was Matrix-class
    /// and redeemed after it became generic. The poll refuses it before recording or
    /// claiming anything, so no generic client is handed a Matrix session and the code stays
    /// as it was.
    #[tokio::test]
    async fn a_device_code_of_a_generic_client_is_never_redeemed() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, generic_client()).await;
        let device_code = format!("dvc_generic-redeem-{}", nonce());
        let mut entry = DeviceCodeEntry::new(
            &format!("GR-{}", nonce()),
            client_id.clone(),
            "openid".to_string(),
            Utc::now().timestamp(),
        );
        entry.status = DeviceCodeStatus::Approved;
        entry.did = Some(DID.to_string());
        db.set_device_code(&device_code, &entry, DEVICE_CODE_LIFETIME)
            .await
            .unwrap();

        let outcome = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated(),
            &db,
            None,
        )
        .await;

        match outcome {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::UnauthorizedClient)
            }
            Err(other) => panic!("expected unauthorized_client, got {other:?}"),
            Ok(_) => panic!("a generic client must never be handed a Matrix session"),
        }
        let (device_ref, stored) = db
            .get_device_code(&device_code)
            .await
            .unwrap()
            .expect("the refused code is left in place");
        assert_eq!(stored.status, DeviceCodeStatus::Approved);
        assert_eq!(stored.last_poll, None, "the refused poll recorded nothing");
        db.delete_device_code(&device_ref).await.ok();
    }

    /// RFC 8628 §3.2: `expires_in` is the lifetime of the device code. A poll answers
    /// for the code and never extends it, so a code polled every few seconds still
    /// expires when it was due. The user code is written once and never extended, so a
    /// code that outlives it can no longer be approved; it is only answered
    /// `authorization_pending` for as long as its client keeps polling.
    #[tokio::test]
    async fn polling_a_device_code_never_extends_its_lifetime() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, matrix_client()).await;
        let device_code = format!("dvc_lifetime-{}", nonce());
        let entry = DeviceCodeEntry::new(
            &format!("LT-{}", nonce()),
            client_id.clone(),
            "openid".to_string(),
            Utc::now().timestamp(),
        );
        // A code with 100 s of its lifetime left.
        db.set_device_code(&device_code, &entry, 100).await.unwrap();

        let outcome = token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated(),
            &db,
            None,
        )
        .await;
        match outcome {
            Err(CustomError::BadRequestToken(e)) => assert_eq!(
                e.error,
                CoreErrorResponseType::Extension("authorization_pending".to_string())
            ),
            Err(other) => panic!("expected authorization_pending, got {other:?}"),
            Ok(_) => panic!("a pending code issues nothing"),
        }

        let key = format!(
            "device_code/{}",
            siwx_oidc::db::tokens::digest(&device_code)
        );
        let left = db.ttl_raw(&key).await.unwrap();
        assert!(
            (1..=100).contains(&left),
            "the poll must leave the code's remaining lifetime alone; it now has {left} s"
        );
        db.del_raw(&key).await.ok();
    }

    // ---- a proposed device id must match [A-Za-z0-9._~+/-]{1,64} (PR #50 audit F1) ----

    /// The scope a client sends with a device id in it.
    fn device_scope(device: &str) -> String {
        format!("openid urn:matrix:client:api:* urn:matrix:client:device:{device}")
    }

    #[tokio::test]
    async fn authorize_refuses_a_device_id_with_a_comma() {
        let Some(outcome) = authorize_with(matrix_client(), &device_scope("X,Y")).await else {
            return;
        };
        assert_invalid_scope_redirect(outcome);
    }

    #[tokio::test]
    async fn authorize_refuses_an_overlong_device_id() {
        let Some(outcome) = authorize_with(matrix_client(), &device_scope(&"A".repeat(65))).await
        else {
            return;
        };
        assert_invalid_scope_redirect(outcome);
    }

    #[tokio::test]
    async fn authorize_still_accepts_plain_and_unreserved_device_ids() {
        for id in ["ABCDEFGHIJ", "a.b_c~d-e"] {
            let Some(outcome) = authorize_with(matrix_client(), &device_scope(id)).await else {
                return;
            };
            outcome.unwrap_or_else(|e| panic!("device id {id} must pass: {e:?}"));
        }
    }

    #[tokio::test]
    async fn sign_in_refuses_a_device_id_with_a_comma_before_any_homeserver_call() {
        let Some((result, code, log)) =
            sign_in_with(matrix_client(), &device_scope("X,Y"), Homeserver::default()).await
        else {
            return;
        };
        assert!(
            matches!(result, Err(CustomError::BadRequest(_))),
            "a comma in the proposed device id must be refused, got {result:?}"
        );
        assert!(code.is_none(), "no code is issued");
        assert!(log.is_empty(), "no homeserver call: {log:?}");
    }

    #[tokio::test]
    async fn device_authorization_refuses_a_device_id_with_a_comma() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client_id = store_client(&db, matrix_client()).await;
        let outcome = crate::device_auth::device_authorization(
            &delegated(),
            &db,
            crate::device_auth::DeviceAuthRequest {
                client_id,
                scope: Some(device_scope("X,Y")),
                login_hint: None,
            },
        )
        .await;
        match outcome {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error, CoreErrorResponseType::InvalidScope);
                assert_eq!(e.error_description, INVALID_DEVICE_ID_MSG);
            }
            other => panic!(
                "a comma in the proposed device id must be refused with invalid_scope, got {:?}",
                other.map(|_| ())
            ),
        }
    }

    // ---- GP-CLM-26 on the device-code grant (PR #50 audit F3) ----

    /// Redeem an approved device code for `did` whose scope proposes `device`.
    async fn redeem_device_code(
        db: &RedisClient,
        did: &str,
        device: &str,
    ) -> Result<SiwxTokenResponse, CustomError> {
        redeem_device_code_as(db, did, device, &format!("dvc_clm26-{}", nonce())).await
    }

    async fn redeem_device_code_as(
        db: &RedisClient,
        did: &str,
        device: &str,
        device_code: &str,
    ) -> Result<SiwxTokenResponse, CustomError> {
        redeem_device_code_with(db, did, device, device_code, &delegated()).await
    }

    async fn redeem_device_code_with(
        db: &RedisClient,
        did: &str,
        device: &str,
        device_code: &str,
        config: &Config,
    ) -> Result<SiwxTokenResponse, CustomError> {
        let client_id = store_client(db, matrix_client()).await;
        let device_code = device_code.to_string();
        let mut entry = DeviceCodeEntry::new(
            &format!("C26-{}", nonce()),
            client_id.clone(),
            device_scope(device),
            Utc::now().timestamp(),
        );
        entry.status = DeviceCodeStatus::Approved;
        entry.did = Some(did.to_string());
        db.set_device_code(&device_code, &entry, DEVICE_CODE_LIFETIME)
            .await
            .unwrap();
        token(
            TokenForm {
                code: None,
                client_id: Some(client_id),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(device_code),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            config,
            db,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn the_device_grant_refuses_a_pre_claim_device_id() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let did = format!("did:key:zDnClm26dc{}", Uuid::new_v4().simple());
        db.hset_for_test(
            &siwx_oidc::db::guest_invites::guest_account_key(&localpart_for(&did)),
            "pre_claim_devices",
            "OTHERDEV0,PRECLAIMDEV1",
        )
        .await;

        match redeem_device_code(&db, &did, "PRECLAIMDEV1").await {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error_description, PRE_CLAIM_DEVICE_REFUSED_MSG)
            }
            other => panic!(
                "a pre-claim device id must be refused, got {:?}",
                other.map(|_| ())
            ),
        }
        // The refusal is decided before the code is claimed, so a failed check (a Redis
        // error) never burns the code: the claim is still free afterwards.
        let code = format!("dvc_clm26-{}", nonce());
        assert!(redeem_device_code_as(&db, &did, "PRECLAIMDEV1", &code)
            .await
            .is_err());
        assert!(
            db.try_claim_device_code(&code).await.unwrap(),
            "a refused redemption must not consume the device code"
        );
        // A fresh id, a prefix of a listed id, and no proposal at all are not refused.
        for device in ["FRESHDEV99", "PRECLAIMDEV"] {
            redeem_device_code(&db, &did, device)
                .await
                .unwrap_or_else(|e| panic!("{device} must pass: {e:?}"));
        }
    }

    // ---- SS4 WP5: a deleted device id is refused at the token poll (flag 2, 8.1) ----

    fn delegated_flag2() -> Config {
        Config {
            refuse_deleted_device_ids: true,
            ..delegated()
        }
    }

    /// An approved device code whose scope proposes a deleted id, polled once with flag 2.
    async fn poll_deleted_device(
        db: &RedisClient,
    ) -> (String, Result<SiwxTokenResponse, CustomError>) {
        let did = format!("did:key:zDnSs4wp5dc{}", Uuid::new_v4().simple());
        db.plant_deleted_device_marker(&localpart_for(&did), "DELETEDDEV1", 60)
            .await
            .unwrap();
        let code = format!("dvc_ss4-{}", nonce());
        let first =
            redeem_device_code_with(db, &did, "DELETEDDEV1", &code, &delegated_flag2()).await;
        (code, first)
    }

    #[tokio::test]
    async fn device_code_poll_refused_400_invalid_scope_and_code_denied() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (code, first) = poll_deleted_device(&db).await;
        match first {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error.as_ref(), "invalid_scope");
                assert_eq!(e.error_description, DELETED_DEVICE_REFUSED_MSG);
            }
            other => panic!(
                "a deleted device id must be refused with invalid_scope, got {:?}",
                other.map(|_| ())
            ),
        }
        let (_, entry) = db
            .get_device_code(&code)
            .await
            .unwrap()
            .expect("the code is kept as denied until the client reads the denial");
        assert!(
            matches!(entry.status, DeviceCodeStatus::Denied),
            "the refused code is denied, never left approved: {:?}",
            entry.status
        );
    }

    #[tokio::test]
    async fn device_code_poll_after_refusal_is_access_denied() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (code, first) = poll_deleted_device(&db).await;
        assert!(first.is_err());
        // The next poll (past the interval) gets access_denied, never a token.
        let (dref, mut entry) = db.get_device_code(&code).await.unwrap().unwrap();
        entry.last_poll = None;
        db.update_device_code(&dref, &entry).await.unwrap();
        let second = token(
            TokenForm {
                code: None,
                client_id: Some(entry.client_id.clone()),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(code.clone()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            &delegated_flag2(),
            &db,
            None,
        )
        .await;
        match second {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error.as_ref(), "access_denied")
            }
            other => panic!(
                "the second poll must be access_denied, got {:?}",
                other.map(|_| ())
            ),
        }
    }

    #[tokio::test]
    async fn device_code_deleted_id_flag2_off_is_redeemed_as_today() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let did = format!("did:key:zDnSs4wp5off{}", Uuid::new_v4().simple());
        db.plant_deleted_device_marker(&localpart_for(&did), "DELETEDDEV1", 60)
            .await
            .unwrap();
        redeem_device_code(&db, &did, "DELETEDDEV1")
            .await
            .unwrap_or_else(|e| panic!("flag 2 off: redeemed as today: {e:?}"));
    }

    // ---- SS4 audit fix #1: no device-code grant without a Synapse device (flag 2, 8.27) ----

    /// A homeserver whose `upsert_device` answers 500 while `upsert_fails` is set; every
    /// other call is an empty 200. Records the device ids it was asked to upsert.
    #[derive(Default)]
    struct UpsertHomeserver {
        upsert_fails: std::sync::atomic::AtomicBool,
        upserts: Mutex<Vec<String>>,
        /// Every request that is not a `GET`: provisioning of any kind.
        writes: Mutex<Vec<String>>,
    }

    async fn upsert_homeserver_route(
        State(hs): State<Arc<UpsertHomeserver>>,
        method: axum::http::Method,
        uri: Uri,
        body: String,
    ) -> axum::response::Response {
        if method != axum::http::Method::GET {
            hs.writes
                .lock()
                .unwrap()
                .push(format!("{method} {}", uri.path()));
        }
        if uri.path().ends_with("/upsert_device") {
            hs.upserts.lock().unwrap().push(body);
            if hs.upsert_fails.load(std::sync::atomic::Ordering::SeqCst) {
                return (StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
            }
            return (StatusCode::CREATED, Json(serde_json::json!({}))).into_response();
        }
        (StatusCode::OK, Json(serde_json::json!({}))).into_response()
    }

    async fn upsert_homeserver() -> (Arc<UpsertHomeserver>, SynapseClient) {
        let hs = Arc::new(UpsertHomeserver::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .fallback(upsert_homeserver_route)
            .with_state(hs.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (hs, SynapseClient::new(&format!("http://{addr}"), "secret"))
    }

    /// Poll an approved device code once, as a client past its interval.
    async fn poll_device_code_against(
        db: &RedisClient,
        code: &str,
        config: &Config,
        synapse: &SynapseClient,
    ) -> Result<SiwxTokenResponse, CustomError> {
        let (dref, mut entry) = db.get_device_code(code).await.unwrap().unwrap();
        entry.last_poll = None;
        db.update_device_code(&dref, &entry).await.unwrap();
        token(
            TokenForm {
                code: None,
                client_id: Some(entry.client_id.clone()),
                client_secret: None,
                grant_type: CoreGrantType::DeviceCode,
                code_verifier: None,
                refresh_token: None,
                device_code: Some(code.to_string()),
                resource: None,
            },
            ClientCredentials::default(),
            &EcdsaSigningKey::generate(),
            config,
            db,
            Some(synapse),
        )
        .await
    }

    /// An approved device code proposing `device`, stored for a fresh DID.
    async fn approved_device_code(db: &RedisClient, device: &str) -> String {
        let client_id = store_client(db, matrix_client()).await;
        let code = format!("dvc_ss4fix1-{}", nonce());
        let mut entry = DeviceCodeEntry::new(
            &format!("F1-{}", nonce()),
            client_id,
            device_scope(device),
            Utc::now().timestamp(),
        );
        entry.status = DeviceCodeStatus::Approved;
        entry.did = Some(format!("did:key:zDnSs4fix1{}", Uuid::new_v4().simple()));
        db.set_device_code(&code, &entry, DEVICE_CODE_LIFETIME)
            .await
            .unwrap();
        code
    }

    /// Flag 2 on: a failed `upsert_device` answers the poll `temporarily_unavailable` and
    /// issues no grant; the code is released, so the next poll (the homeserver back) gets
    /// the token for the same device.
    #[tokio::test]
    async fn device_code_upsert_failure_flag2_on_is_temporarily_unavailable_no_grant() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (hs, synapse) = upsert_homeserver().await;
        hs.upsert_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let code = approved_device_code(&db, "DEVICE_A").await;

        match poll_device_code_against(&db, &code, &delegated_flag2(), &synapse).await {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error.as_ref(), "temporarily_unavailable");
            }
            Err(other) => panic!("expected temporarily_unavailable, got {other:?}"),
            Ok(_) => panic!("no grant may be issued without a Synapse device"),
        }
        assert_eq!(hs.upserts.lock().unwrap().len(), 1, "the upsert was tried");
        let (_, entry) = db
            .get_device_code(&code)
            .await
            .unwrap()
            .expect("the code is kept for a retry");
        assert_eq!(entry.status, DeviceCodeStatus::Approved);

        hs.upsert_fails
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let retried = poll_device_code_against(&db, &code, &delegated_flag2(), &synapse)
            .await
            .unwrap_or_else(|e| panic!("the released code is redeemed on retry: {e:?}"));
        let scope = serde_json::to_value(&retried).unwrap()["scope"].clone();
        assert!(
            scope
                .as_str()
                .is_some_and(|s| s.contains("urn:matrix:client:device:DEVICE_A")),
            "the retry is for the same device: {scope}"
        );
        assert_eq!(
            hs.upserts.lock().unwrap().len(),
            2,
            "the retry upserted the device"
        );
    }

    /// A code that names its account (`login_hint`) is redeemed only for that account.
    /// The approval routes refuse another account first; this is the check at the poll,
    /// for an identity the approval-time resolver and the grant's resolver read
    /// differently. An approved entry whose identity resolves to another account is
    /// answered `access_denied`, the code and its user-code mapping are deleted, and the
    /// homeserver sees no write at all. The same entry naming the identity's own account
    /// is redeemed, so the refusal is the check's and not a broken setup's.
    #[tokio::test]
    async fn a_hinted_device_code_is_not_redeemed_for_another_account() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (hs, synapse) = upsert_homeserver().await;
        let client_id = store_client(&db, matrix_client()).await;
        let did = format!("did:key:zDnHint{}", Uuid::new_v4().simple());
        let store = |expected: String| {
            let client_id = client_id.clone();
            let did = did.clone();
            let db = &db;
            async move {
                let code = format!("dvc_hint-{}", nonce());
                let user_code = format!("HINT-{}", nonce());
                let mut entry = DeviceCodeEntry::new(
                    &user_code,
                    client_id,
                    device_scope("DEVICE_A"),
                    Utc::now().timestamp(),
                );
                entry.status = DeviceCodeStatus::Approved;
                entry.did = Some(did);
                entry.expected_mxid = Some(expected);
                db.set_device_code(&code, &entry, DEVICE_CODE_LIFETIME)
                    .await
                    .unwrap();
                db.set_user_code_mapping(&user_code, &code, DEVICE_CODE_LIFETIME)
                    .await
                    .unwrap();
                (code, user_code)
            }
        };

        // Control: the account the identity signs in as redeems the code.
        let own = format!("@{}:example.org", localpart_for(&did));
        let (own_code, _) = store(own).await;
        poll_device_code_against(&db, &own_code, &delegated(), &synapse)
            .await
            .unwrap_or_else(|e| panic!("the named account must redeem its code: {e:?}"));
        let provisioned = hs.writes.lock().unwrap().len();
        assert!(provisioned > 0, "the control provisioned the device");

        // Another account is refused, and nothing more is written to the homeserver.
        let (code, user_code) = store(format!("@someone-else-{}:example.org", nonce())).await;
        match poll_device_code_against(&db, &code, &delegated(), &synapse).await {
            Err(CustomError::BadRequestToken(e)) => {
                assert_eq!(e.error.as_ref(), "access_denied")
            }
            other => panic!(
                "another account must be denied at the poll, got {:?}",
                other.map(|_| ())
            ),
        }
        assert!(
            db.get_device_code(&code).await.unwrap().is_none(),
            "the refused code is deleted"
        );
        assert!(
            db.get_device_code_by_user_code(&user_code)
                .await
                .unwrap()
                .is_none(),
            "its user-code mapping is deleted"
        );
        assert_eq!(
            hs.writes.lock().unwrap().len(),
            provisioned,
            "a refused redemption provisions nothing: {:?}",
            hs.writes.lock().unwrap()
        );
    }

    /// Flag 2 off: a failed upsert stays today's warning and the grant is issued.
    #[tokio::test]
    async fn device_code_upsert_failure_flag2_off_is_redeemed_as_today() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (hs, synapse) = upsert_homeserver().await;
        hs.upsert_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let code = approved_device_code(&db, "DEVICE_A").await;
        poll_device_code_against(&db, &code, &delegated(), &synapse)
            .await
            .unwrap_or_else(|e| panic!("flag 2 off: redeemed as today: {e:?}"));
    }
}

#[cfg(test)]
mod resource_binding_tests {
    //! Resource indicators (RFC 8707) and JWT access tokens (RFC 9068): a
    //! request that names a configured resource is bound to it, granted the
    //! resource's scopes only, and answered, at the exchange and at every
    //! refresh, with a JWT for that resource that verifies against the
    //! published key. Needs Redis.
    use super::client_binding_tests::{seed_client_with, unique, Registration, VERIFIER};
    use super::*;
    use crate::config::Config;
    use openidconnect::OAuth2TokenResponse;
    use p256::ecdsa::signature::Verifier;
    use siwx_oidc::db::grant::RefreshPeek;
    use siwx_oidc::signing::EcdsaSigningKey;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::http::HeaderValue;
    use headers::{HeaderMap, HeaderMapExt};

    const MCP: &str = "https://mcp.example.org/mcp";
    const MCP_ENTRY: &str =
        r#"{"uri":"https://mcp.example.org/mcp","scopes":["aqua:read","aqua:write"]}"#;

    fn resources() -> HashMap<String, String> {
        HashMap::from([("mcp".to_string(), MCP_ENTRY.to_string())])
    }

    fn registry() -> resource::Registry {
        resource::Registry::parse(&resources()).unwrap()
    }

    /// Delegated-auth mode (the deployment an MCP server sits next to) with the
    /// resource configured.
    fn matrix_with_mcp() -> Config {
        Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            resources: resources(),
            ..Config::default()
        }
    }

    fn generic_with_mcp() -> Config {
        Config {
            resources: resources(),
            ..Config::default()
        }
    }

    fn may_refresh() -> Option<Vec<CoreGrantType>> {
        Some(vec![
            CoreGrantType::AuthorizationCode,
            CoreGrantType::RefreshToken,
        ])
    }

    fn params(client_id: &str, scope: &str, resource: Option<&str>) -> AuthorizeParams {
        AuthorizeParams {
            client_id: client_id.into(),
            redirect_uri: RedirectUrl::new("https://example.com/cb".into()).unwrap(),
            scope: Scope::new(scope.to_string()),
            response_type: Some(CoreResponseType::Code),
            state: Some("st".into()),
            nonce: None,
            prompt: None,
            request_uri: None,
            request: None,
            code_challenge: Some(super::client_binding_tests::CHALLENGE.into()),
            code_challenge_method: Some("S256".into()),
            response_mode: None,
            resource: resource.map(str::to_string),
        }
    }

    /// A code `sign_in` issued for a request bound to `resource`.
    async fn seed_resource_code(
        db: &RedisClient,
        client_id: &str,
        scope: &str,
        resource: Option<&str>,
        class: ClientClass,
    ) -> String {
        let code = unique("rcode-");
        db.set_code(
            code.clone(),
            CodeEntry {
                exchange_count: 0,
                did: "did:key:zDnaExactCaseAgent".into(),
                nonce: None,
                client_id: client_id.into(),
                auth_time: Utc::now(),
                code_challenge: Some(super::client_binding_tests::CHALLENGE.into()),
                code_challenge_method: Some("S256".into()),
                device_id: None,
                localpart: Some(unique("localpart")),
                scope: Some(scope.to_string()),
                client_class: Some(class),
                resource: resource.map(str::to_string),
            },
        )
        .await
        .unwrap();
        code
    }

    async fn exchange(
        db: &RedisClient,
        config: &Config,
        key: &EcdsaSigningKey,
        client_id: &str,
        code: &str,
        form_resource: Option<&str>,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: Some(code.to_string()),
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::AuthorizationCode,
                code_verifier: Some(VERIFIER.to_string()),
                refresh_token: None,
                device_code: None,
                resource: form_resource.map(str::to_string),
            },
            ClientCredentials::default(),
            key,
            config,
            db,
            None,
        )
        .await
    }

    async fn refresh(
        db: &RedisClient,
        config: &Config,
        key: &EcdsaSigningKey,
        client_id: &str,
        refresh_token: &str,
    ) -> SiwxTokenResponse {
        token(
            TokenForm {
                code: None,
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(refresh_token.to_string()),
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            key,
            config,
            db,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("the refresh must succeed: {e:?}"))
    }

    fn segment(token: &str, i: usize) -> serde_json::Value {
        let part = token.split('.').nth(i).expect("a compact JWS");
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    /// The token is a JWT signed by `key`: header, claims, raw signature.
    fn verified_claims(key: &EcdsaSigningKey, token: &str) -> serde_json::Value {
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "a compact JWS, not an opaque token");
        let header = segment(token, 0);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "at+jwt");
        assert_eq!(header["kid"], key.kid());
        let raw = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let signature = p256::ecdsa::Signature::from_slice(&raw).expect("raw r||s");
        key.verifying_key()
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .expect("verifies with the published key");
        segment(token, 1)
    }

    fn error_code(e: &CustomError) -> String {
        match e {
            CustomError::BadRequestToken(t) => t.error.as_ref().to_string(),
            other => panic!("not a token error: {other:?}"),
        }
    }

    fn redirect_params(e: &CustomError) -> HashMap<String, String> {
        match e {
            CustomError::Redirect(url) => Url::parse(url)
                .unwrap()
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
            other => panic!("not a redirect: {other:?}"),
        }
    }

    #[tokio::test]
    async fn authorize_refuses_an_unknown_resource_with_invalid_target() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let refused = authorize_bound(
            params(&client, "aqua:read", Some("https://other.example.org/mcp")),
            &db,
            &registry(),
        )
        .await
        .expect_err("not a configured resource");
        let q = redirect_params(&refused);
        assert_eq!(q["error"], "invalid_target");
        assert_eq!(q["state"], "st");
        // The trailing-slash spelling is another resource.
        let refused = authorize_bound(
            params(&client, "aqua:read", Some("https://mcp.example.org/mcp/")),
            &db,
            &registry(),
        )
        .await
        .expect_err("exact match");
        assert_eq!(redirect_params(&refused)["error"], "invalid_target");
        // With no resource configured at all (the test-only `authorize`), the
        // same refusal.
        let refused = authorize(params(&client, "aqua:read", Some(MCP)), &db)
            .await
            .expect_err("no registry");
        assert_eq!(redirect_params(&refused)["error"], "invalid_target");
    }

    #[tokio::test]
    async fn authorize_refuses_a_resource_request_that_asks_for_none_of_its_scopes() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        for scope in ["openid", "openid offline_access", "files:read"] {
            let refused = authorize_bound(params(&client, scope, Some(MCP)), &db, &registry())
                .await
                .expect_err(scope);
            let q = redirect_params(&refused);
            assert_eq!(q["error"], "invalid_scope", "{scope}");
            assert_eq!(q["state"], "st");
        }
    }

    #[tokio::test]
    async fn authorize_binds_the_resource_to_the_session_and_needs_no_openid() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let (url, cookie) = authorize_bound(
            params(&client, "aqua:read offline_access", Some(MCP)),
            &db,
            &registry(),
        )
        .await
        .expect("a request for the resource's scopes needs no openid");
        assert!(url.starts_with("/?"), "the login page: {url}");
        let session = db
            .get_session(cookie.value().to_string())
            .await
            .unwrap()
            .expect("authorize stores the session");
        let request = session.request.expect("bound");
        assert_eq!(request.resource.as_deref(), Some(MCP));
        assert_eq!(request.scope.as_deref(), Some("aqua:read offline_access"));
        // Without a resource the openid rule stands.
        let refused = authorize_bound(params(&client, "aqua:read", None), &db, &registry())
            .await
            .expect_err("no openid, no matrix scope, no resource");
        assert!(matches!(refused, CustomError::Other(_)), "{refused:?}");
    }

    #[tokio::test]
    async fn a_resource_code_is_exchanged_for_a_jwt_for_that_resource_and_no_id_token() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        for (config, class) in [
            (matrix_with_mcp(), ClientClass::Matrix),
            (generic_with_mcp(), ClientClass::Matrix),
        ] {
            let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
            // `openid` and a foreign scope are dropped; the resource's order wins.
            let code = seed_resource_code(
                &db,
                &client,
                "openid aqua:write aqua:read offline_access urn:matrix:client:api:*",
                Some(MCP),
                class,
            )
            .await;
            let response = exchange(&db, &config, &key, &client, &code, None)
                .await
                .unwrap_or_else(|e| panic!("the exchange must succeed: {e:?}"));
            assert!(
                response.extra_fields().id_token().is_none(),
                "a token for a resource comes with no ID token"
            );
            let claims = verified_claims(&key, response.access_token().secret());
            assert_eq!(claims["iss"], Config::default().base_url.as_str());
            assert_eq!(claims["sub"], "did:key:zDnaExactCaseAgent");
            assert_eq!(claims["aud"], MCP);
            assert_eq!(claims["client_id"], client);
            assert_eq!(claims["scope"], "aqua:read aqua:write offline_access");
            let iat = claims["iat"].as_i64().unwrap();
            assert_eq!(
                claims["exp"].as_i64().unwrap(),
                iat + ACCESS_TOKEN_TTL as i64
            );
            assert!(claims["jti"].as_str().is_some_and(|j| !j.is_empty()));
            assert!(claims.get("sid").is_none() && claims.get("nonce").is_none());
            // The response names the granted scope, which differs from the request.
            let reported: Vec<&str> = response
                .scopes()
                .expect("the scope differs, so it is named")
                .iter()
                .map(|s| s.as_str())
                .collect();
            assert_eq!(reported, ["aqua:read", "aqua:write", "offline_access"]);
            assert_eq!(
                response.expires_in().map(|d| d.as_secs()),
                Some(ACCESS_TOKEN_TTL)
            );
            // The grant behind it: oidc kind, no device, the resource recorded, and
            // its opaque access token never handed out (the JWT is not it).
            let rt = response
                .refresh_token()
                .expect("offline_access was granted")
                .secret()
                .clone();
            let RefreshPeek::Grant(grant) = db.peek_refresh_token(&rt).await.unwrap() else {
                panic!("a grant")
            };
            assert_eq!(grant.kind, GrantKind::Oidc);
            assert_eq!(grant.device_id, "");
            assert_eq!(grant.resource.as_deref(), Some(MCP));
            assert_eq!(grant.scope, "aqua:read aqua:write offline_access");
            assert_eq!(grant.client_id, client);
            assert!(
                db.lookup_access_token(response.access_token().secret())
                    .await
                    .unwrap()
                    .is_none(),
                "the JWT is not a stored token"
            );
        }
    }

    #[tokio::test]
    async fn a_resource_code_names_its_resource_at_the_token_endpoint_or_none() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let config = matrix_with_mcp();
        let client = seed_client_with(&db, Registration::Public, None).await;
        // Another resource: refused, and the code is spent (single use).
        let code =
            seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Matrix).await;
        let refused = exchange(
            &db,
            &config,
            &key,
            &client,
            &code,
            Some("https://other.example.org/mcp"),
        )
        .await
        .expect_err("another resource");
        assert_eq!(error_code(&refused), "invalid_target");
        // The same resource: issued.
        let code =
            seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Matrix).await;
        let response = exchange(&db, &config, &key, &client, &code, Some(MCP))
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            verified_claims(&key, response.access_token().secret())["aud"],
            MCP
        );
        assert!(response.scopes().is_none(), "granted exactly as requested");
        // A resource named for a code that named none: refused.
        let code = seed_resource_code(&db, &client, "openid", None, ClientClass::Matrix).await;
        let refused = exchange(&db, &config, &key, &client, &code, Some(MCP))
            .await
            .expect_err("the code was not issued for a resource");
        assert_eq!(error_code(&refused), "invalid_target");
    }

    #[tokio::test]
    async fn a_resource_removed_from_the_configuration_is_refused_at_the_exchange() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let client = seed_client_with(&db, Registration::Public, None).await;
        let code =
            seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Matrix).await;
        let without = Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            ..Config::default()
        };
        let refused = exchange(&db, &without, &key, &client, &code, None)
            .await
            .expect_err("no longer configured");
        assert_eq!(error_code(&refused), "invalid_target");
        // A class change since sign_in is still the class refusal.
        let code =
            seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Generic).await;
        let refused = exchange(&db, &matrix_with_mcp(), &key, &client, &code, None)
            .await
            .expect_err("issued to a generic-class client, presented by a Matrix-class one");
        assert_eq!(error_code(&refused), "invalid_grant");
    }

    #[tokio::test]
    async fn a_resource_grant_refreshes_into_a_new_jwt_for_the_same_resource() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let config = matrix_with_mcp();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let code = seed_resource_code(
            &db,
            &client,
            "aqua:read offline_access",
            Some(MCP),
            ClientClass::Matrix,
        )
        .await;
        let first = exchange(&db, &config, &key, &client, &code, None)
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
        let first_claims = verified_claims(&key, first.access_token().secret());
        let rt = first.refresh_token().unwrap().secret().clone();

        let second = refresh(&db, &config, &key, &client, &rt).await;
        let claims = verified_claims(&key, second.access_token().secret());
        assert_eq!(claims["aud"], MCP);
        assert_eq!(claims["sub"], first_claims["sub"]);
        assert_eq!(claims["client_id"], client);
        assert_eq!(claims["scope"], "aqua:read offline_access");
        assert_ne!(claims["jti"], first_claims["jti"]);
        let iat = claims["iat"].as_i64().unwrap();
        let exp = claims["exp"].as_i64().unwrap();
        assert!(exp > iat && exp - iat <= ACCESS_TOKEN_TTL as i64);
        assert_eq!(
            second.expires_in().map(|d| d.as_secs() as i64),
            Some(exp - iat),
            "expires_in counts to the token's exp"
        );
        assert!(second.refresh_token().is_some(), "rotated");
        assert!(second.extra_fields().id_token().is_none());
        // A replay of the previous refresh token (the lost-response grace) is
        // answered with a token of its own for the same remaining lifetime.
        let replayed = refresh(&db, &config, &key, &client, &rt).await;
        let replayed_claims = verified_claims(&key, replayed.access_token().secret());
        assert_eq!(replayed_claims["aud"], MCP);
        assert_eq!(replayed_claims["exp"], claims["exp"]);
        assert_ne!(replayed_claims["jti"], claims["jti"]);
        assert_eq!(
            replayed.refresh_token().unwrap().secret(),
            second.refresh_token().unwrap().secret()
        );
    }

    #[tokio::test]
    async fn an_ordinary_exchange_still_hands_out_an_opaque_token_and_an_id_token() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let code = seed_resource_code(&db, &client, "openid", None, ClientClass::Matrix).await;
        let response = exchange(&db, &matrix_with_mcp(), &key, &client, &code, None)
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(response.extra_fields().id_token().is_some());
        let access = response.access_token().secret();
        assert!(access.starts_with("mat_"), "opaque, as before: {access}");
        let grant = db
            .lookup_access_token(access)
            .await
            .unwrap()
            .expect("stored")
            .grant;
        assert_eq!(grant.resource, None);
    }

    #[test]
    fn discovery_lists_the_resources_scopes_once() {
        let two = Config {
            resources: HashMap::from([
                ("mcp".to_string(), MCP_ENTRY.to_string()),
                (
                    "files".to_string(),
                    r#"{"uri":"https://files.example.org","scopes":["aqua:read","files:write"]}"#
                        .to_string(),
                ),
            ]),
            ..Config::default()
        };
        let value = provider_metadata_value(&two, true).unwrap();
        let scopes: Vec<&str> = value["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        for scope in ["openid", "aqua:read", "aqua:write", "files:write"] {
            assert_eq!(
                scopes.iter().filter(|s| **s == scope).count(),
                1,
                "{scope} listed once: {scopes:?}"
            );
        }
        let none = provider_metadata_value(&Config::default(), true).unwrap();
        assert!(!none["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str() == Some("aqua:read")));
    }

    /// The exchange table: a resource code is an `oidc` grant with no device for
    /// the resource, in both modes and for either class, as long as the class
    /// matches; the resource's grant rule decides the scope.
    #[test]
    fn exchange_issuance_bound_puts_the_resource_row_in_front_of_the_table() {
        let registry = registry();
        let client = |class: ClientClass| ClientEntry {
            class,
            ..ClientEntry::new(
                "s",
                SiwxClientMetadata::new(
                    vec![RedirectUrl::new("https://example.com/cb".into()).unwrap()],
                    LogoutClientMetadata::default(),
                ),
                None,
            )
        };
        let code = |class: ClientClass, scope: &str, resource: Option<&str>| CodeEntry {
            exchange_count: 0,
            did: "did:key:zDna".into(),
            nonce: None,
            client_id: "c".into(),
            auth_time: Utc::now(),
            code_challenge: None,
            code_challenge_method: None,
            device_id: Some("SIWX_X".into()),
            localpart: None,
            scope: Some(scope.to_string()),
            client_class: Some(class),
            resource: resource.map(str::to_string),
        };
        for delegated in [true, false] {
            for class in [ClientClass::Matrix, ClientClass::Generic] {
                let issuance = exchange_issuance_bound(
                    delegated,
                    &client(class),
                    &code(class, "aqua:write openid", Some(MCP)),
                    &registry,
                )
                .unwrap();
                assert_eq!(
                    issuance,
                    Issuance {
                        kind: GrantKind::Oidc,
                        device_id: String::new(),
                        scope: "aqua:write".into(),
                        refresh_token: false,
                        report_scope: true,
                        resource: Some(MCP.into()),
                    },
                    "delegated={delegated} class={class:?}: the device on the code is ignored"
                );
            }
        }
        // Class mismatch: refused like any other.
        let err = exchange_issuance_bound(
            true,
            &client(ClientClass::Generic),
            &code(ClientClass::Matrix, "aqua:read", Some(MCP)),
            &registry,
        )
        .unwrap_err();
        assert_eq!(error_code(&err), "invalid_grant");
        // Not configured, or nothing of the resource's asked for: invalid_target.
        for (reg, scope) in [
            (resource::Registry::default(), "aqua:read"),
            (registry.clone(), "openid"),
        ] {
            let err = exchange_issuance_bound(
                true,
                &client(ClientClass::Matrix),
                &code(ClientClass::Matrix, scope, Some(MCP)),
                &reg,
            )
            .unwrap_err();
            assert_eq!(error_code(&err), "invalid_target");
        }
        // No resource: the ordinary table, unchanged.
        let ordinary = exchange_issuance_bound(
            true,
            &client(ClientClass::Matrix),
            &code(ClientClass::Matrix, "openid", None),
            &registry,
        )
        .unwrap();
        assert_eq!(ordinary.kind, GrantKind::MatrixDevice);
        assert_eq!(ordinary.device_id, "SIWX_X");
        assert_eq!(ordinary.resource, None);
    }

    // -- Receiver rules: named apps, existing accounts, the sentence --------

    const SERVER: &str = "example.org";

    fn receiver_entry(apps: &[&str], existing: bool, sentence: Option<&str>) -> String {
        let mut entry = serde_json::json!({"uri": MCP, "scopes": ["aqua:read"], "apps": apps});
        if existing {
            entry["account"] = "existing".into();
        }
        if let Some(sentence) = sentence {
            entry["sentence"] = sentence.into();
        }
        entry.to_string()
    }

    fn with_receiver(entry: String) -> Config {
        Config {
            mas_shared_secret: Some("shared-secret".to_string()),
            matrix_server_name: Some(SERVER.to_string()),
            resources: HashMap::from([("mcp".to_string(), entry)]),
            ..Config::default()
        }
    }

    fn registry_of(config: &Config) -> resource::Registry {
        resource::Registry::parse(&config.resources).unwrap()
    }

    fn answer(url: &str, fragment: bool) -> HashMap<String, String> {
        let url = Url::parse(url).unwrap();
        let part = if fragment {
            assert!(url.query().is_none(), "{url}");
            url.fragment()
        } else {
            assert!(url.fragment().is_none(), "{url}");
            url.query()
        };
        url::form_urlencoded::parse(part.unwrap_or_default().as_bytes())
            .into_owned()
            .collect()
    }

    fn redirect_of(e: &CustomError) -> &str {
        match e {
            CustomError::Redirect(url) => url,
            other => panic!("not a redirect: {other:?}"),
        }
    }

    #[tokio::test]
    async fn authorize_refuses_an_app_the_receiver_does_not_name() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let listed = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let other = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&listed], false, None));
        let registry = registry_of(&config);
        for fragment in [false, true] {
            let ask = |client: &str, scope: &str, uri: &str| {
                let mut p = params(client, scope, Some(uri));
                p.response_mode = fragment.then(|| "fragment".to_string());
                p
            };
            for (client, scope, uri, error) in [
                (&other, "aqua:read", MCP, "unauthorized_client"),
                (
                    &listed,
                    "aqua:read",
                    "https://other.example.org",
                    "invalid_target",
                ),
                (&listed, "openid", MCP, "invalid_scope"),
            ] {
                let refused = authorize_bound(ask(client, scope, uri), &db, &registry)
                    .await
                    .expect_err(error);
                let got = answer(redirect_of(&refused), fragment);
                assert_eq!(got["error"], error);
                assert_eq!(got["state"], "st");
            }
            authorize_bound(ask(&listed, "aqua:read", MCP), &db, &registry)
                .await
                .expect("a named app goes on");
        }
    }

    #[tokio::test]
    async fn the_exchange_refuses_an_app_taken_out_since_the_code() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let code =
            seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Matrix).await;
        let config = with_receiver(receiver_entry(&["somebody-else"], false, None));
        let refused = exchange(&db, &config, &key, &client, &code, None)
            .await
            .expect_err("no longer named");
        assert_eq!(error_code(&refused), "invalid_target");
    }

    async fn try_refresh(
        db: &RedisClient,
        config: &Config,
        key: &EcdsaSigningKey,
        client_id: &str,
        refresh_token: &str,
    ) -> Result<SiwxTokenResponse, CustomError> {
        token(
            TokenForm {
                code: None,
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(refresh_token.to_string()),
                device_code: None,
                resource: None,
            },
            ClientCredentials::default(),
            key,
            config,
            db,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn a_renewal_the_settings_no_longer_allow_leaves_the_ticket_as_it_is() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let config = matrix_with_mcp();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let code = seed_resource_code(
            &db,
            &client,
            "aqua:read offline_access",
            Some(MCP),
            ClientClass::Matrix,
        )
        .await;
        let first = exchange(&db, &config, &key, &client, &code, None)
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(verified_claims(&key, first.access_token().secret())
            .get("matrix_account")
            .is_none());
        let rt = first.refresh_token().unwrap().secret().clone();

        let not_named = with_receiver(receiver_entry(&["somebody-else"], false, None));
        let refused = try_refresh(&db, &not_named, &key, &client, &rt)
            .await
            .expect_err("the app is no longer named");
        assert_eq!(error_code(&refused), "unauthorized_client");
        let removed = Config {
            resources: HashMap::new(),
            ..matrix_with_mcp()
        };
        let refused = try_refresh(&db, &removed, &key, &client, &rt)
            .await
            .expect_err("the receiver is no longer in the settings");
        assert_eq!(error_code(&refused), "invalid_target");

        // Not rotated: the same ticket works once the entry is back, and gives a new one.
        let again = refresh(&db, &config, &key, &client, &rt).await;
        assert_ne!(again.refresh_token().unwrap().secret(), &rt);
        assert!(verified_claims(&key, again.access_token().secret())
            .get("matrix_account")
            .is_none());
    }

    #[tokio::test]
    async fn the_pass_of_an_existing_account_receiver_names_the_chat_account() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&client], true, Some("Let {app} in?")));
        let code = seed_resource_code(
            &db,
            &client,
            "aqua:read offline_access",
            Some(MCP),
            ClientClass::Matrix,
        )
        .await;
        let first = exchange(&db, &config, &key, &client, &code, None)
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
        let claims = verified_claims(&key, first.access_token().secret());
        let account = claims["matrix_account"]
            .as_str()
            .expect("named")
            .to_string();
        assert!(account.starts_with("@localpart"), "{account}");
        assert!(account.ends_with(":example.org"), "{account}");
        assert!(claims.get("mxid").is_none());
        let rt = first.refresh_token().unwrap().secret().clone();
        let second = refresh(&db, &config, &key, &client, &rt).await;
        let claims = verified_claims(&key, second.access_token().secret());
        assert_eq!(claims["matrix_account"], account.as_str());
    }

    /// Why the homeserver refuses a pass: introspection never calls it active and
    /// `/userinfo` refuses it, with and without `matrix_account`.
    #[tokio::test]
    async fn a_pass_is_inactive_at_introspection_and_refused_at_userinfo() {
        use axum::extract::{Form, State};
        use axum_extra::TypedHeader;
        use headers::{authorization::Bearer, Authorization};

        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        for existing in [false, true] {
            let config = with_receiver(receiver_entry(&[&client], existing, Some("Let {app} in?")));
            let code =
                seed_resource_code(&db, &client, "aqua:read", Some(MCP), ClientClass::Matrix).await;
            let issued = exchange(&db, &config, &key, &client, &code, None)
                .await
                .unwrap_or_else(|e| panic!("{e:?}"));
            let pass = issued.access_token().secret().clone();
            assert_eq!(
                verified_claims(&key, &pass).get("matrix_account").is_some(),
                existing
            );

            let Json(introspected) = crate::introspect::introspect(
                State(crate::axum_lib::IntrospectState {
                    mas_shared_secret: config.mas_shared_secret.clone(),
                    redis_client: db.clone(),
                }),
                Some(TypedHeader(Authorization::bearer("shared-secret").unwrap())),
                Form(crate::introspect::IntrospectForm {
                    token: pass.clone(),
                    token_type_hint: None,
                    client_id: None,
                    client_secret: None,
                }),
            )
            .await
            .expect("introspection answers");
            assert_eq!(introspected, serde_json::json!({"active": false}));

            let refused = userinfo(
                &config,
                &key,
                Some(Authorization::<Bearer>::bearer(&pass).unwrap().0),
                UserInfoPayload { access_token: None },
                &db,
            )
            .await
            .err()
            .expect("/userinfo refuses a pass");
            assert!(
                matches!(refused, CustomError::InvalidToken(_)),
                "{refused:?}"
            );
        }
    }

    /// A homeserver that records every request; `account`: whether every localpart is
    /// taken; `broken`: every request fails.
    async fn chat_server(account: bool, broken: bool) -> (Arc<Mutex<Vec<String>>>, SynapseClient) {
        use axum::http::{Method, StatusCode, Uri};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            log.lock().unwrap().push(format!("{method} {}", uri.path()));
            async move {
                let (status, body) = if broken {
                    (StatusCode::INTERNAL_SERVER_ERROR, "{}")
                } else if uri.path().ends_with("is_localpart_available") && account {
                    (StatusCode::BAD_REQUEST, r#"{"errcode":"M_USER_IN_USE"}"#)
                } else if uri.path().ends_with("query_user") {
                    (StatusCode::NOT_FOUND, "{}")
                } else {
                    (StatusCode::OK, "{}")
                };
                (status, body)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("homeserver") });
        (
            seen,
            SynapseClient::new(&format!("http://{addr}"), "secret"),
        )
    }

    /// A login session of `client_id` bound to the receiver, its key already proven.
    async fn proven_session(db: &RedisClient, client_id: &str, fragment: bool) -> (String, String) {
        let session_id = unique("rsess-");
        let secret = unique("secret-");
        let mut request = bound_test_request(client_id);
        request.redirect_uri = "https://example.com/cb".into();
        request.response_mode = fragment.then(|| "fragment".to_string());
        request.scope = Some("aqua:read".into());
        request.resource = Some(MCP.into());
        db.set_session(
            session_id.clone(),
            SessionEntry {
                siwe_nonce: "n".into(),
                secret: secret.clone(),
                signin_count: 0,
                verified_did: Some(unique("did:key:zDnRECEIVER")),
                request: Some(request),
                guest_id: None,
            },
        )
        .await
        .unwrap();
        (session_id, secret)
    }

    fn cookie_header(value: &str) -> headers::Cookie {
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_str(value).unwrap());
        headers.typed_get::<headers::Cookie>().unwrap()
    }

    /// The cookies of a session whose page was told the sentence.
    fn told_cookies(session: &str, secret: &str) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={session}; siwx_told={}",
            told_value(secret)
        )
    }

    async fn finish(
        db: &RedisClient,
        config: &Config,
        synapse: Option<&SynapseClient>,
        cookies: &str,
    ) -> Result<SignInOutcome, CustomError> {
        sign_in(
            &Url::parse("https://example.com").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header(cookies),
            db,
            synapse,
            Some(SERVER),
            None,
            Some(config),
        )
        .await
    }

    #[tokio::test]
    async fn an_existing_account_receiver_makes_no_account() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&client], true, Some("Let {app} in?")));
        for fragment in [false, true] {
            for (account, broken, error) in [
                (false, false, Some("no_account")),
                (false, true, Some("temporarily_unavailable")),
                (true, false, None),
            ] {
                let (seen, synapse) = chat_server(account, broken).await;
                let (session, secret) = proven_session(&db, &client, fragment).await;
                let cookies = told_cookies(&session, &secret);
                let result = finish(&db, &config, Some(&synapse), &cookies).await;
                match error {
                    Some(error) => {
                        let refused = result.expect_err(error);
                        let got = answer(redirect_of(&refused), fragment);
                        assert_eq!(got["error"], error);
                        assert!(!got.contains_key("code"));
                    }
                    None => {
                        let url = result.unwrap_or_else(|e| panic!("{e:?}")).redirect_url;
                        assert!(answer(url.as_str(), fragment).contains_key("code"));
                    }
                }
                let seen = seen.lock().unwrap().clone();
                assert!(!seen.is_empty());
                assert!(seen.iter().all(|r| r.starts_with("GET ")), "{seen:?}");
            }
            // No client for the homeserver: never "no account".
            let (session, secret) = proven_session(&db, &client, fragment).await;
            let cookies = told_cookies(&session, &secret);
            let refused = finish(&db, &config, None, &cookies)
                .await
                .expect_err("nobody to ask");
            assert_eq!(
                answer(redirect_of(&refused), fragment)["error"],
                "temporarily_unavailable"
            );
        }
    }

    #[tokio::test]
    async fn a_receiver_with_a_sentence_gets_a_code_only_for_a_session_that_was_told_it() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&client], false, Some("Let {app} in?")));
        let (session, secret) = proven_session(&db, &client, false).await;
        let (_, other_secret) = proven_session(&db, &client, false).await;
        let session_cookie = format!("{SESSION_COOKIE_NAME}={session}");
        for cookies in [
            session_cookie.clone(),
            format!("{session_cookie}; siwx_told={}", told_value(&other_secret)),
        ] {
            let refused = finish(&db, &config, None, &cookies)
                .await
                .expect_err("not told");
            let got = answer(redirect_of(&refused), false);
            assert_eq!(got["error"], "temporarily_unavailable");
            assert!(!got.contains_key("code"));
        }
        let cookies = format!("{session_cookie}; siwx_told={}", told_value(&secret));
        let url = finish(&db, &config, None, &cookies)
            .await
            .unwrap_or_else(|e| panic!("the session was not spent: {e:?}"))
            .redirect_url;
        assert!(answer(url.as_str(), false).contains_key("code"));

        // A receiver without a sentence never needs the cookie.
        let config = with_receiver(receiver_entry(&[&client], false, None));
        let (session, _) = proven_session(&db, &client, false).await;
        finish(
            &db,
            &config,
            None,
            &format!("{SESSION_COOKIE_NAME}={session}"),
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    }

    /// A homeserver on which every account exists and is deactivated.
    async fn deactivated_chat_server() -> SynapseClient {
        use axum::http::{StatusCode, Uri};
        let app = axum::Router::new().fallback(|uri: Uri| async move {
            if uri.path().ends_with("is_localpart_available") {
                let taken = r#"{"errcode":"M_USER_IN_USE"}"#.to_string();
                (StatusCode::BAD_REQUEST, taken)
            } else {
                let user = serde_json::json!({"user_id": format!("@x:{SERVER}"),
                    "display_name": null, "avatar_url": null,
                    "is_suspended": false, "is_deactivated": true});
                (StatusCode::OK, user.to_string())
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("homeserver") });
        SynapseClient::new(&format!("http://{addr}"), "secret")
    }

    #[tokio::test]
    async fn a_closed_account_at_an_existing_account_receiver_goes_back_to_the_app() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&client], true, Some("Let {app} in?")));
        let synapse = deactivated_chat_server().await;
        for fragment in [false, true] {
            let (session, secret) = proven_session(&db, &client, fragment).await;
            let cookies = told_cookies(&session, &secret);
            let refused = finish(&db, &config, Some(&synapse), &cookies)
                .await
                .expect_err("a closed account");
            let got = answer(redirect_of(&refused), fragment);
            assert_eq!(got["error"], "access_denied");
            assert_eq!(got["state"], bound_test_request(&client).state);
            assert!(!got.contains_key("code"));
        }
    }

    #[tokio::test]
    async fn early_errors_of_a_request_with_a_resource_respect_response_mode() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        type Change = fn(&mut AuthorizeParams);
        let cases: [(&str, Change); 6] = [
            ("request_uri_not_supported", |p| {
                p.state = None;
                p.request_uri = Some(openidconnect::RequestUrl::new("urn:x".into()).unwrap());
            }),
            ("request_not_supported", |p| {
                p.state = None;
                p.request = Some("x".parse().unwrap());
            }),
            ("invalid_request", |p| p.state = None),
            ("interaction_required", |p| {
                p.prompt = Some(CoreAuthPrompt::None)
            }),
            ("invalid_request", |p| p.response_type = None),
            ("unsupported_response_type", |p| {
                p.response_type = Some(CoreResponseType::IdToken)
            }),
        ];
        for (error, change) in cases {
            for (resource, mode, fragment) in [
                (Some(MCP), Some("fragment"), true),
                (Some(MCP), Some("query"), false),
                (None, Some("fragment"), false),
            ] {
                let mut request = params(&client, "openid", resource);
                request.response_mode = mode.map(str::to_string);
                change(&mut request);
                let refused = authorize_bound(request, &db, &registry())
                    .await
                    .expect_err(error);
                assert_eq!(answer(redirect_of(&refused), fragment)["error"], error);
            }
        }
        // Without a resource the answer is what it always was.
        let mut request = params(&client, "openid", None);
        request.prompt = Some(CoreAuthPrompt::None);
        request.response_mode = Some("fragment".into());
        let refused = authorize_bound(request, &db, &registry())
            .await
            .expect_err("prompt=none");
        assert_eq!(
            redirect_of(&refused),
            "https://example.com/cb?state=st&error=interaction_required"
        );
    }

    #[tokio::test]
    async fn the_settings_of_the_moment_decide_at_the_sign_in() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let named = with_receiver(receiver_entry(&[&client], true, Some("Let {app} in?")));
        let removed = Config {
            resources: HashMap::new(),
            ..with_receiver(String::new())
        };
        let not_named = with_receiver(receiver_entry(&["somebody-else"], true, Some("?")));
        for fragment in [false, true] {
            for (config, error) in [
                (&removed, "invalid_target"),
                (&not_named, "unauthorized_client"),
            ] {
                let (seen, synapse) = chat_server(true, false).await;
                let (session, secret) = proven_session(&db, &client, fragment).await;
                let cookies = told_cookies(&session, &secret);
                let refused = finish(&db, config, Some(&synapse), &cookies)
                    .await
                    .expect_err(error);
                let got = answer(redirect_of(&refused), fragment);
                assert_eq!(got["error"], error);
                assert!(!got.contains_key("code"));
                assert!(seen.lock().unwrap().is_empty());

                // The session was not spent: it finishes once the entry is back.
                let url = finish(&db, &named, Some(&synapse), &cookies)
                    .await
                    .unwrap_or_else(|e| panic!("{e:?}"))
                    .redirect_url;
                assert!(answer(url.as_str(), fragment).contains_key("code"));
            }
        }
    }

    /// Without delegated auth the Matrix refresh endpoint serves every grant but a
    /// receiver's, which is renewed at `/token`.
    #[tokio::test]
    async fn a_receivers_ticket_is_renewed_at_token_and_not_at_the_matrix_endpoint() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let key = EcdsaSigningKey::generate();
        let config = generic_with_mcp();
        for (resource, scope, at_matrix) in [
            (Some(MCP), "aqua:read offline_access", false),
            (None, "openid offline_access", true),
        ] {
            let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
            let code = seed_resource_code(&db, &client, scope, resource, ClientClass::Matrix).await;
            let first = exchange(&db, &config, &key, &client, &code, None)
                .await
                .unwrap_or_else(|e| panic!("{e:?}"));
            let rt = first.refresh_token().unwrap().secret().clone();
            let response = crate::compat::refresh(
                axum::extract::State(crate::compat::CompatState::new(db.clone(), None, &config)),
                axum::Json(crate::compat::RefreshRequest {
                    refresh_token: rt.clone(),
                }),
            )
            .await;
            let response = axum::response::IntoResponse::into_response(response);
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if at_matrix {
                assert_eq!(status, 200, "{body}");
            } else {
                assert_eq!(status, 401, "{body}");
                assert_eq!(body["error"], "Invalid refresh token");
                let again = refresh(&db, &config, &key, &client, &rt).await;
                assert_ne!(again.refresh_token().unwrap().secret(), &rt);
            }
        }
    }

    #[tokio::test]
    async fn the_sign_in_page_is_told_the_app_and_the_sentence() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let client = seed_client_with(&db, Registration::Public, may_refresh()).await;
        let config = with_receiver(receiver_entry(&[&client], true, Some("Let {app} in?")));
        let (session, secret) = proven_session(&db, &client, false).await;
        let cookies = cookie_header(&format!("{SESSION_COOKIE_NAME}={session}"));
        let (headers, body) = sign_in_request(Some(&cookies), &db, &config).await.unwrap();
        // The client registered no name: the host of its return address stands for it.
        assert_eq!(
            serde_json::to_value(&body.0).unwrap(),
            serde_json::json!({"app": "example.com", "receiver":
                {"sentence": "Let example.com in?", "account": "existing"}})
        );
        assert_eq!(headers["cache-control"], "no-store");
        let cookie = headers["set-cookie"].to_str().unwrap();
        assert_eq!(
            cookie,
            format!(
                "siwx_told={}; Max-Age=300; Path=/sign_in; HttpOnly; SameSite=Strict",
                told_value(&secret)
            )
        );

        // A receiver without a sentence, and an ordinary request: no cookie.
        let config = with_receiver(receiver_entry(&[&client], false, None));
        let (headers, body) = sign_in_request(Some(&cookies), &db, &config).await.unwrap();
        assert_eq!(
            serde_json::to_value(&body.0).unwrap()["receiver"],
            serde_json::json!({"sentence": null, "account": null})
        );
        assert!(headers.get("set-cookie").is_none());
        let (_, ordinary) = authorize_bound(params(&client, "openid", None), &db, &registry())
            .await
            .unwrap();
        let cookies = cookie_header(&format!("{SESSION_COOKIE_NAME}={}", ordinary.value()));
        let (headers, body) = sign_in_request(Some(&cookies), &db, &config).await.unwrap();
        assert_eq!(
            serde_json::to_value(&body.0).unwrap(),
            serde_json::json!({"app": "example.com", "receiver": null})
        );
        assert_eq!(headers["cache-control"], "no-store");
        assert!(headers.get("set-cookie").is_none());

        // A return address without a host: the client id. A registered name wins.
        let mut session = db
            .get_session(ordinary.value().to_string())
            .await
            .unwrap()
            .unwrap();
        session.request.as_mut().unwrap().redirect_uri = "org.example.app:/cb".into();
        db.set_session(ordinary.value().to_string(), session.clone())
            .await
            .unwrap();
        let (_, hostless) = sign_in_request(Some(&cookies), &db, &config).await.unwrap();
        assert_eq!(hostless.0.app, client);
        let mut entry = db.get_client(client.clone()).await.unwrap().unwrap();
        let mut named = serde_json::to_value(&entry.metadata).unwrap();
        named["client_name"] = "Aqua Notes".into();
        entry.metadata = serde_json::from_value(named).unwrap();
        db.set_client(client.clone(), entry).await.unwrap();
        let (_, named) = sign_in_request(Some(&cookies), &db, &config).await.unwrap();
        assert_eq!(named.0.app, "Aqua Notes");

        for cookies in [None, Some(cookie_header("session=gone"))] {
            let refused = sign_in_request(cookies.as_ref(), &db, &config)
                .await
                .expect_err("no login session");
            assert!(matches!(refused, CustomError::LoginSessionExpired));
        }
    }
}

#[cfg(test)]
pub(crate) mod link_guest_tests {
    //! Unit and end-to-end `sign_in` tests for plain-link meeting guest tagging
    //! (`user_type = io.inblock.link_guest`).
    use super::*;
    use crate::guest::handoff::{GUEST_USER_TYPE, LINK_GUEST_USER_TYPE};
    use aqua_auth::{address_from_verifying_key, eip55_checksum};
    use axum::{
        extract::{Path as AxPath, Query as AxQuery, State as AxState},
        http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use headers::HeaderMapExt;
    use k256::ecdsa::SigningKey as EthSigningKey;
    use openidconnect::core::CoreClientAuthMethod;
    use serde_json::{json, Value};
    use sha3::{Digest as _, Keccak256};
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    const REDIRECT: &str = "https://meet.example.org/callback";
    const DOMAIN: &str = "meet.example.org";
    const SERVER_NAME: &str = "matrix.example.org";
    const ADMIN_LP: &str = "siwx-admin";

    fn ed_key() -> EdSigningKey {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        EdSigningKey::from_bytes(&seed)
    }

    fn ed_did(key: &EdSigningKey) -> String {
        let mut buf = vec![0xed, 0x01];
        buf.extend_from_slice(key.verifying_key().as_bytes());
        format!("did:key:z{}", bs58::encode(buf).into_string())
    }

    fn ed_sign_hex(key: &EdSigningKey, msg: &str) -> String {
        hex::encode(key.sign(msg.as_bytes()).to_bytes())
    }

    fn eth_sign_hex(key: &EthSigningKey, msg: &str) -> String {
        let prefix = format!("\x19Ethereum Signed Message:\n{}", msg.len());
        let prehash: [u8; 32] = {
            let mut h = Keccak256::new();
            h.update(prefix.as_bytes());
            h.update(msg.as_bytes());
            h.finalize().into()
        };
        let (sig, rec_id) = key.sign_prehash_recoverable(&prehash).unwrap();
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&sig.to_bytes());
        bytes[64] = u8::from(rec_id) + 27;
        format!("0x{}", hex::encode(bytes))
    }

    fn guest_caip122_message(
        domain: &str,
        key_id: &str,
        statement: &str,
        redirect: &str,
        nonce: &str,
        exp: Option<&str>,
    ) -> String {
        let mut msg = format!(
            "{domain} wants you to sign in with your Ed25519 key:\n\
             {key_id}\n\
             \n\
             {statement}\n\
             \n\
             URI: {redirect}\n\
             Version: 1\n\
             Nonce: {nonce}\n\
             Issued At: 2026-12-11T21:00:00.000Z\n"
        );
        if let Some(exp) = exp {
            msg.push_str(&format!("Expiration Time: {exp}\n"));
        }
        msg.push_str(&format!("Resources:\n- {redirect}"));
        msg
    }

    // -- Pure parser & structural validation tests --------------------------

    #[test]
    fn parser_accepts_valid_lf_crlf_and_full_did_guest_messages() {
        let now = Utc::now();
        let exp = (now + Duration::minutes(15)).to_rfc3339();
        let redirect = Url::parse(REDIRECT).unwrap();
        let did = "did:key:z6MkExampleKey";

        for key_line in ["z6MkExampleKey", did] {
            let msg = guest_caip122_message(
                DOMAIN,
                key_line,
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                "nonce123",
                Some(&exp),
            );
            assert!(message_has_link_guest_statement(&msg));
            validate_link_guest_caip122(&msg, DOMAIN, did, &redirect, "nonce123", now).unwrap();

            let crlf = msg.replace('\n', "\r\n");
            assert!(message_has_link_guest_statement(&crlf));
            validate_link_guest_caip122(&crlf, DOMAIN, did, &redirect, "nonce123", now).unwrap();
        }
    }

    #[test]
    fn parser_ignores_ordinary_statementless_and_resource_spoofed_messages() {
        let now = Utc::now();
        let exp = (now + Duration::minutes(15)).to_rfc3339();

        // Ordinary statement (old guest.html / normal login).
        let ordinary = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN}."),
            REDIRECT,
            "nonce123",
            None,
        );
        assert!(!message_has_link_guest_statement(&ordinary));

        // Statementless CAIP-122 message (line 3 is URI: ...).
        let no_statement = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}\n\
             - You are signing in to {DOMAIN} as a guest."
        );
        assert!(!message_has_link_guest_statement(&no_statement));

        // Spoofed guest statement stuffed inside Resources: alongside an ordinary statement.
        let spoofed_resource = format!("{ordinary}\n- You are signing in to {DOMAIN} as a guest.");
        assert!(!message_has_link_guest_statement(&spoofed_resource));
    }

    #[test]
    fn parser_rejects_wrong_domain_or_spoofed_guest_statement() {
        let now = Utc::now();
        let exp = (now + Duration::minutes(15)).to_rfc3339();
        let redirect = Url::parse(REDIRECT).unwrap();
        let did = "did:key:z6MkExampleKey";

        for bad_stmt in [
            "You are signing in to other.example.org as a guest.",
            "You are signing in to other.example.org AS A GUEST.",
            "You are signing in to meet.example.org as a guest",
            "You are signing in to meet.example.org as a guest. ",
        ] {
            let msg = guest_caip122_message(
                DOMAIN,
                "z6MkExampleKey",
                bad_stmt,
                REDIRECT,
                "nonce123",
                Some(&exp),
            );
            assert!(
                message_has_link_guest_statement(&msg),
                "statement `{bad_stmt}` must be detected as a guest attempt, never fall through"
            );
            assert!(
                matches!(
                    validate_link_guest_caip122(&msg, DOMAIN, did, &redirect, "nonce123", now),
                    Err(CustomError::BadRequest(_))
                ),
                "statement `{bad_stmt}` must be rejected, never fall through"
            );
        }
    }

    #[test]
    fn f3_structural_validation_rejects_domain_key_uri_nonce_smuggling_and_malformed_shapes() {
        let now = Utc::now();
        let exp = (now + Duration::minutes(15)).to_rfc3339();
        let redirect = Url::parse(REDIRECT).unwrap();
        let did = "did:key:z6MkExampleKey";
        let stmt = format!("You are signing in to {DOMAIN} as a guest.");

        // 1. Wrong domain in lines[0].
        let wrong_header_domain = format!(
            "other.example.org wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             {stmt}\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        assert!(message_has_link_guest_statement(&wrong_header_domain));
        assert!(matches!(
            validate_link_guest_caip122(
                &wrong_header_domain,
                DOMAIN,
                did,
                &redirect,
                "nonce123",
                now
            ),
            Err(CustomError::BadRequest(_))
        ));

        // 2. Wrong key in lines[1].
        let wrong_key = guest_caip122_message(
            DOMAIN,
            "z6MkSomeoneElse",
            &stmt,
            REDIRECT,
            "nonce123",
            Some(&exp),
        );
        assert!(message_has_link_guest_statement(&wrong_key));
        assert!(matches!(
            validate_link_guest_caip122(&wrong_key, DOMAIN, did, &redirect, "nonce123", now),
            Err(CustomError::BadRequest(_))
        ));

        // 3. Mismatched URI: on lines[5] (even with matching Resources:).
        let mismatched_uri = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             {stmt}\n\
             \n\
             URI: https://evil.example.org/callback\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        assert!(message_has_link_guest_statement(&mismatched_uri));
        assert!(matches!(
            validate_link_guest_caip122(&mismatched_uri, DOMAIN, did, &redirect, "nonce123", now),
            Err(CustomError::BadRequest(_))
        ));

        // 4. Duplicate Nonce: in header fields (and Nonce: without space).
        for extra_nonce in ["Nonce: nonce123", "Nonce: other", "Nonce:other"] {
            let dup_nonce = format!(
                "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                 z6MkExampleKey\n\
                 \n\
                 {stmt}\n\
                 \n\
                 URI: {REDIRECT}\n\
                 Version: 1\n\
                 Nonce: nonce123\n\
                 {extra_nonce}\n\
                 Issued At: 2026-12-11T21:00:00.000Z\n\
                 Expiration Time: {exp}\n\
                 Resources:\n\
                 - {REDIRECT}"
            );
            assert!(message_has_link_guest_statement(&dup_nonce));
            assert!(
                matches!(
                    validate_link_guest_caip122(
                        &dup_nonce,
                        DOMAIN,
                        did,
                        &redirect,
                        "nonce123",
                        now
                    ),
                    Err(CustomError::BadRequest(ref m)) if m.contains("Duplicate Nonce")
                ),
                "duplicate nonce `{extra_nonce}` must be rejected"
            );
        }

        // 5. Expiration Time: smuggled into lines[1] (with none in header fields).
        let smuggled_exp_line1 = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             Expiration Time: {exp}\n\
             \n\
             {stmt}\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Resources:\n\
             - {REDIRECT}"
        );
        assert!(message_has_link_guest_statement(&smuggled_exp_line1));
        assert!(matches!(
            validate_link_guest_caip122(
                &smuggled_exp_line1,
                DOMAIN,
                did,
                &redirect,
                "nonce123",
                now
            ),
            Err(CustomError::BadRequest(_))
        ));

        // 6. Expiration Time: smuggled after Resources: (none in header fields).
        let smuggled_exp_after_res = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             {stmt}\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Resources:\n\
             - {REDIRECT}\n\
             Expiration Time: {exp}"
        );
        assert!(message_has_link_guest_statement(&smuggled_exp_after_res));
        assert!(matches!(
            validate_link_guest_caip122(
                &smuggled_exp_after_res,
                DOMAIN,
                did,
                &redirect,
                "nonce123",
                now
            ),
            Err(CustomError::BadRequest(ref m)) if m.contains("requires an Expiration Time")
        ));

        // 7. Malformed guest statement shapes: trailing space on line 0, and missing blank
        //    line before URI:. Neither may silently fall through to untagged member login.
        let trailing_space_line0 = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key: \n\
             z6MkExampleKey\n\
             \n\
             {stmt}\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        assert!(message_has_link_guest_statement(&trailing_space_line0));
        assert!(matches!(
            validate_link_guest_caip122(
                &trailing_space_line0,
                DOMAIN,
                did,
                &redirect,
                "nonce123",
                now
            ),
            Err(CustomError::BadRequest(_))
        ));

        let missing_blank_before_uri = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             {stmt}\n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        assert!(message_has_link_guest_statement(&missing_blank_before_uri));
        assert!(matches!(
            validate_link_guest_caip122(
                &missing_blank_before_uri,
                DOMAIN,
                did,
                &redirect,
                "nonce123",
                now
            ),
            Err(CustomError::BadRequest(_))
        ));
    }

    #[test]
    fn guest_expiration_enforces_presence_uniqueness_rfc3339_and_bounds() {
        let now = Utc::now();
        let redirect = Url::parse(REDIRECT).unwrap();
        let did = "did:key:z6MkExampleKey";

        // Missing Expiration Time.
        let missing = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            "nonce123",
            None,
        );
        assert!(matches!(
            validate_link_guest_caip122(&missing, DOMAIN, did, &redirect, "nonce123", now),
            Err(CustomError::BadRequest(ref m)) if m.contains("requires an Expiration Time")
        ));

        // Duplicate Expiration Time (in header fields and after Resources, both LF and CRLF).
        let valid_exp = (now + Duration::minutes(10)).to_rfc3339();
        let second_exp = (now + Duration::minutes(20)).to_rfc3339();
        let dup_in_headers = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             z6MkExampleKey\n\
             \n\
             You are signing in to {DOMAIN} as a guest.\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: nonce123\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {valid_exp}\n\
             Expiration Time: {second_exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        let dup_after_res = format!(
            "{}\nExpiration Time: {second_exp}",
            guest_caip122_message(
                DOMAIN,
                "z6MkExampleKey",
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                "nonce123",
                Some(&valid_exp),
            )
        );
        for variant in [
            dup_in_headers.clone(),
            dup_in_headers.replace('\n', "\r\n"),
            dup_after_res.clone(),
            dup_after_res.replace('\n', "\r\n"),
        ] {
            assert!(matches!(
                validate_link_guest_caip122(&variant, DOMAIN, did, &redirect, "nonce123", now),
                Err(CustomError::BadRequest(ref m)) if m.contains("Duplicate Expiration Time")
            ));
        }

        // Expiration Time without space after colon.
        let no_space_exp = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            "nonce123",
            Some(&valid_exp),
        )
        .replace("Expiration Time: ", "Expiration Time:");
        assert!(matches!(
            validate_link_guest_caip122(&no_space_exp, DOMAIN, did, &redirect, "nonce123", now),
            Err(CustomError::BadRequest(_))
        ));

        // Malformed timestamp.
        let bad_ts = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            "nonce123",
            Some("not-a-timestamp"),
        );
        assert!(matches!(
            validate_link_guest_caip122(&bad_ts, DOMAIN, did, &redirect, "nonce123", now),
            Err(CustomError::BadRequest(_))
        ));

        // Expired (at and past 120s skew).
        for past_secs in [120, 121, 600] {
            let expired = guest_caip122_message(
                DOMAIN,
                "z6MkExampleKey",
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                "nonce123",
                Some(&(now - Duration::seconds(past_secs)).to_rfc3339()),
            );
            assert!(matches!(
                validate_link_guest_caip122(&expired, DOMAIN, did, &redirect, "nonce123", now),
                Err(CustomError::BadRequest(ref m)) if m.contains("expired")
            ));
        }

        // Within 120s skew allowance: accepted.
        let skewed = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            "nonce123",
            Some(&(now - Duration::seconds(60)).to_rfc3339()),
        );
        validate_link_guest_caip122(&skewed, DOMAIN, did, &redirect, "nonce123", now).unwrap();

        // Upper bound: exactly 3600s accepted; > 3600s rejected.
        let at_cap = guest_caip122_message(
            DOMAIN,
            "z6MkExampleKey",
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            "nonce123",
            Some(&(now + Duration::seconds(3600)).to_rfc3339()),
        );
        validate_link_guest_caip122(&at_cap, DOMAIN, did, &redirect, "nonce123", now).unwrap();

        for future_secs in [3601, 86400, 365 * 86400] {
            let too_far = guest_caip122_message(
                DOMAIN,
                "z6MkExampleKey",
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                "nonce123",
                Some(&(now + Duration::seconds(future_secs)).to_rfc3339()),
            );
            assert!(matches!(
                validate_link_guest_caip122(&too_far, DOMAIN, did, &redirect, "nonce123", now),
                Err(CustomError::BadRequest(_))
            ));
        }
    }

    // -- End-to-end mock Synapse + Redis harness ----------------------------

    #[derive(Clone, Default)]
    struct MockUser {
        user_type: Option<String>,
        deactivated: bool,
        admin: bool,
        appservice_id: Option<String>,
    }

    #[derive(Default)]
    struct MockInner {
        /// Existing users keyed by localpart.
        users: HashMap<String, MockUser>,
        /// Optional override: make `query_user` report deactivated=false even if admin_get_user
        /// reports deactivated=true (models a race between the two probes).
        query_user_hide_deactivated: HashSet<String>,
        fail_query_user: bool,
        fail_admin_get_user: bool,
        /// Optional raw JSON payload override returned for `GET /_synapse/admin/v2/users/{mxid}`
        /// (used to test fail-closed deserialization on malformed admin/appservice_id fields).
        raw_admin_get_user_body: Option<Value>,
        fail_admin_put_user: bool,
        fail_provision_user: bool,
        fail_upsert_device: bool,
        /// Chronological `(action, body)` log.
        log: Vec<(String, String)>,
    }

    #[derive(Clone, Default)]
    pub(crate) struct MockSynapse {
        inner: Arc<Mutex<MockInner>>,
    }

    impl MockSynapse {
        fn log(&self) -> Vec<(String, String)> {
            self.inner.lock().unwrap().log.clone()
        }

        fn seed_user(&self, localpart: &str, user: MockUser) {
            self.inner
                .lock()
                .unwrap()
                .users
                .insert(localpart.to_string(), user);
        }
    }

    pub(crate) async fn spawn_mock_synapse(
        db: &RedisClient,
    ) -> (MockSynapse, SynapseClient, tokio::task::JoinHandle<()>) {
        let mock = MockSynapse::default();
        let app = Router::new()
            .route(
                "/_synapse/mas/is_localpart_available",
                get(
                    |AxState(m): AxState<MockSynapse>,
                     AxQuery(q): AxQuery<HashMap<String, String>>| async move {
                        let lp = q.get("localpart").cloned().unwrap_or_default();
                        let taken = lp == ADMIN_LP || m.inner.lock().unwrap().users.contains_key(&lp);
                        if taken {
                            (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"errcode": "M_USER_IN_USE", "error": "taken"})),
                            )
                                .into_response()
                        } else {
                            (StatusCode::OK, Json(json!({"available": true}))).into_response()
                        }
                    },
                ),
            )
            .route(
                "/_synapse/mas/query_user",
                get(
                    |AxState(m): AxState<MockSynapse>,
                     AxQuery(q): AxQuery<HashMap<String, String>>| async move {
                        let lp = q.get("localpart").cloned().unwrap_or_default();
                        let guard = m.inner.lock().unwrap();
                        if guard.fail_query_user {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response();
                        }
                        let Some(user) = guard.users.get(&lp) else {
                            return (
                                StatusCode::NOT_FOUND,
                                Json(json!({"errcode": "M_NOT_FOUND", "error": "not found"})),
                            )
                                .into_response();
                        };
                        let is_deactivated =
                            user.deactivated && !guard.query_user_hide_deactivated.contains(&lp);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "user_id": format!("@{lp}:{SERVER_NAME}"),
                                "display_name": null,
                                "avatar_url": null,
                                "is_suspended": false,
                                "is_deactivated": is_deactivated,
                            })),
                        )
                            .into_response()
                    },
                ),
            )
            .route(
                "/_synapse/mas/provision_user",
                post(|AxState(m): AxState<MockSynapse>, body: String| async move {
                    let mut guard = m.inner.lock().unwrap();
                    guard.log.push(("POST provision_user".into(), body.clone()));
                    if guard.fail_provision_user {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response();
                    }
                    if let Ok(v) = serde_json::from_str::<Value>(&body) {
                        if let Some(lp) = v.get("localpart").and_then(|s| s.as_str()) {
                            guard.users.entry(lp.to_string()).or_default();
                        }
                    }
                    (StatusCode::OK, "{}").into_response()
                }),
            )
            .route(
                "/_synapse/mas/upsert_device",
                post(|AxState(m): AxState<MockSynapse>, body: String| async move {
                    let mut guard = m.inner.lock().unwrap();
                    guard.log.push(("POST upsert_device".into(), body));
                    if guard.fail_upsert_device {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response();
                    }
                    (StatusCode::CREATED, "{}").into_response()
                }),
            )
            .route(
                "/_synapse/mas/update_device_display_name",
                post(|AxState(m): AxState<MockSynapse>, body: String| async move {
                    m.inner
                        .lock()
                        .unwrap()
                        .log
                        .push(("POST update_device_display_name".into(), body));
                    (StatusCode::OK, "{}").into_response()
                }),
            )
            .route(
                "/_synapse/mas/allow_cross_signing_reset",
                post(|AxState(m): AxState<MockSynapse>, body: String| async move {
                    m.inner
                        .lock()
                        .unwrap()
                        .log
                        .push(("POST allow_cross_signing_reset".into(), body));
                    (StatusCode::OK, "{}").into_response()
                }),
            )
            .route(
                "/_synapse/admin/v2/users/{mxid}",
                get(
                    |AxState(m): AxState<MockSynapse>, AxPath(mxid): AxPath<String>| async move {
                        let mut guard = m.inner.lock().unwrap();
                        guard
                            .log
                            .push((format!("GET admin/users/{mxid}"), String::new()));
                        if guard.fail_admin_get_user {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response();
                        }
                        if let Some(raw) = guard.raw_admin_get_user_body.clone() {
                            return (StatusCode::OK, Json(raw)).into_response();
                        }
                        let lp = mxid
                            .strip_prefix('@')
                            .and_then(|s| s.split(':').next())
                            .unwrap_or("");
                        match guard.users.get(lp) {
                            None => (
                                StatusCode::NOT_FOUND,
                                Json(json!({"errcode": "M_NOT_FOUND", "error": "User not found"})),
                            )
                                .into_response(),
                            Some(u) => (
                                StatusCode::OK,
                                Json(json!({
                                    "name": mxid,
                                    "user_type": u.user_type,
                                    "deactivated": u.deactivated,
                                    "admin": u.admin,
                                    "appservice_id": u.appservice_id,
                                })),
                            )
                                .into_response(),
                        }
                    },
                )
                .put(
                    |AxState(m): AxState<MockSynapse>,
                     AxPath(mxid): AxPath<String>,
                     body: String| async move {
                        let mut guard = m.inner.lock().unwrap();
                        guard
                            .log
                            .push((format!("PUT admin/users/{mxid}"), body.clone()));
                        if guard.fail_admin_put_user {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response();
                        }
                        let lp = mxid
                            .strip_prefix('@')
                            .and_then(|s| s.split(':').next())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(v) = serde_json::from_str::<Value>(&body) {
                            if let Some(ut) = v.get("user_type") {
                                if let Some(u) = guard.users.get_mut(&lp) {
                                    u.user_type = ut.as_str().map(str::to_string);
                                }
                            }
                        }
                        (StatusCode::OK, "{}").into_response()
                    },
                ),
            )
            .fallback(
                |AxState(m): AxState<MockSynapse>, method: Method, uri: Uri, body: String| async move {
                    m.inner
                        .lock()
                        .unwrap()
                        .log
                        .push((format!("{method} {}", uri.path()), body));
                    (StatusCode::OK, "{}").into_response()
                },
            )
            .with_state(mock.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let synapse = SynapseClient::new(&format!("http://{addr}"), "mas-secret").with_admin_mint(
            db.clone(),
            ADMIN_LP.to_string(),
            300,
        );
        (mock, synapse, handle)
    }

    async fn seed_session_and_client(
        db: &RedisClient,
        class: ClientClass,
        resource: Option<String>,
        scope: Option<String>,
    ) -> (String, String, String) {
        let nonce = Uuid::new_v4().simple().to_string();
        let client_id = format!("link-guest-client-{nonce}");
        let mut client = ClientEntry::new(
            "secret",
            SiwxClientMetadata::new(
                vec![RedirectUrl::new(REDIRECT.into()).unwrap()],
                LogoutClientMetadata::default(),
            )
            .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None)),
            None,
        );
        client.class = class;
        if class == ClientClass::Generic {
            client.allowed_scopes = Some(vec!["openid".into()]);
        }
        db.set_client(client_id.clone(), client).await.unwrap();

        let session_id = format!("link-guest-sess-{nonce}");
        db.set_session(
            session_id.clone(),
            SessionEntry {
                siwe_nonce: nonce.clone(),
                secret: "s".into(),
                signin_count: 0,
                verified_did: None,
                request: Some(AuthorizationRequest {
                    client_id: client_id.clone(),
                    redirect_uri: REDIRECT.into(),
                    state: "guest-state".into(),
                    response_mode: None,
                    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                    scope,
                    nonce: None,
                    resource,
                }),
                guest_id: None,
            },
        )
        .await
        .unwrap();
        (client_id, session_id, nonce)
    }

    fn cookie_header_for_siwx(session_id: &str, cookie: &SiwxCookie) -> headers::Cookie {
        let encoded = urlencoding::encode(&serde_json::to_string(cookie).unwrap()).into_owned();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!(
                "{SESSION_COOKIE_NAME}={session_id}; {SIWX_COOKIE_KEY}={encoded}"
            ))
            .unwrap(),
        );
        headers.typed_get::<headers::Cookie>().unwrap()
    }

    fn assert_redirect_error(res: Result<SignInOutcome, CustomError>, expected_error: &str) {
        match res {
            Err(CustomError::Redirect(u)) => {
                let url = Url::parse(&u).unwrap();
                assert!(
                    u.starts_with(REDIRECT),
                    "error redirect must target bound redirect_uri: {u}"
                );
                let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
                assert_eq!(
                    params.get("error").map(String::as_str),
                    Some(expected_error),
                    "expected error={expected_error}, got redirect {u}"
                );
                assert_eq!(
                    params.get("state").map(String::as_str),
                    Some("guest-state"),
                    "state must round-trip on error redirect: {u}"
                );
                assert!(
                    !params.contains_key("code"),
                    "error redirect must never carry a code: {u}"
                );
            }
            other => panic!("expected Redirect(error={expected_error}), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn link_guest_acct_checked_redis_helpers_round_trip() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let lp = format!("lgchk{}", &Uuid::new_v4().simple().to_string()[..11]);
        assert!(!db.is_link_guest_acct_checked(&lp).await.unwrap());
        db.mark_link_guest_acct_checked(&lp).await.unwrap();
        assert!(db.is_link_guest_acct_checked(&lp).await.unwrap());
        let ttl = db
            .ttl_for_test(&siwx_oidc::db::guest_records::link_guest_acct_checked_key(
                &lp,
            ))
            .await;
        assert!(ttl > 0 && ttl <= 120, "unexpected ttl {ttl}");
        db.clear_link_guest_acct_checked(&lp).await.unwrap();
        assert!(!db.is_link_guest_acct_checked(&lp).await.unwrap());
    }

    /// T1 order proof: brand-new link guest runs
    /// `admin_get_user -> provision_user -> admin_put_user(user_type=io.inblock.link_guest) -> upsert_device -> code`.
    #[tokio::test]
    async fn t1_brand_new_link_guest_writes_user_type_before_device_and_code() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        let mxid = format!("@{lp}:{SERVER_NAME}");
        let (_, session_id, nonce) = seed_session_and_client(
            &db,
            ClientClass::Matrix,
            None,
            Some("openid urn:matrix:client:api:* urn:matrix:client:device:GUESTDEV1".into()),
        )
        .await;

        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let cookies = cookie_header_for_siwx(
            &session_id,
            &SiwxCookie {
                did: did.clone(),
                signature: ed_sign_hex(&key, &msg),
                message: msg,
            },
        );
        let pub_key = EcdsaSigningKey::from_pem(&crate::did_assertion::test_p256_pem()).unwrap();
        let publication = DidPublication {
            key: &pub_key,
            issuer: "https://siwx.example.org",
        };

        let outcome = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookies,
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            Some(&publication),
            None,
        )
        .await
        .expect("brand-new link guest must succeed");
        server.abort();

        assert!(outcome.is_link_guest);
        assert_eq!(outcome.did, did);
        assert!(!db.is_link_guest_acct_checked(&lp).await.unwrap());

        // Code exists and carries the modern localpart + device_id.
        let code = outcome
            .redirect_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("redirect must carry code");
        let code_entry = db
            .try_consume_code(code)
            .await
            .unwrap()
            .expect("code stored");
        assert_eq!(code_entry.localpart.as_deref(), Some(lp.as_str()));
        assert_eq!(code_entry.device_id.as_deref(), Some("GUESTDEV1"));

        // Verify strict call order in Synapse mock log.
        let log = mock.log();
        let idx_get = log
            .iter()
            .position(|(op, _)| op == &format!("GET admin/users/{mxid}"))
            .expect("admin_get_user called");
        let idx_prov = log
            .iter()
            .position(|(op, _)| op == "POST provision_user")
            .expect("provision_user called");
        let idx_put = log
            .iter()
            .position(|(op, body)| {
                op == &format!("PUT admin/users/{mxid}")
                    && serde_json::from_str::<Value>(body).ok()
                        == Some(json!({"user_type": LINK_GUEST_USER_TYPE}))
            })
            .expect("admin_put_user(user_type=io.inblock.link_guest) called");
        let idx_did = log
            .iter()
            .position(|(op, _)| {
                op.starts_with("PUT /_matrix/client/v3/profile/") && op.ends_with("/io.inblock.did")
            })
            .expect("io.inblock.did published");
        let idx_dev = log
            .iter()
            .position(|(op, _)| op == "POST upsert_device")
            .expect("upsert_device called");

        assert!(
            idx_get < idx_prov && idx_prov < idx_put && idx_put < idx_did && idx_did < idx_dev,
            "unexpected Synapse call order: {log:?}"
        );
    }

    /// Fail-closed proof + retry recovery: if `admin_put_user` fails, NO device or code is
    /// created and `acct_checked` remains set; the subsequent retry heals and clears it.
    #[tokio::test]
    async fn fail_closed_on_admin_put_failure_and_recovers_via_acct_checked_retry() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        mock.inner.lock().unwrap().fail_admin_put_user = true;

        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        let mxid = format!("@{lp}:{SERVER_NAME}");

        // Attempt 1: admin_put_user fails.
        let (_, sid1, nonce1) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg1 = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce1,
            Some(&exp),
        );
        let res1 = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid1,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg1),
                    message: msg1,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        assert_redirect_error(res1, "temporarily_unavailable");

        let log1 = mock.log();
        assert!(log1.iter().any(|(op, _)| op == "POST provision_user"));
        assert!(log1
            .iter()
            .any(|(op, _)| op == &format!("PUT admin/users/{mxid}")));
        assert!(
            !log1.iter().any(|(op, _)| op == "POST upsert_device"),
            "no device may be created when user_type write failed: {log1:?}"
        );
        assert!(
            db.is_link_guest_acct_checked(&lp).await.unwrap(),
            "acct_checked must stay set so retry can heal"
        );

        // Attempt 2: admin_put_user recovers; Synapse now holds the untagged half-made user.
        mock.inner.lock().unwrap().fail_admin_put_user = false;
        mock.inner.lock().unwrap().log.clear();

        let (_, sid2, nonce2) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let msg2 = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce2,
            Some(&exp),
        );
        let outcome2 = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid2,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg2),
                    message: msg2,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("retry with acct_checked set must heal and succeed");
        server.abort();

        assert!(outcome2.is_link_guest);
        assert!(
            !db.is_link_guest_acct_checked(&lp).await.unwrap(),
            "acct_checked must be cleared after successful retry"
        );
        let log2 = mock.log();
        let idx_prov = log2
            .iter()
            .position(|(op, _)| op == "POST provision_user")
            .expect("retry provision_user called");
        let idx_put = log2
            .iter()
            .position(|(op, body)| {
                op == &format!("PUT admin/users/{mxid}")
                    && serde_json::from_str::<Value>(body).ok()
                        == Some(json!({"user_type": LINK_GUEST_USER_TYPE}))
            })
            .expect("retry admin_put_user(user_type=io.inblock.link_guest) called");
        let idx_dev = log2
            .iter()
            .position(|(op, _)| op == "POST upsert_device")
            .expect("retry upsert_device called");
        assert!(
            idx_prov < idx_put && idx_put < idx_dev,
            "retry MUST write user_type strictly before upsert_device: {log2:?}"
        );
    }

    /// T2: pre-existing untagged accounts (both modern AND legacy localparts) are refused
    /// with `access_denied`, never tagged, and receive no code.
    #[tokio::test]
    async fn t2_existing_untagged_modern_and_legacy_accounts_refused_with_access_denied() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for use_legacy in [false, true] {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let seeded_lp = if use_legacy {
                siwx_oidc::mxid::legacy_localpart(&did)
            } else {
                siwx_oidc::mxid::localpart_for(&did)
            };
            mock.seed_user(&seeded_lp, MockUser::default());

            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();

            assert_redirect_error(res, "access_denied");
            let log = mock.log();
            assert!(
                !log.iter()
                    .any(|(op, _)| op.starts_with("PUT admin/users/")
                        || op == "POST provision_user"
                        || op == "POST upsert_device"),
                "use_legacy={use_legacy}: must never tag or provision an existing untagged account: {log:?}"
            );
        }
    }

    /// Cross-case: an existing invite-guest account (`io.inblock.guest`) is refused with
    /// `access_denied` and never retyped.
    #[tokio::test]
    async fn existing_invite_guest_account_refused_and_never_retyped() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        mock.seed_user(
            &lp,
            MockUser {
                user_type: Some(GUEST_USER_TYPE.to_string()),
                ..MockUser::default()
            },
        );

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "access_denied");
        let log = mock.log();
        assert!(!log.iter().any(|(op, _)| op.starts_with("PUT admin/users/")));
        assert!(!log.iter().any(|(op, _)| op == "POST upsert_device"));
    }

    /// Cross-case: a returning `io.inblock.link_guest` succeeds without re-running
    /// `provision_user` or `admin_put_user`.
    #[tokio::test]
    async fn returning_link_guest_succeeds_without_reprovisioning_or_retagging() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        mock.seed_user(
            &lp,
            MockUser {
                user_type: Some(LINK_GUEST_USER_TYPE.to_string()),
                ..MockUser::default()
            },
        );

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let outcome = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("returning link guest must succeed");
        server.abort();

        assert!(outcome.is_link_guest);
        let log = mock.log();
        assert!(
            !log.iter()
                .any(|(op, _)| op == "POST provision_user" || op.starts_with("PUT admin/users/")),
            "returning link guest must not re-provision or re-tag: {log:?}"
        );
        assert!(log.iter().any(|(op, _)| op == "POST upsert_device"));
    }

    /// Defensive 2b: admin or appservice accounts are NEVER tagged or signed in as link
    /// guests — even if untagged with `acct_checked` set, or already carrying the user_type.
    #[tokio::test]
    async fn defensive_admin_and_appservice_refused_even_with_acct_checked() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let cases = [
            (
                "untagged_admin_with_acct_checked",
                MockUser {
                    user_type: None,
                    admin: true,
                    ..MockUser::default()
                },
                true,
            ),
            (
                "untagged_appservice_with_acct_checked",
                MockUser {
                    user_type: None,
                    appservice_id: Some("bridge-as".into()),
                    ..MockUser::default()
                },
                true,
            ),
            (
                "tagged_admin",
                MockUser {
                    user_type: Some(LINK_GUEST_USER_TYPE.into()),
                    admin: true,
                    ..MockUser::default()
                },
                false,
            ),
            (
                "tagged_appservice",
                MockUser {
                    user_type: Some(LINK_GUEST_USER_TYPE.into()),
                    appservice_id: Some("bridge-as".into()),
                    ..MockUser::default()
                },
                false,
            ),
        ];

        for (label, user, set_checked) in cases {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let lp = siwx_oidc::mxid::localpart_for(&did);
            mock.seed_user(&lp, user);
            if set_checked {
                db.mark_link_guest_acct_checked(&lp).await.unwrap();
            }

            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();
            let _ = db.clear_link_guest_acct_checked(&lp).await;

            assert_redirect_error(res, "access_denied");
            let log = mock.log();
            assert!(
                !log.iter()
                    .any(|(op, _)| op.starts_with("PUT admin/users/")
                        || op == "POST upsert_device"),
                "{label}: must never tag or create a device for privileged/appservice account: {log:?}"
            );
        }
    }

    /// Deactivated link-guest accounts redirect with `access_denied` whether caught at the
    /// deactivation gate (`query_user`) or at `admin_get_user`.
    #[tokio::test]
    async fn deactivated_link_guest_refused_with_access_denied() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for hide_in_query_user in [false, true] {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let lp = siwx_oidc::mxid::localpart_for(&did);
            mock.seed_user(
                &lp,
                MockUser {
                    user_type: Some(LINK_GUEST_USER_TYPE.into()),
                    deactivated: true,
                    ..MockUser::default()
                },
            );
            if hide_in_query_user {
                mock.inner
                    .lock()
                    .unwrap()
                    .query_user_hide_deactivated
                    .insert(lp.clone());
            }

            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();

            assert_redirect_error(res, "access_denied");
            let log = mock.log();
            assert!(!log.iter().any(|(op, _)| op == "POST upsert_device"));
        }
    }

    /// A wallet `did:pkh` presenting a guest statement MUST be rejected with `BadRequest`
    /// and never fall through or create an untagged account.
    #[tokio::test]
    async fn did_pkh_with_guest_statement_rejected_never_falls_through() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;

        let secret = k256::SecretKey::random(&mut rand::thread_rng());
        let eth_key = EthSigningKey::from(&secret);
        let addr = address_from_verifying_key(eth_key.verifying_key());
        let addr_str = format!("0x{}", eip55_checksum(&addr));
        let did = format!("did:pkh:eip155:1:{addr_str}");

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = format!(
            "{DOMAIN} wants you to sign in with your Ethereum account:\n\
             {addr_str}\n\
             \n\
             You are signing in to {DOMAIN} as a guest.\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Chain ID: 1\n\
             Nonce: {nonce}\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}"
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["pkh".to_string(), "key".to_string()],
            &["eip155".to_string()],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: eth_sign_hex(&eth_key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert!(
            matches!(res, Err(CustomError::BadRequest(ref m)) if m.contains("did:key")),
            "expected BadRequest requiring did:key, got {res:?}"
        );
        assert!(
            mock.log().is_empty(),
            "must not touch Synapse: {:?}",
            mock.log()
        );
    }

    /// Generic clients and RFC 8707 resource-bound requests MUST reject a guest statement
    /// with `BadRequest` and never create an untagged account.
    #[tokio::test]
    async fn generic_client_and_resource_bound_request_reject_guest_statement() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let cases = [
            ("generic_client", ClientClass::Generic, None),
            (
                "resource_bound",
                ClientClass::Matrix,
                Some("https://mcp.example.org/mcp".to_string()),
            ),
        ];
        for (label, class, resource) in cases {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let (_, sid, nonce) =
                seed_session_and_client(&db, class, resource, Some("openid".into())).await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did,
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();

            assert!(
                matches!(res, Err(CustomError::BadRequest(_))),
                "{label}: expected BadRequest, got {res:?}"
            );
            assert!(
                mock.log().is_empty(),
                "{label}: must never touch Synapse: {:?}",
                mock.log()
            );
        }
    }

    /// Missing `synapse_client` or `server_name` on a guest sign-in fails closed with
    /// `temporarily_unavailable` redirect and issues no code.
    #[tokio::test]
    async fn missing_synapse_or_server_name_redirects_temporarily_unavailable() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        for (with_synapse, with_server_name) in [(false, true), (true, false)] {
            let key = ed_key();
            let did = ed_did(&key);
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did,
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                with_synapse.then_some(&synapse),
                with_server_name.then_some(SERVER_NAME),
                None,
                None,
            )
            .await;
            assert_redirect_error(res, "temporarily_unavailable");
        }
        server.abort();
        assert!(!mock.log().iter().any(|(op, _)| op == "POST provision_user"));
    }

    /// Strict `upsert_device`: if device upsert fails, no authorization code is issued
    /// and the client receives `temporarily_unavailable`.
    #[tokio::test]
    async fn upsert_device_failure_refuses_with_temporarily_unavailable() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        mock.inner.lock().unwrap().fail_upsert_device = true;

        let key = ed_key();
        let did = ed_did(&key);
        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
    }

    /// Backward compatibility: a Path B `did:key` message WITHOUT the guest statement and
    /// WITHOUT `Expiration Time` (old `guest.html` or `siwx-oidc-auth` agents) keeps its
    /// exact existing behavior and does not set `is_link_guest` or call `admin_put_user`.
    #[tokio::test]
    async fn backward_compat_ordinary_did_key_without_expiration_unchanged() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN}."),
            REDIRECT,
            &nonce,
            None,
        );
        let outcome = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("ordinary did:key without Expiration Time must keep working");
        server.abort();

        assert!(!outcome.is_link_guest);
        assert!(
            !mock
                .log()
                .iter()
                .any(|(op, _)| op.starts_with("PUT admin/users/")),
            "ordinary Path B sign-in must never write user_type: {:?}",
            mock.log()
        );
    }

    /// Path A (WebAuthn `session_entry.verified_did.is_some()`) MUST NEVER trigger
    /// plain-link guest tagging even if a client also sends a signed guest `siwx` cookie.
    #[tokio::test]
    async fn path_a_webauthn_never_triggers_link_guest_even_with_guest_siwx_cookie() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let (client_id, session_id, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        // Turn the session into Path A by writing `verified_did`.
        let mut sess = db.get_session(session_id.clone()).await.unwrap().unwrap();
        sess.verified_did = Some(did.clone());
        db.set_session(session_id.clone(), sess).await.unwrap();
        let _ = client_id;

        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let outcome = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &session_id,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("Path A sign-in must succeed normally");
        server.abort();

        assert!(!outcome.is_link_guest);
        assert!(
            !mock
                .log()
                .iter()
                .any(|(op, _)| op.starts_with("PUT admin/users/")),
            "Path A must never call admin_put_user: {:?}",
            mock.log()
        );
    }

    /// Upstream fault on `admin_get_user` fails closed with `temporarily_unavailable`
    /// before creating any user, device, or code.
    #[tokio::test]
    async fn admin_get_user_fault_fails_closed_without_provisioning() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        mock.inner.lock().unwrap().fail_admin_get_user = true;

        let key = ed_key();
        let did = ed_did(&key);
        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
        let log = mock.log();
        assert!(
            !log.iter().any(|(op, _)| op == "POST provision_user"
                || op.starts_with("PUT admin/users/")
                || op == "POST upsert_device"),
            "admin_get_user fault must not create user, tag, or device: {log:?}"
        );
    }

    /// F1: per-localpart provisioning lock acquire, contention, owner-checked release,
    /// and TTL behavior in Redis.
    #[tokio::test]
    async fn f1_prov_lock_acquire_contention_and_owner_checked_release() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let lp = format!("lglk{}", &Uuid::new_v4().simple().to_string()[..12]);
        assert!(db.acquire_link_guest_prov_lock(&lp, "tok-a").await.unwrap());
        // Contended by another owner.
        assert!(!db.acquire_link_guest_prov_lock(&lp, "tok-b").await.unwrap());
        let ttl = db
            .ttl_for_test(&siwx_oidc::db::guest_records::link_guest_prov_lock_key(&lp))
            .await;
        assert!(ttl > 0 && ttl <= 30, "unexpected prov_lock ttl {ttl}");
        // Releasing with wrong owner token does NOT drop the lock.
        db.release_link_guest_prov_lock(&lp, "tok-b").await.unwrap();
        assert!(!db.acquire_link_guest_prov_lock(&lp, "tok-b").await.unwrap());
        // Releasing with the owner token drops the lock so a new owner can acquire it.
        db.release_link_guest_prov_lock(&lp, "tok-a").await.unwrap();
        assert!(db.acquire_link_guest_prov_lock(&lp, "tok-b").await.unwrap());
        db.release_link_guest_prov_lock(&lp, "tok-b").await.unwrap();
    }

    /// F1: when `link_guest:prov_lock:{lp}` is already held (e.g., two-tab race),
    /// `sign_in` returns `temporarily_unavailable` redirect (NEVER `access_denied`),
    /// performs zero Synapse writes, and does not disturb the existing owner's lock.
    #[tokio::test]
    async fn f1_contended_prov_lock_returns_temporarily_unavailable_without_synapse_writes() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);

        assert!(db
            .acquire_link_guest_prov_lock(&lp, "tab-1-owner")
            .await
            .unwrap());

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
        let log = mock.log();
        assert!(
            !log.iter().any(|(op, _)| op.starts_with("GET admin/users/")
                || op == "POST provision_user"
                || op.starts_with("PUT admin/users/")
                || op == "POST upsert_device"),
            "contended lock must perform zero Synapse admin reads or writes: {log:?}"
        );
        // Existing owner's lock must still be held.
        assert!(!db
            .acquire_link_guest_prov_lock(&lp, "probe-after-contention")
            .await
            .unwrap());
        db.release_link_guest_prov_lock(&lp, "tab-1-owner")
            .await
            .unwrap();
    }

    /// F1: `link_guest:prov_lock:{lp}` is released after both success and error paths
    /// (`admin_get_user` fault, `admin_put_user` fault, and `access_denied` refusal).
    #[tokio::test]
    async fn f1_prov_lock_released_after_success_and_error_paths() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };

        // 1. Success path.
        {
            let (_mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let lp = siwx_oidc::mxid::localpart_for(&did);
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did,
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await
            .expect("brand-new link guest must succeed");
            server.abort();
            assert!(
                db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap(),
                "lock must be released after success"
            );
            db.release_link_guest_prov_lock(&lp, "probe").await.unwrap();
        }

        // 2. Error paths: admin_get_user failure, admin_put_user failure, access_denied refusal.
        for mode in ["fail_get", "fail_put", "existing_untagged"] {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            let key = ed_key();
            let did = ed_did(&key);
            let lp = siwx_oidc::mxid::localpart_for(&did);
            match mode {
                "fail_get" => mock.inner.lock().unwrap().fail_admin_get_user = true,
                "fail_put" => mock.inner.lock().unwrap().fail_admin_put_user = true,
                "existing_untagged" => mock.seed_user(&lp, MockUser::default()),
                _ => unreachable!(),
            }
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did,
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();
            let expected = if mode == "existing_untagged" {
                "access_denied"
            } else {
                "temporarily_unavailable"
            };
            assert_redirect_error(res, expected);
            assert!(
                db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap(),
                "{mode}: lock must be released after error path"
            );
            db.release_link_guest_prov_lock(&lp, "probe").await.unwrap();
            let _ = db.clear_link_guest_acct_checked(&lp).await;
        }
    }

    /// F1: an ordinary sign-in clears any lingering `link_guest:acct_checked:{lp}` left by
    /// a prior failed link-guest attempt, so a subsequent link-guest attempt gets
    /// `access_denied` and NEVER tags the member account.
    #[tokio::test]
    async fn f1_ordinary_sign_in_clears_acct_checked_so_member_is_never_tagged() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);

        // Step 1: failed link-guest attempt (fail_provision_user) leaves `acct_checked` live.
        mock.inner.lock().unwrap().fail_provision_user = true;
        let (_, sid1, nonce1) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg1 = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce1,
            Some(&exp),
        );
        let res1 = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid1,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg1),
                    message: msg1,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        assert_redirect_error(res1, "temporarily_unavailable");
        assert!(db.is_link_guest_acct_checked(&lp).await.unwrap());

        // Step 2: ordinary member sign-in recovers and creates the untagged member account.
        mock.inner.lock().unwrap().fail_provision_user = false;
        let (_, sid2, nonce2) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let msg2 = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN}."),
            REDIRECT,
            &nonce2,
            None,
        );
        let member_out = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid2,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg2),
                    message: msg2,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await
        .expect("ordinary member sign-in must succeed");
        assert!(!member_out.is_link_guest);
        assert!(
            !db.is_link_guest_acct_checked(&lp).await.unwrap(),
            "ordinary sign-in must clear lingering link_guest:acct_checked"
        );

        // Step 3: subsequent link-guest attempt MUST get access_denied and never tag the member.
        mock.inner.lock().unwrap().log.clear();
        let (_, sid3, nonce3) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let msg3 = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce3,
            Some(&exp),
        );
        let res3 = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid3,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg3),
                    message: msg3,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res3, "access_denied");
        let log3 = mock.log();
        assert!(
            !log3
                .iter()
                .any(|(op, _)| op.starts_with("PUT admin/users/") || op == "POST upsert_device"),
            "subsequent link-guest attempt must never tag the member account: {log3:?}"
        );
    }

    /// F2: malformed `admin: "true"` or numeric `appservice_id: 42` in Synapse's
    /// `admin_get_user` response fails deserialization so `provision_link_guest` fails
    /// closed with `temporarily_unavailable` and performs zero writes.
    #[tokio::test]
    async fn f2_malformed_admin_or_appservice_id_fails_closed_temporarily_unavailable() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        for (label, malformed_row) in [
            (
                "string_admin",
                json!({
                    "name": "@placeholder:matrix.example.org",
                    "user_type": LINK_GUEST_USER_TYPE,
                    "deactivated": false,
                    "admin": "true",
                    "appservice_id": null,
                }),
            ),
            (
                "numeric_appservice_id",
                json!({
                    "name": "@placeholder:matrix.example.org",
                    "user_type": LINK_GUEST_USER_TYPE,
                    "deactivated": false,
                    "admin": false,
                    "appservice_id": 42,
                }),
            ),
        ] {
            let (mock, synapse, server) = spawn_mock_synapse(&db).await;
            mock.inner.lock().unwrap().raw_admin_get_user_body = Some(malformed_row);

            let key = ed_key();
            let did = ed_did(&key);
            let lp = siwx_oidc::mxid::localpart_for(&did);
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
            let msg = guest_caip122_message(
                DOMAIN,
                did.strip_prefix("did:key:").unwrap(),
                &format!("You are signing in to {DOMAIN} as a guest."),
                REDIRECT,
                &nonce,
                Some(&exp),
            );
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did,
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            server.abort();

            assert_redirect_error(res, "temporarily_unavailable");
            let log = mock.log();
            assert!(
                !log.iter().any(|(op, _)| op == "POST provision_user"
                    || op.starts_with("PUT admin/users/")
                    || op == "POST upsert_device"),
                "{label}: malformed AdminUserRow must perform zero writes: {log:?}"
            );
            assert!(
                db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap(),
                "{label}: prov_lock must be released after deserialization failure"
            );
            db.release_link_guest_prov_lock(&lp, "probe").await.unwrap();
        }
    }

    /// F3 end-to-end: malformed guest statements (trailing space on line 0, missing blank
    /// line before `URI: `, wrong header domain, mismatched `URI:`, duplicate `Nonce:`,
    /// `Expiration Time:` smuggled into line 1) return `BadRequest` from `sign_in` and
    /// NEVER fall through to untagged member sign-in or touch Synapse.
    #[tokio::test]
    async fn f3_malformed_guest_caip122_rejected_end_to_end_never_falls_through() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let bare = did.strip_prefix("did:key:").unwrap();
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let stmt = format!("You are signing in to {DOMAIN} as a guest.");

        let build_cases = |nonce: &str| {
            vec![
                (
                    "trailing_space_line0",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key: \n\
                         {bare}\n\n{stmt}\n\nURI: {REDIRECT}\nVersion: 1\nNonce: {nonce}\n\
                         Issued At: 2026-12-11T21:00:00.000Z\nExpiration Time: {exp}\n\
                         Resources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "missing_blank_before_uri",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                         {bare}\n\n{stmt}\nURI: {REDIRECT}\nVersion: 1\nNonce: {nonce}\n\
                         Issued At: 2026-12-11T21:00:00.000Z\nExpiration Time: {exp}\n\
                         Resources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "wrong_header_domain",
                    format!(
                        "other.example.org wants you to sign in with your Ed25519 key:\n\
                         {bare}\n\n{stmt}\n\nURI: {REDIRECT}\nVersion: 1\nNonce: {nonce}\n\
                         Issued At: 2026-12-11T21:00:00.000Z\nExpiration Time: {exp}\n\
                         Resources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "wrong_key_line1",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                         z6MkWrongKey\n\n{stmt}\n\nURI: {REDIRECT}\nVersion: 1\nNonce: {nonce}\n\
                         Issued At: 2026-12-11T21:00:00.000Z\nExpiration Time: {exp}\n\
                         Resources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "mismatched_uri_field",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                         {bare}\n\n{stmt}\n\nURI: https://evil.example.org/cb\nVersion: 1\n\
                         Nonce: {nonce}\nIssued At: 2026-12-11T21:00:00.000Z\n\
                         Expiration Time: {exp}\nResources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "duplicate_nonce",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                         {bare}\n\n{stmt}\n\nURI: {REDIRECT}\nVersion: 1\nNonce: {nonce}\n\
                         Nonce: extra\nIssued At: 2026-12-11T21:00:00.000Z\n\
                         Expiration Time: {exp}\nResources:\n- {REDIRECT}"
                    ),
                ),
                (
                    "exp_smuggled_in_line1",
                    format!(
                        "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
                         Expiration Time: {exp}\n\n{stmt}\n\nURI: {REDIRECT}\nVersion: 1\n\
                         Nonce: {nonce}\nIssued At: 2026-12-11T21:00:00.000Z\n\
                         Resources:\n- {REDIRECT}"
                    ),
                ),
            ]
        };

        let sample_count = build_cases("x").len();
        for idx in 0..sample_count {
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let (label, msg) = build_cases(&nonce).swap_remove(idx);
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(CustomError::BadRequest(_))),
                "{label}: expected BadRequest, got {res:?}"
            );
        }
        server.abort();
        assert!(
            mock.log().is_empty(),
            "malformed guest CAIP-122 messages must never touch Synapse: {:?}",
            mock.log()
        );
    }

    /// F5: `fail_provision_user` returns `temporarily_unavailable` redirect, with no
    /// `admin_put_user`, no `upsert_device`, and no code.
    #[tokio::test]
    async fn f5_fail_provision_user_returns_temporarily_unavailable_without_tagging_or_device() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        mock.inner.lock().unwrap().fail_provision_user = true;

        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
        let log = mock.log();
        assert!(log.iter().any(|(op, _)| op == "POST provision_user"));
        assert!(!log.iter().any(|(op, _)| op.starts_with("PUT admin/users/")));
        assert!(!log.iter().any(|(op, _)| op == "POST upsert_device"));
        assert!(db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap());
        db.release_link_guest_prov_lock(&lp, "probe").await.unwrap();
        let _ = db.clear_link_guest_acct_checked(&lp).await;
    }

    /// F5: an unregistered `redirect_uri` on a link-guest refusal returns 400 (no redirect)
    /// and never touches Synapse.
    #[tokio::test]
    async fn f5_unregistered_redirect_uri_returns_400_no_redirect() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        // Seed existing untagged user so link-guest would otherwise redirect `access_denied`.
        mock.seed_user(&lp, MockUser::default());

        let (client_id, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        // Replace client's registered redirect URIs so `REDIRECT` is no longer registered.
        let mut client = db.get_client(client_id.clone()).await.unwrap().unwrap();
        client.metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://other.example.org/callback".into()).unwrap()],
            LogoutClientMetadata::default(),
        )
        .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None));
        db.set_client(client_id, client).await.unwrap();

        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert!(
            matches!(res, Err(CustomError::BadRequest(_))),
            "unregistered redirect_uri must return 400 BadRequest (never Redirect), got {res:?}"
        );
        assert!(
            mock.log().is_empty(),
            "must not touch Synapse when redirect_uri is unregistered: {:?}",
            mock.log()
        );
    }

    /// F5: `response_mode=fragment` on link-guest `access_denied` refusal puts
    /// `error=access_denied` in the URL fragment, not the query string.
    #[tokio::test]
    async fn f5_response_mode_fragment_puts_access_denied_in_fragment() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);
        mock.seed_user(&lp, MockUser::default());

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let mut sess = db.get_session(sid.clone()).await.unwrap().unwrap();
        sess.request.as_mut().unwrap().response_mode = Some("fragment".into());
        db.set_session(sid.clone(), sess).await.unwrap();

        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        match res {
            Err(CustomError::Redirect(u)) => {
                let parsed = Url::parse(&u).unwrap();
                assert!(parsed.query().is_none(), "expected no query params: {u}");
                let frag = parsed.fragment().expect("expected fragment on redirect");
                let params: HashMap<String, String> = url::form_urlencoded::parse(frag.as_bytes())
                    .into_owned()
                    .collect();
                assert_eq!(
                    params.get("error").map(String::as_str),
                    Some("access_denied")
                );
                assert_eq!(params.get("state").map(String::as_str), Some("guest-state"));
                assert!(!params.contains_key("code"));
            }
            other => panic!("expected Redirect with fragment error=access_denied, got {other:?}"),
        }
    }

    /// F5: when `reject_if_deactivated` fails with 503 and `refuse_deleted_ids = false`,
    /// link-guest sign-in still redirects `temporarily_unavailable` (not a 503 issuer page).
    #[tokio::test]
    async fn f5_reject_if_deactivated_503_with_refuse_deleted_ids_false_redirects_temporarily_unavailable(
    ) {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        mock.inner.lock().unwrap().fail_query_user = true;

        let key = ed_key();
        let did = ed_did(&key);
        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let cfg = crate::config::Config {
            refuse_deleted_device_ids: false,
            ..crate::config::Config::default()
        };
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            Some(&cfg),
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
        assert!(
            !mock.log().iter().any(|(op, _)| op == "POST provision_user"
                || op.starts_with("PUT admin/users/")
                || op == "POST upsert_device"),
            "deactivation gate 503 must not provision: {:?}",
            mock.log()
        );
    }

    /// F5 (and F1 inner lock re-check): a real Redis `guest:acct/{lp}` record hitting
    /// link-guest Path B is refused by `refuse_guest_did` with 403 `guest_identity` (both
    /// at Path B entry and inside `provision_link_guest`'s lock-protected re-check).
    #[tokio::test]
    async fn f5_real_redis_guest_acct_record_refused_with_403_guest_identity() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);

        db.put_guest_for_test(&lp, &did, "active", 600, "test-guest-handle")
            .await;

        let (client_id, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did: did.clone(),
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        assert!(
            matches!(
                res,
                Err(CustomError::Coded {
                    status: 403,
                    code: "guest_identity"
                })
            ),
            "Path B with real guest:acct record must return 403 guest_identity, got {res:?}"
        );

        // Also exercise the inner lock-protected re-check directly inside `provision_link_guest`
        // (models a concurrent `/guest/redeem` landing after Path B's outer `refuse_guest_did`).
        let client = db.get_client(client_id.clone()).await.unwrap().unwrap();
        let req = AuthorizationRequest {
            client_id,
            redirect_uri: REDIRECT.into(),
            state: "guest-state".into(),
            response_mode: None,
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            scope: Some("openid".into()),
            nonce: None,
            resource: None,
        };
        let redir = RedirectUrl::new(REDIRECT.into()).unwrap();
        let inner_res = provision_link_guest(
            &did,
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
            &req,
            &redir,
            &client,
        )
        .await;
        server.abort();

        assert!(
            matches!(
                inner_res,
                Err(CustomError::Coded {
                    status: 403,
                    code: "guest_identity"
                })
            ),
            "inner lock-protected refuse_guest_did must return 403 guest_identity, got {inner_res:?}"
        );
        assert!(
            mock.log().is_empty(),
            "guest:acct refusal must not touch Synapse: {:?}",
            mock.log()
        );
        assert!(
            db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap(),
            "prov_lock must be released after inner refuse_guest_did refusal"
        );
        db.release_link_guest_prov_lock(&lp, "probe").await.unwrap();
        let _ = db.drop_guest_record(&lp).await;
    }

    /// Grok F1: while `link_guest:prov_lock:{lp}` is held, ALL FOUR ordinary provisioning
    /// paths — Matrix `sign_in` (both `refuse_deleted_device_ids = false` and `true`),
    /// Generic `sign_in`, Resource `sign_in`, and `device_code` `token` — fail closed with
    /// zero `provision_user` calls, zero codes/tokens issued, and without clobbering the
    /// active link-guest's `acct_checked` marker or lock.
    #[tokio::test]
    async fn grok_f1_ordinary_matrix_generic_resource_and_device_code_refused_while_link_guest_lock_held(
    ) {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let bare = did.strip_prefix("did:key:").unwrap();
        let lp = siwx_oidc::mxid::localpart_for(&did);

        // Hold `link_guest:prov_lock:{lp}` and set `acct_checked` as `provision_link_guest`
        // does between `admin_get_user == None` and `admin_put_user`.
        assert!(db
            .acquire_link_guest_prov_lock(&lp, "link-guest-holder")
            .await
            .unwrap());
        db.mark_link_guest_acct_checked(&lp).await.unwrap();

        let ordinary_msg = |nonce: &str| {
            guest_caip122_message(
                DOMAIN,
                bare,
                &format!("You are signing in to {DOMAIN}."),
                REDIRECT,
                nonce,
                None,
            )
        };

        // 1a. Ordinary Matrix sign_in (refuse_deleted_ids = false) -> ServiceUnavailable.
        {
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let msg = ordinary_msg(&nonce);
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(CustomError::ServiceUnavailable(_))),
                "ordinary Matrix sign_in (flag 2 off) must fail closed with ServiceUnavailable, got {res:?}"
            );
        }

        // 1b. Ordinary Matrix sign_in (refuse_deleted_ids = true) -> temporarily_unavailable redirect.
        {
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            let msg = ordinary_msg(&nonce);
            let cfg = crate::config::Config {
                refuse_deleted_device_ids: true,
                ..crate::config::Config::default()
            };
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                Some(&cfg),
            )
            .await;
            assert_redirect_error(res, "temporarily_unavailable");
        }

        // 2. Ordinary Generic sign_in -> ServiceUnavailable.
        {
            let (_, sid, nonce) =
                seed_session_and_client(&db, ClientClass::Generic, None, Some("openid".into()))
                    .await;
            let msg = ordinary_msg(&nonce);
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(CustomError::ServiceUnavailable(_))),
                "ordinary Generic sign_in must fail closed with ServiceUnavailable, got {res:?}"
            );
        }

        // 3. Ordinary Resource sign_in -> ServiceUnavailable.
        {
            let (_, sid, nonce) = seed_session_and_client(
                &db,
                ClientClass::Matrix,
                Some("https://api.example.org".into()),
                Some("openid".into()),
            )
            .await;
            let msg = ordinary_msg(&nonce);
            let res = sign_in(
                &Url::parse("https://siwx.example.org").unwrap(),
                &["key".to_string()],
                &[],
                cookie_header_for_siwx(
                    &sid,
                    &SiwxCookie {
                        did: did.clone(),
                        signature: ed_sign_hex(&key, &msg),
                        message: msg,
                    },
                ),
                &db,
                Some(&synapse),
                Some(SERVER_NAME),
                None,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(CustomError::ServiceUnavailable(_))),
                "ordinary Resource sign_in must fail closed with ServiceUnavailable, got {res:?}"
            );
        }

        // 4. Ordinary device_code token grant -> ServiceUnavailable (and claim released).
        let device_code = format!("dvc_grokf1-{}", Uuid::new_v4().simple());
        {
            let (client_id, _, _) =
                seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into()))
                    .await;
            db.set_device_code(
                &device_code,
                &DeviceCodeEntry {
                    user_code_digest: siwx_oidc::db::tokens::digest(&format!(
                        "GF1-{}",
                        Uuid::new_v4().simple()
                    )),
                    legacy_user_code: None,
                    client_id: client_id.clone(),
                    scope: "openid urn:matrix:client:api:*".to_string(),
                    status: DeviceCodeStatus::Approved,
                    did: Some(did.clone()),
                    device_id: None,
                    last_poll: None,
                    created_at: Utc::now().timestamp(),
                    auth_ms: Some(Utc::now().timestamp_millis()),
                    expected_mxid: None,
                },
                DEVICE_CODE_LIFETIME,
            )
            .await
            .unwrap();
            let cfg = crate::config::Config {
                mas_shared_secret: Some("mas-secret".to_string()),
                matrix_server_name: Some(SERVER_NAME.to_string()),
                ..crate::config::Config::default()
            };
            let res = token(
                TokenForm {
                    code: None,
                    client_id: Some(client_id),
                    client_secret: None,
                    grant_type: CoreGrantType::DeviceCode,
                    code_verifier: None,
                    refresh_token: None,
                    device_code: Some(device_code.clone()),
                    resource: None,
                },
                ClientCredentials::default(),
                &EcdsaSigningKey::generate(),
                &cfg,
                &db,
                Some(&synapse),
            )
            .await;
            assert!(
                matches!(res, Err(CustomError::ServiceUnavailable(_))),
                "device_code token must fail closed with ServiceUnavailable, got {res:?}"
            );
            // Device code claim must have been released so a later poll can redeem it once the lock drops.
            assert!(
                db.try_claim_device_code(&device_code).await.unwrap(),
                "device_code claim must be released after member guard contention"
            );
            db.release_device_code_claim(&device_code).await.unwrap();
            let (device_ref, entry) = db
                .get_device_code(&device_code)
                .await
                .unwrap()
                .expect("device_code must still exist");
            assert_eq!(entry.status, DeviceCodeStatus::Approved);
            db.delete_device_code(&device_ref).await.unwrap();
        }

        server.abort();

        let log = mock.log();
        assert!(
            !log.iter().any(|(op, _)| op == "POST provision_user"
                || op.starts_with("PUT admin/users/")
                || op == "POST upsert_device"),
            "refused ordinary paths must perform zero Synapse provisioning writes: {log:?}"
        );
        assert!(
            db.is_link_guest_acct_checked(&lp).await.unwrap(),
            "refused ordinary paths must not clear active link-guest acct_checked"
        );
        assert!(
            !db.acquire_link_guest_prov_lock(&lp, "probe").await.unwrap(),
            "active link-guest prov_lock must remain held"
        );

        db.release_link_guest_prov_lock(&lp, "link-guest-holder")
            .await
            .unwrap();
        db.clear_link_guest_acct_checked(&lp).await.unwrap();
    }

    /// Grok F1: while `link_guest:member_inflight:{lp}` is held by an ordinary member
    /// provisioning, link-guest `sign_in` fails closed with a `temporarily_unavailable`
    /// redirect and zero Synapse writes; once the member guard is released, link-guest
    /// can acquire the lock again.
    #[tokio::test]
    async fn grok_f1_link_guest_refused_while_member_provision_guard_held() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (mock, synapse, server) = spawn_mock_synapse(&db).await;
        let key = ed_key();
        let did = ed_did(&key);
        let lp = siwx_oidc::mxid::localpart_for(&did);

        assert!(db.begin_member_provision_guard(&lp).await.unwrap());
        let ttl = db
            .ttl_for_test(&siwx_oidc::db::guest_records::link_guest_member_inflight_key(&lp))
            .await;
        assert!(ttl > 0 && ttl <= 30, "unexpected member_inflight ttl {ttl}");

        let (_, sid, nonce) =
            seed_session_and_client(&db, ClientClass::Matrix, None, Some("openid".into())).await;
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = guest_caip122_message(
            DOMAIN,
            did.strip_prefix("did:key:").unwrap(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            REDIRECT,
            &nonce,
            Some(&exp),
        );
        let res = sign_in(
            &Url::parse("https://siwx.example.org").unwrap(),
            &["key".to_string()],
            &[],
            cookie_header_for_siwx(
                &sid,
                &SiwxCookie {
                    did,
                    signature: ed_sign_hex(&key, &msg),
                    message: msg,
                },
            ),
            &db,
            Some(&synapse),
            Some(SERVER_NAME),
            None,
            None,
        )
        .await;
        server.abort();

        assert_redirect_error(res, "temporarily_unavailable");
        let log = mock.log();
        assert!(
            !log.iter().any(|(op, _)| op.starts_with("GET admin/users/")
                || op == "POST provision_user"
                || op.starts_with("PUT admin/users/")
                || op == "POST upsert_device"),
            "link-guest blocked by member guard must perform zero Synapse admin reads or writes: {log:?}"
        );

        db.end_member_provision_guard(&lp).await.unwrap();
        assert!(
            db.acquire_link_guest_prov_lock(&lp, "after-member")
                .await
                .unwrap(),
            "link-guest must be able to acquire prov_lock once member guard ends"
        );
        db.release_link_guest_prov_lock(&lp, "after-member")
            .await
            .unwrap();
    }

    /// Grok F1: two overlapping ordinary member provisioning guards share the reader
    /// refcount without blocking each other; link-guest stays blocked until BOTH finish.
    #[tokio::test]
    async fn grok_f1_concurrent_ordinary_member_guards_do_not_block_each_other() {
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let lp = format!("lgmrd{}", &Uuid::new_v4().simple().to_string()[..11]);

        // Seed a lingering acct_checked marker to verify begin_member_provision_guard clears it atomically.
        db.mark_link_guest_acct_checked(&lp).await.unwrap();
        assert!(db.is_link_guest_acct_checked(&lp).await.unwrap());

        // Two overlapping member guards BOTH succeed.
        assert!(db.begin_member_provision_guard(&lp).await.unwrap());
        assert!(
            !db.is_link_guest_acct_checked(&lp).await.unwrap(),
            "begin_member_provision_guard must atomically clear acct_checked"
        );
        assert!(
            db.begin_member_provision_guard(&lp).await.unwrap(),
            "second concurrent member guard must not block on the first"
        );

        // Link-guest lock is blocked while both guards are held.
        assert!(!db.acquire_link_guest_prov_lock(&lp, "lg-1").await.unwrap());

        // First member guard ends -> refcount drops from 2 to 1; link-guest MUST stay blocked.
        db.end_member_provision_guard(&lp).await.unwrap();
        assert!(
            !db.acquire_link_guest_prov_lock(&lp, "lg-2").await.unwrap(),
            "link-guest must stay blocked while one member guard is still held"
        );

        // Second member guard ends -> refcount drops to 0 and key is deleted; link-guest succeeds.
        db.end_member_provision_guard(&lp).await.unwrap();
        assert_eq!(
            db.ttl_for_test(&siwx_oidc::db::guest_records::link_guest_member_inflight_key(&lp))
                .await,
            -2,
            "member_inflight key must be deleted when refcount hits 0"
        );
        assert!(
            db.acquire_link_guest_prov_lock(&lp, "lg-3").await.unwrap(),
            "link-guest must acquire prov_lock once all member guards have ended"
        );
        db.release_link_guest_prov_lock(&lp, "lg-3").await.unwrap();

        // Defensive: an extra end_member_provision_guard on an absent/expired key never leaves a negative key.
        db.end_member_provision_guard(&lp).await.unwrap();
        assert_eq!(
            db.ttl_for_test(&siwx_oidc::db::guest_records::link_guest_member_inflight_key(&lp))
                .await,
            -2,
            "extra end_member_provision_guard must not leave a negative refcount key"
        );
        assert!(db.acquire_link_guest_prov_lock(&lp, "lg-4").await.unwrap());
        db.release_link_guest_prov_lock(&lp, "lg-4").await.unwrap();
    }
}
