// Portions of this file are derived from siwe-oidc (https://github.com/spruceid/siwe-oidc),
// Copyright Spruce Systems, Inc. and contributors, used under the Apache License 2.0.
// Modified by inblock.io assets GmbH. See NOTICE.

use axum::{
    extract::{rejection::QueryRejection, Form, Json, Path, Query, RawQuery, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
    Router,
};
use axum_extra::{
    headers::{
        authorization::{Basic, Bearer},
        Authorization, ContentType, HeaderMapExt,
    },
    TypedHeader,
};
use headers::Header;
use openidconnect::core::{CoreErrorResponseType, CoreJsonWebKeySet};
use std::time::Duration;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::{
    classify::ServerErrorsFailureClass,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tracing::{info, warn};
use tracing_subscriber::{fmt, EnvFilter};
use webauthn_rs::prelude::*;

use super::account;
use super::admin_token;
use super::compat;
use super::config;
use super::device_auth;
use super::did_assertion::DidPublication;
use super::introspect;
use super::oidc::{self, CustomError, EcdsaSigningKey, ProviderSigner};
use super::resolve;
use super::synapse_client::SynapseClient;
use super::webauthn as wa;
use aqua_auth::{all_cipher_suites, all_did_methods};
use siwx_oidc::client_policy;
use siwx_oidc::db::*;
use siwx_oidc::redact::fingerprint;

// -- Shared application state ----------------------------------------------

#[derive(Clone)]
struct AppState {
    /// The provider's signing backend (`signing_backend`): every private-key
    /// use goes through it, and the JWKS publishes its public key.
    signing_key: Arc<dyn ProviderSigner>,
    /// Verification JWKs for signing keys this provider has RETIRED, published
    /// alongside the live one so that DID assertions minted before a rotation
    /// stay verifiable. Never used to sign — see `oidc::jwks`.
    retired_verification_keys: Arc<Vec<openidconnect::core::CoreJsonWebKey>>,
    config: config::Config,
    redis_client: RedisClient,
    webauthn: Arc<Webauthn>,
    rp_dispatch: Arc<wa::RpDispatch>,
    synapse_client: Option<Arc<SynapseClient>>,
}

/// State subset exposed to the introspection endpoint.
#[derive(Clone)]
pub struct IntrospectState {
    pub mas_shared_secret: Option<String>,
    pub redis_client: RedisClient,
}

impl From<&AppState> for IntrospectState {
    fn from(state: &AppState) -> Self {
        Self {
            mas_shared_secret: state.config.mas_shared_secret.clone(),
            redis_client: state.redis_client.clone(),
        }
    }
}

/// State subset exposed to the admin-token mint endpoint.
///
/// Carries a Synapse client because the mint is only meaningful when the token
/// can be bound to an existing Synapse user — see [`crate::admin_token`].
#[derive(Clone)]
pub struct AdminTokenState {
    pub mas_shared_secret: Option<String>,
    pub redis_client: RedisClient,
    pub synapse_client: Option<Arc<SynapseClient>>,
    /// Localpart the minted token's `username` claim resolves to.
    pub admin_localpart: String,
    /// Already clamped to the permitted window at construction.
    pub admin_token_ttl_secs: u64,
    pub server_name: Option<String>,
}

impl From<&AppState> for AdminTokenState {
    fn from(state: &AppState) -> Self {
        Self {
            mas_shared_secret: state.config.mas_shared_secret.clone(),
            redis_client: state.redis_client.clone(),
            synapse_client: state.synapse_client.clone(),
            admin_localpart: state.config.admin_token_localpart.clone(),
            // Clamped HERE, once, at construction, so no request path can ever
            // observe an out-of-window TTL.
            admin_token_ttl_secs: admin_token::clamp_admin_token_ttl(
                state.config.admin_token_ttl_secs,
            ),
            server_name: state.config.matrix_server_name.clone(),
        }
    }
}

// -- Error → Response conversion -------------------------------------------

impl IntoResponse for CustomError {
    fn into_response(self) -> Response {
        match &self {
            CustomError::BadRequest(msg) => {
                warn!(error = %msg, "bad_request");
            }
            CustomError::BadRequestRegister(e) => {
                warn!(error = ?e, "bad_request_register");
            }
            CustomError::BadRequestToken(e) => {
                warn!(error = ?e, "bad_request_token");
            }
            CustomError::Unauthorized(msg) => {
                warn!(error = %msg, "unauthorized");
            }
            CustomError::InvalidToken(msg) => {
                warn!(error = %msg, "invalid_token");
            }
            CustomError::UnknownCredential(cred_id) => {
                // Expected user condition (stale/revoked passkey), NOT a server fault.
                warn!(credential_fp = %fingerprint(cred_id), "unknown_credential");
            }
            CustomError::RegistrationRefused => {
                warn!("registration_refused");
            }
            CustomError::Gone => {
                warn!("gone");
            }
            // A server-side fault we have already CLASSIFIED, unlike
            // `internal_error`. Logged under its own name so an operator can
            // tell "a dependency is down and we failed closed on purpose" from
            // "something unhandled blew up" without reading either message.
            CustomError::ServiceUnavailable(msg) => {
                warn!(error = %msg, "service_unavailable");
            }
            CustomError::Coded {
                status,
                code: reason,
            } => {
                warn!(status = %status, reason = %reason, "coded_refusal");
            }
            CustomError::Other(e) => {
                warn!(error = %e, "internal_error");
            }
            CustomError::LoginSessionExpired => {
                warn!("login_session_expired");
            }
            CustomError::NotFound | CustomError::Redirect(_) => {}
        }

        match self {
            CustomError::BadRequest(_) => {
                (StatusCode::BAD_REQUEST, self.to_string()).into_response()
            }
            CustomError::BadRequestRegister(e) => {
                (StatusCode::BAD_REQUEST, Json(e)).into_response()
            }
            // RFC 6749 §5.2: `invalid_client` (the client did not authenticate)
            // is a 401; every other token error is a 400.
            CustomError::BadRequestToken(e) => {
                let status = if e.error == CoreErrorResponseType::InvalidClient {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::BAD_REQUEST
                };
                (status, Json(e)).into_response()
            }
            CustomError::Unauthorized(_) => {
                (StatusCode::UNAUTHORIZED, self.to_string()).into_response()
            }
            // RFC 6750 section 3: a rejected bearer token is answered with the Bearer
            // challenge naming `invalid_token`, so a resource server can tell a dead
            // credential from a malformed request.
            CustomError::InvalidToken(_) => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Bearer error="invalid_token""#)],
                self.to_string(),
            )
                .into_response(),
            // 401 + machine-readable discriminator. The client keys on `error` to
            // call `signalUnknownCredential` and shows `message` to the user. The
            // echoed `credential_id` is the exact id the client just presented, so
            // signaling enumerates nothing the caller did not already hold.
            CustomError::UnknownCredential(cred_id) => (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "unknown_credential",
                    "credential_id": cred_id,
                    "message": "This passkey is no longer valid on this server. \
                                Remove it from your device's passkey settings, or sign \
                                in another way and register a new passkey.",
                })),
            )
                .into_response(),
            // A fixed body that names no reason and echoes no credential id.
            CustomError::RegistrationRefused => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "registration failed" })),
            )
                .into_response(),
            CustomError::Gone => (StatusCode::GONE, self.to_string()).into_response(),
            CustomError::NotFound => (StatusCode::NOT_FOUND, self.to_string()).into_response(),
            CustomError::Redirect(uri) => Redirect::to(&uri).into_response(),
            CustomError::LoginSessionExpired => (
                StatusCode::BAD_REQUEST,
                [(header::CACHE_CONTROL, "no-store")],
                axum::response::Html(oidc::sign_in_timed_out_page()),
            )
                .into_response(),
            CustomError::ServiceUnavailable(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string()).into_response()
            }
            CustomError::Coded { status, code } => (
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(serde_json::json!({ "error": code })),
            )
                .into_response(),
            CustomError::Other(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()).into_response()
            }
        }
    }
}

// -- Route handlers --------------------------------------------------------

async fn jwk_set(State(state): State<AppState>) -> Result<Json<CoreJsonWebKeySet>, CustomError> {
    let jwks = oidc::jwks(state.signing_key.as_ref(), &state.retired_verification_keys)?;
    Ok(jwks.into())
}

async fn provider_metadata(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, CustomError> {
    let value = oidc::provider_metadata_value(&state.config, matrix_ready(&state))?;
    Ok(value.into())
}

/// Whether the Matrix-backed features can answer on this deployment, and so
/// may be advertised in discovery: `GET /resolve` and the MSC4191 account
/// actions. Mirrors the two 503 conditions in [`resolve::ResolveError`] and the
/// account actions' 400: no `SIWXOIDC_MATRIX_SERVER_NAME`, or no Synapse client
/// (standalone mode).
fn matrix_ready(state: &AppState) -> bool {
    state.config.matrix_server_name.is_some() && state.synapse_client.is_some()
}

/// A failure of `POST /token`, with whether the client tried HTTP Basic: the
/// 401 for `invalid_client` must then carry a matching challenge (RFC 6749
/// §5.2). The challenge is not sent to a client that authenticated in the form
/// (or not at all), so a browser never shows a credentials prompt for it.
struct TokenEndpointError {
    error: CustomError,
    basic_attempted: bool,
}

/// Seconds a client waits before it retries a `POST /token` that met a server-side fault.
const TOKEN_RETRY_AFTER_SECS: &str = "5";

impl IntoResponse for TokenEndpointError {
    fn into_response(self) -> Response {
        // Not a 4xx: a Matrix client ends the session on any 4xx from the token endpoint,
        // and matrix-js-sdk on any error body with an `errcode`, 5xx included. It retries
        // a 5xx with an RFC 6749 body, and the retry of a refresh whose rotation committed
        // gets the same pair back (I4). The description names no internal error.
        if let CustomError::ServiceUnavailable(_) | CustomError::Other(_) = &self.error {
            warn!(error = %self.error, "token endpoint: server-side fault, answered with a retryable 503");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, TOKEN_RETRY_AFTER_SECS)],
                Json(serde_json::json!({
                    "error": "temporarily_unavailable",
                    "error_description": "The token service is temporarily unavailable; retry.",
                })),
            )
                .into_response();
        }
        let challenge = self.basic_attempted
            && matches!(
                &self.error,
                CustomError::BadRequestToken(e) if e.error == CoreErrorResponseType::InvalidClient
            );
        let mut response = self.error.into_response();
        if challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"siwx-oidc\", charset=\"UTF-8\""),
            );
        }
        response
    }
}

/// What `POST /token` learns about the calling client from the `Authorization`
/// header, and whether the client attempted HTTP Basic (which decides the
/// `WWW-Authenticate` challenge on a failure).
///
/// One header, read as either scheme. A handler that takes
/// `Option<TypedHeader<Authorization<Bearer>>>` and
/// `Option<TypedHeader<Authorization<Basic>>>` as two extractors answers every
/// request that carries the header with a 400 ("invalid HTTP header"), because
/// each extractor rejects a header of the other scheme instead of yielding
/// `None`. That is how `client_secret_basic` never worked here.
///
/// A Basic user name and password are form-urldecoded (`form_urldecode`); a
/// Bearer token is an opaque string and is taken as sent.
fn client_credentials(headers: &HeaderMap) -> (oidc::ClientCredentials, bool) {
    let basic = headers.typed_get::<Authorization<Basic>>();
    let bearer = headers.typed_get::<Authorization<Bearer>>();
    let basic_attempted = basic.is_some();
    let credentials = oidc::ClientCredentials {
        basic_client_id: basic.as_ref().map(|b| form_urldecode(b.username())),
        secret: if let Some(b) = bearer {
            Some(b.token().to_string())
        } else {
            basic.map(|b| form_urldecode(b.password()))
        },
    };
    (credentials, basic_attempted)
}

/// Undo the `application/x-www-form-urlencoded` encoding RFC 6749 section 2.3.1
/// applies to a client id and a secret before they go into a Basic header:
/// `+` is a space and `%XX` a byte. Without it a secret that contains a
/// character that encodes never matches its registration. Bytes that are not
/// UTF-8 once decoded are kept as the `+`-expanded text, which then simply fails
/// the comparison.
fn form_urldecode(value: &str) -> String {
    let spaced = value.replace('+', " ");
    urlencoding::decode(&spaced)
        .map(std::borrow::Cow::into_owned)
        .unwrap_or(spaced)
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<oidc::TokenForm>,
) -> Result<Json<serde_json::Value>, TokenEndpointError> {
    let (credentials, basic_attempted) = client_credentials(&headers);
    let token_response = oidc::token(
        form,
        credentials,
        state.signing_key.as_ref(),
        &state.config,
        &state.redis_client,
        state.synapse_client.as_deref(),
    )
    .await
    .map_err(|e| {
        // OAuth2 RFC 6749 §5.2: token endpoint errors MUST be JSON.
        // Wrap non-Token errors so they always produce a JSON body.
        let error = match e {
            // A server-side fault (the store, a dependency) decides nothing about the
            // grant: `TokenEndpointError` answers it with a retryable 503. A signer's
            // refusal of the token (`signing_backend = socket`) is the 500
            // `server_error` it was raised as: a retry fails the same way, and a 4xx
            // would end a Matrix client's session.
            CustomError::BadRequestToken(_)
            | CustomError::ServiceUnavailable(_)
            | CustomError::Other(_)
            | CustomError::Coded { status: 500, .. } => e,
            CustomError::Unauthorized(msg) => CustomError::BadRequestToken(oidc::TokenError {
                error: CoreErrorResponseType::InvalidClient,
                error_description: msg,
            }),
            other => CustomError::BadRequestToken(oidc::TokenError {
                error: CoreErrorResponseType::InvalidRequest,
                error_description: other.to_string(),
            }),
        };
        TokenEndpointError {
            error,
            basic_attempted,
        }
    })?;
    // Strip null fields (e.g. "id_token": null on refresh responses) because
    // oidc-client-ts treats a present-but-null id_token as a validation target
    // and fails when it cannot decode it as a JWT.
    let mut value = serde_json::to_value(token_response).map_err(|e| TokenEndpointError {
        error: anyhow::anyhow!("Failed to serialize token response: {}", e).into(),
        basic_attempted,
    })?;
    if let serde_json::Value::Object(ref mut map) = value {
        map.retain(|_, v| !v.is_null());
    }
    Ok(value.into())
}

async fn end_session_get(
    State(state): State<AppState>,
    Query(params): Query<oidc::EndSessionParams>,
) -> Result<Response, CustomError> {
    end_session_response(&state, params).await
}

async fn end_session_post(
    State(state): State<AppState>,
    Form(params): Form<oidc::EndSessionParams>,
) -> Result<Response, CustomError> {
    end_session_response(&state, params).await
}

/// RP-initiated logout (`oidc::end_session`): a 303 to the registered
/// `post_logout_redirect_uri`, else the signed-out page.
async fn end_session_response(
    state: &AppState,
    params: oidc::EndSessionParams,
) -> Result<Response, CustomError> {
    let outcome = oidc::end_session(
        params,
        state.signing_key.as_ref(),
        &state.retired_verification_keys,
        &state.config,
        &state.redis_client,
    )
    .await?;
    Ok(match outcome {
        oidc::EndSessionOutcome::Redirect(uri) => Redirect::to(uri.as_str()).into_response(),
        oidc::EndSessionOutcome::SignedOut { ended } => (
            [(header::CACHE_CONTROL, "no-store")],
            axum::response::Html(oidc::signed_out_page(ended)),
        )
            .into_response(),
    })
}

async fn authorize(
    State(state): State<AppState>,
    request_headers: HeaderMap,
    Query(params): Query<oidc::AuthorizeParams>,
) -> Result<(HeaderMap, Redirect), CustomError> {
    // The guest marker routes the request to the hand-off branch (S4): it never reaches
    // the login page. With guest mode off the marker is an ordinary, ignored scope word.
    if state.config.guest_enabled && crate::guest::handoff::scope_has_marker(params.scope.as_str())
    {
        return crate::guest::handoff::authorize(
            &state.config,
            &state.redis_client,
            params,
            &request_headers,
        )
        .await;
    }
    // The configured resources (RFC 8707), which start-up validated.
    let resources = siwx_oidc::resource::Registry::parse(&state.config.resources)
        .map_err(|e| anyhow::anyhow!("the configured resources do not parse: {e}"))?;
    let (url, session_cookie) =
        oidc::authorize_bound(params, &state.redis_client, &resources).await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        session_cookie.to_string().parse().unwrap(),
    );
    Ok((headers, Redirect::to(&url)))
}

async fn no_cache(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    response
}

/// `GET /sign_in/request` ([`oidc::sign_in_request`]).
async fn sign_in_request(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
) -> Result<(HeaderMap, Json<oidc::SignInRequestInfo>), CustomError> {
    let cookies = cookies.map(|TypedHeader(c)| c);
    oidc::sign_in_request(cookies.as_ref(), &state.redis_client, &state.config).await
}

/// `GET /sign_in`. The code is issued for the request `/authorize` bound to the
/// session, never from the query. The query (the authorization parameters the login
/// page repeats on its link) is read only when the login session is gone, to send the
/// user back to a registered redirect URI with an error ([`oidc::expired_sign_in`]).
async fn sign_in(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    RawQuery(query): RawQuery,
) -> Result<(HeaderMap, Redirect), CustomError> {
    // A browser whose only cookie for the issuer was the expired login cookie sends
    // no Cookie header at all.
    let Some(TypedHeader(cookies)) = cookies else {
        return Err(oidc::expired_sign_in(query.as_deref(), &state.redis_client).await);
    };
    // `sign_in` returns ONLY on the success path (a real login that issued a code),
    // surfacing the resolved DID (covers BOTH passkey and wallet, and runs only
    // after the browser confirmed the new-user gate). Error/early returns short-
    // circuit via `?` so the cookie is never set on a failed login.
    //
    // The DID-publication context is built HERE rather than inside `oidc`
    // because this handler is the single place that holds both halves: the
    // process-wide signing key (`AppState::signing_key`) and the advertised
    // issuer (`config.base_url`). `issuer` must be the value OIDC discovery
    // reports, because the shipped verifier compares the assertion's `iss` to
    // the discovery document and rejects a mismatch as "minted by a different
    // provider".
    let publication = DidPublication {
        key: state.signing_key.as_ref(),
        issuer: state.config.base_url.as_str(),
    };
    let signed_in = match oidc::sign_in(
        &state.config.base_url,
        &state.config.supported_did_methods,
        &state.config.supported_pkh_namespaces,
        cookies,
        &state.redis_client,
        state.synapse_client.as_deref(),
        state.config.matrix_server_name.as_deref(),
        Some(&publication),
        Some(&state.config),
    )
    .await
    {
        Ok(signed_in) => signed_in,
        Err(CustomError::LoginSessionExpired) => {
            return Err(oidc::expired_sign_in(query.as_deref(), &state.redis_client).await)
        }
        Err(e) => return Err(e),
    };

    // Mint an opaque login user-session bound to the DID and Set-Cookie it (Path=/,
    // HttpOnly, SameSite=Strict, Secure on https). The cookie value is the opaque
    // token only; the DID lives solely in Redis. A failure to mint must not break a
    // successful login, so it degrades to no cookie (next login is usernameless).
    //
    // Plain-link guest sign-ins NEVER mint or overwrite `siwx_user`, so a guest
    // session cannot clobber an existing member's passkey-picker cookie.
    let mut headers = HeaderMap::new();
    if !signed_in.is_link_guest {
        match state.redis_client.create_user_session(&signed_in.did).await {
            Ok(token) => {
                let cookie = user_cookie_set(&state.config.base_url, &token);
                if let Ok(v) = cookie.parse() {
                    headers.insert(header::SET_COOKIE, v);
                }
            }
            Err(e) => warn!(error = %e, "sign_in: failed to mint user-session cookie"),
        }
    }
    Ok((headers, Redirect::to(signed_in.redirect_url.as_str())))
}

async fn register(
    State(state): State<AppState>,
    Json(payload): Json<SiwxClientMetadata>,
) -> Result<(StatusCode, Json<SiwxClientRegistrationResponse>), CustomError> {
    let policy = oidc::RegistrationPolicy::from_config(&state.config);
    let registration =
        oidc::register(payload, state.config.base_url, &state.redis_client, &policy).await?;
    Ok((StatusCode::CREATED, registration.into()))
}

/// The signed-JWT userinfo variant.
///
/// Carries [`oidc::SiwxUserInfoJsonWebToken`], not `CoreUserInfoJsonWebToken`:
/// the provider-specific `io.inblock.mxid` claim has to be inside the SIGNED
/// document too, or a client registered with a `userinfo_signed_response_alg`
/// would silently see a smaller identity than an unsigned one.
struct UserInfoResponseJWT(Json<oidc::SiwxUserInfoJsonWebToken>);

impl IntoResponse for UserInfoResponseJWT {
    fn into_response(self) -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(ContentType::name(), "application/jwt")
            .body(axum::body::Body::from(
                serde_json::to_string(&self.0 .0).unwrap().replace('"', ""),
            ))
            .unwrap()
    }
}

enum UserInfoResponse {
    Json(Json<oidc::SiwxUserInfoClaims>),
    Jwt(UserInfoResponseJWT),
}

impl IntoResponse for UserInfoResponse {
    fn into_response(self) -> Response {
        match self {
            UserInfoResponse::Json(j) => j.into_response(),
            UserInfoResponse::Jwt(j) => j.into_response(),
        }
    }
}

async fn userinfo(
    State(state): State<AppState>,
    bearer: Option<TypedHeader<Authorization<Bearer>>>,
) -> Result<UserInfoResponse, CustomError> {
    let payload = oidc::UserInfoPayload { access_token: None };
    let claims = oidc::userinfo(
        &state.config,
        state.signing_key.as_ref(),
        bearer.map(|b| b.0 .0),
        payload,
        &state.redis_client,
    )
    .await?;
    Ok(match claims {
        oidc::UserInfoResponse::Json(c) => UserInfoResponse::Json(c.into()),
        oidc::UserInfoResponse::Jwt(c) => UserInfoResponse::Jwt(UserInfoResponseJWT(c.into())),
    })
}

async fn userinfo_post(
    State(state): State<AppState>,
    bearer: Option<TypedHeader<Authorization<Bearer>>>,
    Form(payload): Form<oidc::UserInfoPayload>,
) -> Result<UserInfoResponse, CustomError> {
    let claims = oidc::userinfo(
        &state.config,
        state.signing_key.as_ref(),
        bearer.map(|b| b.0 .0),
        payload,
        &state.redis_client,
    )
    .await?;
    Ok(match claims {
        oidc::UserInfoResponse::Json(c) => UserInfoResponse::Json(c.into()),
        oidc::UserInfoResponse::Jwt(c) => UserInfoResponse::Jwt(UserInfoResponseJWT(c.into())),
    })
}

async fn clientinfo(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<SiwxClientMetadata>, CustomError> {
    Ok(oidc::clientinfo(client_id, &state.redis_client)
        .await?
        .into())
}

async fn client_update(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    bearer: Option<TypedHeader<Authorization<Bearer>>>,
    Json(payload): Json<SiwxClientMetadata>,
) -> Result<(), CustomError> {
    oidc::client_update(
        client_id,
        payload,
        bearer.map(|b| b.0 .0),
        &state.redis_client,
        &oidc::RegistrationPolicy::from_config(&state.config),
    )
    .await
}

async fn client_delete(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    bearer: Option<TypedHeader<Authorization<Bearer>>>,
) -> Result<(StatusCode, ()), CustomError> {
    Ok((
        StatusCode::NO_CONTENT,
        oidc::client_delete(client_id, bearer.map(|b| b.0 .0), &state.redis_client).await?,
    ))
}

async fn healthcheck() {}

/// The legal footer for the server-rendered pages, from the same two settings
/// discovery advertises.
fn legal_footer(config: &config::Config) -> String {
    oidc::legal_footer_html(config.op_tos_uri.as_ref(), config.op_policy_uri.as_ref())
}

// -- RFC 8628 device authorization handlers ---------------------------------

async fn device_authorization_handler(
    State(state): State<AppState>,
    Form(form): Form<device_auth::DeviceAuthRequest>,
) -> Result<Json<device_auth::DeviceAuthResponse>, CustomError> {
    let resp = device_auth::device_authorization(&state.config, &state.redis_client, form).await?;
    Ok(Json(resp))
}

async fn device_page_handler(
    State(state): State<AppState>,
    Query(query): Query<device_auth::DevicePageQuery>,
) -> axum::response::Html<String> {
    device_auth::device_page_with_rp(
        query,
        state.config.base_url.as_str(),
        &legal_footer(&state.config),
        state.rp_dispatch.unified.is_some(),
    )
}

async fn device_verify_handler(
    State(state): State<AppState>,
    Query(query): Query<device_auth::DevicePageQuery>,
) -> Result<Json<device_auth::DeviceVerifyResponse>, CustomError> {
    let code = query.user_code.as_deref().unwrap_or("");
    let resp = device_auth::device_lookup_with_rp(
        &state.redis_client,
        state.synapse_client.as_deref(),
        state.config.matrix_server_name.as_deref(),
        code,
        state.rp_dispatch.unified.is_some(),
    )
    .await?;
    Ok(Json(resp))
}

async fn device_nonce_handler(
    State(state): State<AppState>,
    Query(query): Query<device_auth::DevicePageQuery>,
) -> Result<Json<device_auth::DeviceNonceResponse>, CustomError> {
    let code = query.user_code.as_deref().unwrap_or("");
    let resp = device_auth::device_nonce(&state.config, &state.redis_client, code).await?;
    Ok(Json(resp))
}

async fn device_approve_handler(
    State(state): State<AppState>,
    Json(req): Json<device_auth::DeviceApproveRequest>,
) -> Result<Json<device_auth::DeviceApproveResponse>, CustomError> {
    let synapse = state.synapse_client.as_deref();
    let resp =
        device_auth::device_approve(&state.config, &state.redis_client, req, synapse).await?;
    Ok(Json(resp))
}

/// `true` when a `/account|/device/passkey/start` body carries `{"all": true}` — the
/// "use a different passkey" escape hatch that forces usernameless even with a valid
/// `siwx_user` cookie (mirrors the login `AuthenticateStartBody.all`, H11).
fn payload_force_all(payload: &serde_json::Value) -> bool {
    payload
        .get("all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Extract the opaque `siwx_user` cookie token to scope a passkey picker, or `None`
/// when `force_all` (the `{"all":true}` escape hatch wins) or the cookie is absent.
/// Pure (no Redis) so the escape-hatch + absent-cookie branches are unit-testable; the
/// resolve-to-DID step is [`user_session_scope_did`].
fn user_session_token(
    cookies: &Option<TypedHeader<headers::Cookie>>,
    force_all: bool,
) -> Option<&str> {
    if force_all {
        return None;
    }
    cookies
        .as_ref()
        .and_then(|TypedHeader(c)| c.get(USER_SESSION_COOKIE))
}

/// Resolve the opaque `siwx_user` login cookie to a DID for scoping a passkey picker,
/// or `None` (usernameless) when `force_all`, or when the cookie is absent, forged, or
/// expired. NEVER errors: a Redis hiccup degrades to `None`. Every passkey picker
/// reads the cookie through this: the login handler and the account + device re-auth
/// start handlers.
///
/// Enumeration-safety: the cookie value is an opaque server token (two UUIDs); a
/// forged/guessed value is a Redis miss -> `None` -> usernameless, leaking nothing.
/// The picker is only an OFFER — `verify_credential` (+ `reject_if_new_identity` on
/// the re-auth flows) still runs under the PROVEN DID, so this never relaxes auth.
async fn user_session_scope_did(
    redis: &RedisClient,
    cookies: &Option<TypedHeader<headers::Cookie>>,
    force_all: bool,
) -> Option<String> {
    let token = user_session_token(cookies, force_all)?;
    redis.lookup_user_session(token).await.ok().flatten()
}

/// Build the `detected_mxid` affordance (`@localpart:server_name`) for a scoped
/// picker, or `None` when unscoped or no `matrix_server_name` is configured. Leaks
/// nothing: the DID came from an opaque server-side cookie the caller already owns.
///
/// Async (since 2026-09) because showing the RIGHT mxid — legacy or modern —
/// needs `resolve_identity`, a display-only, best-effort probe (never fails
/// the caller): a Synapse error falls back to the legacy localpart, never the
/// modern one, per `resolve_identity_or_legacy`'s fail-safe direction.
async fn detected_mxid_for(
    synapse: Option<&SynapseClient>,
    server_name: Option<&str>,
    scope_did: Option<&str>,
) -> Option<String> {
    let did = scope_did?;
    let server_name = server_name?;
    let resolved = crate::localpart::resolve_identity_or_legacy(did, synapse).await;
    Some(format!("@{}:{}", resolved.localpart, server_name))
}

async fn device_passkey_start_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<AuthenticateStartResponse>, CustomError> {
    let user_code = payload
        .get("user_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CustomError::BadRequest("Missing user_code".to_string()))?;
    let legacy = payload
        .get("legacy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let force_all = payload_force_all(&payload);
    let entry = device_auth::device_verify(&state.redis_client, user_code).await?;
    let session_id = format!("device_passkey_{}", user_code);
    // Identity-scope the picker to the APPROVER's own passkeys when their opaque
    // `siwx_user` login cookie is present (Path=/ reaches this endpoint via the
    // same-origin fetch from the served /device page — no client change needed). The
    // offer is never the security check: `verify_credential_step` + `reject_if_new_identity`
    // still run under the PROVEN DID. Degrade open: absent/forged/expired cookie, or
    // the `{"all":true}` escape hatch -> None -> usernameless, never an error.
    let mut scope_did = user_session_scope_did(&state.redis_client, &cookies, force_all).await;
    let mut detected_mxid = detected_mxid_for(
        state.synapse_client.as_deref(),
        state.config.matrix_server_name.as_deref(),
        scope_did.as_deref(),
    )
    .await;
    // A request that names its account (`login_hint`) is approved only by that
    // account, so a cookie that scopes the picker to another account's keys would
    // offer only keys that are refused: drop that scope (usernameless). The hint
    // itself never scopes the picker, because a requester-supplied identifier must
    // not list an account's credential ids (see "Passkeys" in AGENTS.md).
    if let Some(expected) = entry.expected_mxid.as_deref() {
        if detected_mxid.as_deref() != Some(expected) {
            scope_did = None;
            detected_mxid = None;
        }
    }
    let rcr = wa::authenticate_start(
        &state.rp_dispatch,
        &state.redis_client,
        &session_id,
        scope_did.as_deref(),
        legacy,
    )
    .await?;
    // Only advertise detected_mxid when the picker is actually scoped (allowCredentials non-empty).
    if rcr.public_key.allow_credentials.is_empty() {
        detected_mxid = None;
    }
    Ok(Json(AuthenticateStartResponse {
        challenge: rcr,
        detected_mxid,
        linked_passkey_login: state.rp_dispatch.unified.is_some(),
        session_id: Some(session_id),
    }))
}

async fn device_passkey_finish_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    request_headers: axum::http::HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<axum::response::Response, CustomError> {
    let user_code = payload
        .get("user_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CustomError::BadRequest("Missing user_code".to_string()))?
        .to_string();
    let expected_session_id = format!("device_passkey_{}", user_code);
    if let Some(provided) = payload.get("session_id").and_then(|v| v.as_str()) {
        if provided != expected_session_id {
            return Err(CustomError::BadRequest("Invalid session_id".to_string()));
        }
    }
    let auth_response: PublicKeyCredential = serde_json::from_value(payload.clone())
        .map_err(|e| CustomError::BadRequest(format!("Invalid credential: {}", e)))?;
    let hints = request_did_hints(&state, &cookies, &request_headers).await;
    let step = wa::verify_credential_step(
        &state.redis_client,
        &expected_session_id,
        &state.rp_dispatch,
        &auth_response,
        &hints,
    )
    .await
    // Route the stale-passkey case to the structured 401 discriminator; keep every
    // other verification failure as the existing 400 BadRequest for this flow.
    .map_err(|e| match e {
        wa::VerifyError::UnknownCredential(id) => CustomError::UnknownCredential(id),
        wa::VerifyError::Other(inner) => CustomError::BadRequest(inner.to_string()),
    })?;
    let hint_cookie = wa::login_hint_cookie(&state.rp_dispatch, &step);
    let resp = match step {
        wa::LoginStep::NeedSecondAssertion(options) => {
            return Ok(Json(serde_json::json!({
                "ok": false,
                "need_second_assertion": true,
                "options": options,
            }))
            .into_response());
        }
        wa::LoginStep::Done { resp, .. } => resp,
    };
    let synapse = state.synapse_client.as_deref();
    let server_name = state.config.matrix_server_name.as_deref();
    let result = device_auth::device_approve_passkey(
        &state.redis_client,
        &user_code,
        &resp.did,
        synapse,
        server_name,
    )
    .await?;
    let mut response = Json(result).into_response();
    if let Some(cookie) = hint_cookie.and_then(|c| axum::http::HeaderValue::from_str(&c).ok()) {
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, cookie);
    }
    Ok(response)
}

// -- WebAuthn route handlers -----------------------------------------------

/// The login session a passkey ceremony of the login page runs under. Its cookie lives
/// as long as the session (300 s), so without it the sign-in has timed out: a 400
/// `{"error":"login_session_expired"}`, on which the login page goes to `/sign_in`, whose
/// answer leads back to the client (`oidc::expired_sign_in`).
fn login_session(
    cookies: Option<TypedHeader<headers::Cookie>>,
) -> Result<(headers::Cookie, String), CustomError> {
    cookies
        .and_then(|TypedHeader(cookies)| {
            let session_id = cookies.get(SESSION_COOKIE_NAME)?.to_string();
            Some((cookies, session_id))
        })
        .ok_or(CustomError::Coded {
            status: 400,
            code: "login_session_expired",
        })
}

async fn webauthn_register_start(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(payload): Json<wa::RegisterStartRequest>,
) -> Result<Json<serde_json::Value>, CustomError> {
    let (_, session_id) = login_session(cookies)?;
    let session_id = session_id.as_str();
    // With a distinct unified RP the offer is options only (ES256, resident
    // key); the browser creates the key and no server write happens.
    if let Some(options) =
        wa::unified_registration_options(&state.rp_dispatch, payload.display_name.as_deref())?
    {
        return Ok(Json(options));
    }
    let ccr = wa::register_start(
        &state.webauthn,
        &state.redis_client,
        session_id,
        payload.display_name,
    )
    .await?;
    Ok(Json(
        serde_json::to_value(&ccr).map_err(|e| anyhow::anyhow!("encode options: {}", e))?,
    ))
}

/// Registration finish. With a distinct unified RP the key is created in the
/// browser and proven by its first login, so every request is answered 410;
/// a single-RP deployment (the default) still verifies and stores the passkey.
async fn webauthn_register_finish(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(reg_response): Json<RegisterPublicKeyCredential>,
) -> Result<Json<wa::RegisterFinishResponse>, CustomError> {
    let (_, session_id) = login_session(cookies)?;
    let session_id = session_id.as_str();
    let resp = wa::register_finish_for(
        &state.rp_dispatch,
        &state.webauthn,
        &state.redis_client,
        session_id,
        reg_response,
    )
    .await?;
    Ok(Json(resp))
}

/// Optional escape-hatch signals for `/webauthn/authenticate/start`. Both forms
/// force usernameless (all keys) even when a valid `siwx_user` cookie is present,
/// for the "use a different passkey" affordance (H11). The body is OPTIONAL: the
/// `#[serde(default)]` + `Option<Json<…>>` keep the existing `body: '{}'` callers
/// working untouched (`{}` deserializes with `all = false`; a missing/unparseable
/// body -> `None` -> not forced).
#[derive(serde::Deserialize, Default)]
struct AuthenticateStartBody {
    #[serde(default)]
    all: bool,
    /// Base64url SubjectPublicKeyInfo of a key the browser just created; names
    /// the signer of the first unified login. Unusable values are ignored.
    #[serde(default)]
    key_hint_spki_b64url: Option<String>,
    /// Ask for the legacy RP (stored and wallet-linked passkeys) instead of the
    /// unified RP. Only meaningful in a two-RP deployment; with one RP both are
    /// the same offer.
    #[serde(default)]
    legacy: bool,
}

#[derive(serde::Deserialize, Default)]
struct AuthenticateStartQuery {
    /// `?all=1` (or any truthy value) forces usernameless from a GET-style caller.
    all: Option<String>,
}

/// Wrapper around the WebAuthn `RequestChallengeResponse` returned by
/// `/webauthn/authenticate/start`. The challenge fields stay EXACTLY where the
/// frontend expects them (`#[serde(flatten)]` keeps `publicKey.challenge` /
/// `publicKey.allowCredentials` / `publicKey.rpId` at the top level), and we add
/// one sibling field the login page uses for the detected-account affordance:
///
/// * `detected_mxid` — `@{localpart}:{server_name}` of the DID this request is
///   scoped to, or `null` when UNSCOPED (no/forged `siwx_user` cookie, `all=1`,
///   or no `server_name` configured). Never leaks anything the caller cannot
///   already prove ownership of (the cookie is an opaque server token).
///
/// When unscoped `detected_mxid` is `null` and the response is byte-shape-identical
/// (modulo the null sibling) to the previous bare `RequestChallengeResponse`,
/// so behavior is unchanged for the usernameless path. Method availability is NOT
/// predicted server-side: the offer is scoped by identity (`allowCredentials`) and
/// whether a method can run here is resolved live by the ceremony / locally by the
/// client, never by a server-reported `methods` hint.
#[derive(serde::Serialize)]
struct AuthenticateStartResponse {
    #[serde(flatten)]
    challenge: RequestChallengeResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    detected_mxid: Option<String>,
    /// True in a two-RP deployment: the login, account, and device pages then offer
    /// "Sign in with a passkey linked to a wallet" (the legacy RP).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    linked_passkey_login: bool,
    /// Ceremony session identifier (returned by `/device/passkey/start` for 2-tap parity).
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
}

async fn webauthn_authenticate_start(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Query(query): Query<AuthenticateStartQuery>,
    body: Option<Json<AuthenticateStartBody>>,
) -> Result<Json<AuthenticateStartResponse>, CustomError> {
    let (cookies, session_id) = login_session(cookies)?;
    let session_id = session_id.as_str();
    // `/sign_in` prefers a verified DID to a wallet signature.
    wa::forget_verified_did(&state.redis_client, session_id).await?;

    // Escape hatch: `?all=1` OR JSON `{"all": true}` forces usernameless even with
    // a cookie ("use a different passkey").
    let key_hint = body
        .as_ref()
        .and_then(|Json(b)| b.key_hint_spki_b64url.clone());
    let legacy = body.as_ref().map(|Json(b)| b.legacy).unwrap_or(false);
    let force_all = body.map(|Json(b)| b.all).unwrap_or(false)
        || query
            .all
            .as_deref()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    // Read the opaque `siwx_user` cookie -> DID through the helper every passkey
    // picker shares. A missing/forged/expired token or a Redis fault resolves to
    // None -> usernameless (enumeration-safe); when forced, there is no lookup.
    let scope_did = user_session_scope_did(
        &state.redis_client,
        &Some(TypedHeader(cookies.clone())),
        force_all,
    )
    .await;

    let challenge = wa::authenticate_start_with_hint(
        &state.rp_dispatch,
        &state.redis_client,
        session_id,
        scope_did.as_deref(),
        legacy,
        key_hint.as_deref(),
    )
    .await?;

    // When (and only when) scoped by a valid cookie, surface the detected account
    // so the login page can show "Signing in as …". Needs server_name; without it
    // we report null. The picker is scoped by identity (allowCredentials); whether a
    // method can actually run here is resolved live by the ceremony / locally by the
    // client, never predicted server-side. Unscoped (no/forged cookie or all=1) ->
    // detected_mxid_for's own scope_did?-check yields None, identical to before.
    let detected_mxid = detected_mxid_for(
        state.synapse_client.as_deref(),
        state.config.matrix_server_name.as_deref(),
        scope_did.as_deref(),
    )
    .await;

    Ok(Json(AuthenticateStartResponse {
        challenge,
        detected_mxid,
        linked_passkey_login: state.rp_dispatch.unified.is_some(),
        session_id: None,
    }))
}

/// Login passkey-finish response: the verified DID plus a server-REPORTED
/// new-user signal so the browser can gate accidental new-account creation.
///
/// New-account creation at login is GATED in the FRONTEND (Task 5): the server
/// does NOT block here. `authenticate_finish` only stores `verified_did` in the
/// session; provisioning still happens exclusively at `/sign_in`, which the
/// browser navigates to only after the user confirms. So `new_user: true` +
/// cancel = no `/sign_in` = zero Synapse state. When no Synapse client is
/// configured we cannot detect new identities, so `new_user` is `false` (behaves
/// exactly as before) and `mxid` is empty.
#[derive(serde::Serialize)]
struct WebauthnAuthenticateFinishResponse {
    ok: bool,
    did: String,
    /// True iff this DID has NO existing Matrix account (signing in would CREATE
    /// one). Server-reported only; the browser decides whether to proceed.
    new_user: bool,
    /// The `@localpart:server_name` this DID resolves to (empty when no Synapse
    /// client / server_name is configured), so the gate can show the user which
    /// account they are about to create / enter.
    mxid: String,
}

/// Gather DID hints from the request's `aqua_did_hint` cookies and `siwx_user`
/// login session (in order of trust). Used by unified-RP verification endpoints.
async fn request_did_hints(
    state: &AppState,
    cookies: &Option<TypedHeader<headers::Cookie>>,
    request_headers: &axum::http::HeaderMap,
) -> Vec<aqua_auth::DidHint> {
    let mut hints: Vec<aqua_auth::DidHint> = Vec::new();
    for value in request_headers.get_all(axum::http::header::COOKIE) {
        if let Ok(raw) = value.to_str() {
            hints.extend(aqua_auth::hints_from_cookie_header(raw));
        }
    }
    if let Some(did) = user_session_scope_did(&state.redis_client, cookies, false).await {
        hints.extend(aqua_auth::DidHint::parse(&did));
    }
    hints
}

async fn webauthn_authenticate_finish(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    request_headers: axum::http::HeaderMap,
    Json(auth_response): Json<PublicKeyCredential>,
) -> Result<axum::response::Response, CustomError> {
    let (cookies, session_id) = login_session(cookies)?;
    let session_id = session_id.as_str();

    // Hints for the unified login, in order of trust: the `aqua_did_hint`
    // cookies, then the `siwx_user` session DID. A hint only ever picks among
    // the two keys the assertion itself recovers.
    let hints = request_did_hints(&state, &Some(TypedHeader(cookies)), &request_headers).await;

    let step = wa::authenticate_finish_step(
        &state.redis_client,
        session_id,
        &state.rp_dispatch,
        auth_response,
        &hints,
    )
    .await?;
    let hint_cookie = wa::login_hint_cookie(&state.rp_dispatch, &step);
    let resp = match step {
        wa::LoginStep::Done { resp, .. } => resp,
        wa::LoginStep::NeedSecondAssertion(options) => {
            // A plain re-prompt: the browser asks for the same credential again.
            return Ok(Json(serde_json::json!({
                "ok": false,
                "need_second_assertion": true,
                "options": options,
            }))
            .into_response());
        }
    };

    // Detection only (no blocking, no change to provisioning). The verified DID
    // is already stored in the session by authenticate_finish; the new-user gate
    // is enforced by the frontend, which navigates to /sign_in only on confirm.
    // new_user detection depends ONLY on the Synapse client (None -> false, i.e.
    // behave as today, cannot detect). mxid additionally needs server_name to be
    // a well-formed @localpart:server_name; without it we report the empty string.
    // Both come from resolve_identity_or_legacy, which is infallible: a Synapse
    // probe error degrades to `{ legacy_localpart, is_new: false }` rather than
    // blocking this response (matches the historical `.unwrap_or(false)` degrade).
    let (new_user, mxid) = match state.synapse_client.as_deref() {
        Some(synapse) => {
            let resolved =
                crate::localpart::resolve_identity_or_legacy(&resp.did, Some(synapse)).await;
            let mxid = match state.config.matrix_server_name.as_deref() {
                Some(server_name) => format!("@{}:{}", resolved.localpart, server_name),
                None => String::new(),
            };
            (resolved.is_new, mxid)
        }
        // No Synapse client -> cannot detect; behave as today.
        None => (false, String::new()),
    };

    let mut response = Json(WebauthnAuthenticateFinishResponse {
        ok: resp.ok,
        did: resp.did,
        new_user,
        mxid,
    })
    .into_response();
    if let Some(cookie) = hint_cookie.and_then(|c| axum::http::HeaderValue::from_str(&c).ok()) {
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, cookie);
    }
    Ok(response)
}

// -- Account linking route handlers (Phase 2) ------------------------------

async fn webauthn_link_start(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
) -> Result<Json<CreationChallengeResponse>, CustomError> {
    let (cookies, session_id) = login_session(cookies)?;
    let session_id = session_id.as_str();
    let session = state
        .redis_client
        .get_session(session_id.to_string())
        .await?
        .ok_or(CustomError::Coded {
            status: 400,
            code: "login_session_expired",
        })?;

    // Verify the siwx cookie to prove DID ownership.
    let primary_did = oidc::verify_siwx_cookie(
        &cookies,
        &session,
        &state.config.supported_did_methods,
        &state.config.supported_pkh_namespaces,
    )?;
    // M6: a guest DID never links a passkey through a signature.
    oidc::refuse_guest_did(&state.redis_client, &primary_did).await?;
    // AuthIdentity.tla (NoLinkToDeadAccount): never link a passkey to a
    // deactivated or erased account (closes 2026-08-02 dead-account link gap).
    wa::reject_if_dead_account_for_link(
        state.synapse_client.as_deref(),
        &state.redis_client,
        &primary_did,
    )
    .await?;

    let ccr = wa::link_start(
        &state.webauthn,
        &state.redis_client,
        session_id,
        &primary_did,
        None,
    )
    .await?;
    Ok(Json(ccr))
}

async fn webauthn_link_finish(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(reg_response): Json<RegisterPublicKeyCredential>,
) -> Result<Json<wa::LinkFinishResponse>, CustomError> {
    let (_, session_id) = login_session(cookies)?;
    let resp = wa::link_finish_guarded(
        &state.webauthn,
        &state.redis_client,
        state.synapse_client.as_deref(),
        &session_id,
        reg_response,
    )
    .await?;
    Ok(Json(resp))
}

// -- Account management route handlers (MSC4191/MSC4312) --------------------

/// `Set-Cookie` value that establishes the authenticated account session.
fn account_cookie_set(base_url: &url::Url, token: &str) -> String {
    let secure = if base_url.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}={}; Max-Age={}; Path=/account; HttpOnly; SameSite=Strict{}",
        account::ACCOUNT_SESSION_COOKIE,
        token,
        account::ACCOUNT_SESSION_TTL,
        secure
    )
}

/// `Set-Cookie` value that clears the account session (terminal actions).
fn account_cookie_clear(base_url: &url::Url) -> String {
    let secure = if base_url.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}=; Max-Age=0; Path=/account; HttpOnly; SameSite=Strict{}",
        account::ACCOUNT_SESSION_COOKIE,
        secure
    )
}

/// Cookie name for the opaque login user-session (the identity hint that scopes
/// the passkey picker). Distinct from [`account::ACCOUNT_SESSION_COOKIE`]: this
/// one is `Path=/` so it is sent to `/webauthn/authenticate/start`, and its value
/// is an OPAQUE token (never a DID). A forged/expired value is a Redis miss ->
/// usernameless fallback (the enumeration-safety invariant).
const USER_SESSION_COOKIE: &str = "siwx_user";

/// `Set-Cookie` value that establishes the opaque login user-session. Mirrors
/// [`account_cookie_set`] but with `Path=/` (so it reaches the login-time
/// `/webauthn/authenticate/start`) and the longer [`USER_SESSION_LIFETIME`].
pub(crate) fn user_cookie_set(base_url: &url::Url, token: &str) -> String {
    let secure = if base_url.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}={}; Max-Age={}; Path=/; HttpOnly; SameSite=Strict{}",
        USER_SESSION_COOKIE, token, USER_SESSION_LIFETIME, secure
    )
}

/// `Set-Cookie` value that clears the opaque login user-session (escape hatch /
/// sign-out). Mirrors [`account_cookie_clear`] with `Path=/`.
fn user_cookie_clear(base_url: &url::Url) -> String {
    let secure = if base_url.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict{}",
        USER_SESSION_COOKIE, secure
    )
}

/// True for outcomes that destroy the identity the session was bound to, so the
/// cookie must be cleared rather than (re)issued.
fn outcome_is_terminal(outcome: &account::ActionOutcome) -> bool {
    matches!(
        outcome,
        account::ActionOutcome::Erased | account::ActionOutcome::Deactivated
    )
}

/// Read the account-session cookie value, tolerating a wholly-absent Cookie
/// header (first-time visitors have no cookies at all).
fn account_session_token(cookies: &Option<TypedHeader<headers::Cookie>>) -> Option<&str> {
    cookies
        .as_ref()
        .and_then(|TypedHeader(c)| c.get(account::ACCOUNT_SESSION_COOKIE))
}

/// Turn a successful re-auth ([`account::AuthedAction`]) into a response that
/// also (a) issues the account-session cookie, and (b) carries the CSRF token so
/// the page can drive subsequent actions without a fresh signature. Terminal
/// outcomes (erase/deactivate) clear the cookie instead.
async fn authed_action_response(
    state: &AppState,
    authed: account::AuthedAction,
) -> Result<(axum::http::HeaderMap, Json<account::AccountActionResponse>), CustomError> {
    let mut response = authed.response;
    let mut headers = axum::http::HeaderMap::new();
    let cookie = if outcome_is_terminal(&response.outcome) {
        account_cookie_clear(&state.config.base_url)
    } else {
        let (token, csrf) =
            account::create_account_session(&state.redis_client, &authed.did).await?;
        response.csrf = Some(csrf);
        // Re-inject the login scoping cookie: a user who just proved ownership of
        // `authed.did` to manage their account also gets an opaque login
        // user-session, so their next login picker is scoped. Reuses the same DID;
        // best-effort (a mint failure must not fail account management).
        match state.redis_client.create_user_session(&authed.did).await {
            Ok(user_token) => {
                let user_cookie = user_cookie_set(&state.config.base_url, &user_token);
                if let Ok(v) = axum::http::HeaderValue::from_str(&user_cookie) {
                    // append (not insert): coexist with the account-session Set-Cookie.
                    headers.append(axum::http::header::SET_COOKIE, v);
                }
            }
            Err(e) => warn!(error = %e, "account re-auth: failed to mint user-session cookie"),
        }
        account_cookie_set(&state.config.base_url, &token)
    };
    if let Ok(v) = axum::http::HeaderValue::from_str(&cookie) {
        headers.append(axum::http::header::SET_COOKIE, v);
    }
    Ok((headers, Json(response)))
}

/// `GET /resolve?did=…` | `?mxid=…` — the public DID <-> MXID lookup.
///
/// Unauthenticated by design (everything it returns is already publicly
/// computable or publicly readable — see [`resolve`]'s module doc), and its
/// errors render themselves rather than going through [`CustomError`], because
/// none of them may become a 500.
///
/// # The query is extracted FALLIBLY, and that is the contract, not a style choice
///
/// Taking `Query<ResolveQuery>` directly means a query string serde cannot
/// deserialize is rejected by the extractor **before this handler runs**, so
/// [`resolve::ResolveError::into_response`] never executes and the caller gets
/// axum's own `text/plain` body instead of the documented
/// `{"error", "message"}` envelope. That was live on dev: `?did=a&did=b`
/// answered `400 Failed to deserialize query string: .: duplicate field ` did` `
/// as plain text, contradicting `docs/api/openapi.yaml`, where `ResolveError`
/// is `required: [error, message]`.
///
/// Every documented error on this route is a `ResolveError`, so the rejection
/// has to be converted into one rather than escaping around it. Taking
/// `Result<Query<_>, QueryRejection>` keeps the extractor's parsing and moves
/// its failure back under our renderer.
///
/// Pinned by `tests/e2e_resolve_http.rs::`
/// `a_repeated_query_parameter_is_rejected_with_the_documented_error_envelope`,
/// which asserts the envelope over real HTTP — the unit tests in
/// [`resolve`] cannot see this, because they build a `ResolveQuery` by hand and
/// never cross the extractor at all.
async fn resolve_handler(
    State(state): State<AppState>,
    query: Result<Query<resolve::ResolveQuery>, QueryRejection>,
) -> Result<Json<resolve::ResolveResponse>, resolve::ResolveError> {
    let Query(query) = query.map_err(|rejection| {
        resolve::ResolveError::BadRequest(format!(
            "could not read the query string ({rejection}). Pass exactly one of \
             `did=<did>` or `mxid=@localpart:server`, and pass it only once."
        ))
    })?;
    let synapse = state.synapse_client.as_deref();
    Ok(Json(resolve::resolve(&state.config, synapse, query).await?))
}

async fn account_page_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Query(query): Query<account::AccountPageQuery>,
) -> axum::response::Html<String> {
    // If a live account session is present, render the page already-authenticated
    // (no fresh signature for this or subsequent actions).
    let csrf = match account_session_token(&cookies) {
        Some(token) => account::lookup_account_session(&state.redis_client, token)
            .await
            .map(|s| s.csrf),
        None => None,
    };
    let return_origins = state
        .config
        .validated_account_return_origins()
        .unwrap_or_default();
    account::account_page_with_options(
        query,
        state.config.base_url.as_str(),
        csrf.as_deref(),
        &legal_footer(&state.config),
        state.rp_dispatch.unified.is_some(),
        &return_origins,
    )
}

async fn account_nonce_handler(
    State(state): State<AppState>,
    Query(query): Query<account::AccountPageQuery>,
) -> Result<Json<account::AccountNonceResponse>, CustomError> {
    let action = query.action.as_deref().unwrap_or("");
    let resp = account::account_nonce(&state.config, &state.redis_client, action).await?;
    Ok(Json(resp))
}

async fn account_wallet_handler(
    State(state): State<AppState>,
    Json(req): Json<account::AccountWalletRequest>,
) -> Result<(axum::http::HeaderMap, Json<account::AccountActionResponse>), CustomError> {
    let synapse = state.synapse_client.as_deref();
    let authed = account::account_wallet(
        &state.config,
        req,
        synapse,
        &state.redis_client,
        state.config.matrix_server_name.as_deref(),
    )
    .await?;
    authed_action_response(&state, authed).await
}

/// `POST /account/action` — execute an action against the live account session
/// (cookie + CSRF), with NO fresh wallet/passkey signature. This is what removes
/// the "multiple authentications" defect: one re-auth covers the whole session.
async fn account_action_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(req): Json<account::AccountActionRequest>,
) -> Result<(axum::http::HeaderMap, Json<account::AccountActionResponse>), CustomError> {
    let token = account_session_token(&cookies);
    let synapse = state.synapse_client.as_deref();
    let response = account::account_action(
        &state.redis_client,
        token,
        req,
        synapse,
        state.config.matrix_server_name.as_deref(),
    )
    .await?;

    let mut headers = axum::http::HeaderMap::new();
    if outcome_is_terminal(&response.outcome) {
        if let Some(t) = token {
            account::destroy_account_session(&state.redis_client, t).await;
        }
        if let Ok(v) =
            axum::http::HeaderValue::from_str(&account_cookie_clear(&state.config.base_url))
        {
            headers.insert(axum::http::header::SET_COOKIE, v);
        }
    }
    Ok((headers, Json(response)))
}

/// `POST /account/sign_out`: the account page's explicit sign-out. Ends this
/// browser's account session and `siwx_user` picker hint (each found by the
/// digest of the cookie presented) and clears both cookies; the sessions of
/// other browsers stay. Idempotent: without cookies it clears them all the
/// same. A store fault is the retryable 503, never a sign-out that reports
/// success while a session stays live.
async fn account_sign_out_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
) -> Result<(axum::http::HeaderMap, Json<serde_json::Value>), CustomError> {
    if let Some(token) = account_session_token(&cookies) {
        state
            .redis_client
            .end_own_session(OwnSession::Account, token)
            .await
            .map_err(oidc::store_unavailable)?;
    }
    if let Some(token) = cookies
        .as_ref()
        .and_then(|TypedHeader(c)| c.get(USER_SESSION_COOKIE))
    {
        state
            .redis_client
            .end_own_session(OwnSession::PickerHint, token)
            .await
            .map_err(oidc::store_unavailable)?;
    }
    let mut headers = axum::http::HeaderMap::new();
    for cookie in [
        account_cookie_clear(&state.config.base_url),
        user_cookie_clear(&state.config.base_url),
    ] {
        if let Ok(v) = axum::http::HeaderValue::from_str(&cookie) {
            headers.append(axum::http::header::SET_COOKIE, v);
        }
    }
    info!("account page sign-out");
    siwx_oidc::state::emit_state_marker(
        siwx_oidc::state::CanonicalState::OwnedAcctSignedOut,
        "rust:account",
        siwx_oidc::state::MarkerMode::Asserted,
    );
    Ok((headers, Json(serde_json::json!({ "signed_out": true }))))
}

async fn account_passkey_start_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, CustomError> {
    let action = payload.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let _parsed_action = account::parse_action(action)?;
    let device_id = payload
        .get("device_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let legacy = payload
        .get("legacy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let force_all = payload_force_all(&payload);
    let session_id = format!(
        "{}{}",
        account::ACCOUNT_PASSKEY_CEREMONY_PREFIX,
        uuid::Uuid::new_v4()
    );
    // Identity-scope the account re-auth picker to the OWNER's own passkeys when their
    // opaque `siwx_user` login cookie is present (Path=/ reaches this endpoint). The
    // offer is never the security check: `reject_if_new_identity` + the proven DID at
    // `/account/passkey/finish` enforce account ownership. Degrade open: absent/forged/
    // expired cookie or the `{"all":true}` escape hatch -> None -> usernameless.
    let scope_did = user_session_scope_did(&state.redis_client, &cookies, force_all).await;
    let rcr = wa::authenticate_start(
        &state.rp_dispatch,
        &state.redis_client,
        &session_id,
        scope_did.as_deref(),
        legacy,
    )
    .await?;
    account::bind_passkey_ceremony(&state.redis_client, &session_id, action, device_id).await?;
    if state.rp_dispatch.unified.is_some() {
        let marker = if legacy {
            siwx_oidc::state::CanonicalState::OwnedAcctPasskeyLegacyFallback
        } else {
            siwx_oidc::state::CanonicalState::OwnedAcctPasskeyUnifiedStart
        };
        siwx_oidc::state::emit_state_marker(
            marker,
            "rust:account",
            siwx_oidc::state::MarkerMode::Asserted,
        );
    }
    let mut value = serde_json::to_value(&rcr)
        .map_err(|e| anyhow::anyhow!("Failed to serialize challenge: {}", e))?;
    value["session_id"] = serde_json::json!(session_id);
    value["linked_passkey_login"] = serde_json::json!(state.rp_dispatch.unified.is_some());
    if !rcr.public_key.allow_credentials.is_empty() {
        if let Some(mxid) = detected_mxid_for(
            state.synapse_client.as_deref(),
            state.config.matrix_server_name.as_deref(),
            scope_did.as_deref(),
        )
        .await
        {
            value["detected_mxid"] = serde_json::json!(mxid);
        }
    }
    Ok(Json(value))
}

async fn account_passkey_finish_handler(
    State(state): State<AppState>,
    cookies: Option<TypedHeader<headers::Cookie>>,
    request_headers: axum::http::HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<axum::response::Response, CustomError> {
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CustomError::BadRequest("Missing action".to_string()))?
        .to_string();

    let session_id = payload
        .get("session_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CustomError::BadRequest("Missing session_id".to_string()))?;

    let device_id = payload
        .get("device_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let hints = request_did_hints(&state, &cookies, &request_headers).await;
    let synapse = state.synapse_client.as_deref();
    let req = account::AccountPasskeyFinishRequest {
        action,
        device_id,
        credential: payload.clone(),
    };
    let outcome = account::account_passkey_finish(
        &state.redis_client,
        session_id,
        &state.rp_dispatch,
        &hints,
        req,
        synapse,
        state.config.matrix_server_name.as_deref(),
    )
    .await?;
    match outcome {
        account::AccountPasskeyFinishOutcome::NeedSecondAssertion(options) => {
            Ok(Json(serde_json::json!({
                "ok": false,
                "need_second_assertion": true,
                "options": options,
            }))
            .into_response())
        }
        account::AccountPasskeyFinishOutcome::Done {
            authed,
            hint_cookie,
        } => {
            let (mut headers, json) = authed_action_response(&state, authed).await?;
            if let Some(cookie) =
                hint_cookie.and_then(|c| axum::http::HeaderValue::from_str(&c).ok())
            {
                headers.append(axum::http::header::SET_COOKIE, cookie);
            }
            Ok((headers, json).into_response())
        }
    }
}

// -- Application entry point -----------------------------------------------

/// The configured `default_clients`, each as the entry [`ClientEntry`] keeps: configured
/// with its secret (and registration access token, if any) in the clear, held as their
/// digests. Every entry passes `client_policy::validate_static_client` for this
/// deployment, so a client the server could not honour safely stops start-up, naming the
/// client and the rule, before anything is written.
fn parse_default_clients(config: &config::Config) -> anyhow::Result<Vec<(String, ClientEntry)>> {
    let deployment = client_policy::Deployment {
        mail_domain: config.mail_domain.as_deref(),
        delegated_auth: oidc::delegated_auth_enabled(config),
        synapse_configured: config.synapse_endpoint.is_some(),
    };
    client_policy::parse_static_clients(&config.default_clients, deployment)
        .map_err(anyhow::Error::msg)
}

fn log_pruned_static_clients(pruned: usize) {
    if pruned > 0 {
        info!(
            pruned,
            "deleted static clients that default_clients no longer names"
        );
    }
}

/// Make the static clients in Redis equal the configured `default_clients`, at every
/// start: each is written with no expiry, and each client an earlier start wrote that the
/// map no longer names is deleted. Every instance that shares one Redis must carry the
/// same map: the last start wins.
async fn store_default_clients(config: &config::Config, db: &RedisClient) -> anyhow::Result<()> {
    let mut clients = parse_default_clients(config)?;
    // Guest mode (S4b): the portal's client is a static public client, seeded here from
    // `guest_client_*` so that code issuance can read it. A start-up that cannot seed it
    // stops, and so does a `default_clients` entry that claims its id.
    if let Some((id, entry)) =
        crate::guest::guest_client_entry(config).map_err(anyhow::Error::msg)?
    {
        if clients.iter().any(|(existing, _)| *existing == id) {
            anyhow::bail!("default_clients names {id:?}, which is guest_client_id");
        }
        clients.push((id, entry));
    }
    let pruned = db.sync_static_clients(clients).await?;
    log_pruned_static_clients(pruned);
    Ok(())
}

/// How long the start-up prune waits before its first retry, and the longest it ever waits.
const PRUNE_FIRST_RETRY: std::time::Duration = std::time::Duration::from_secs(1);
const PRUNE_RETRY_CAP: std::time::Duration = std::time::Duration::from_secs(60);

/// Run `prune` until it succeeds once, and return how many clients it deleted.
///
/// A failure is logged and retried after `first_wait`, then after twice as long each time,
/// up to `cap`: a Redis that is only slow to come up is found quickly, and one that stays
/// down is asked about once per `cap`. `pause` is how the task waits (`tokio::time::sleep`
/// in the server; the tests record the waits instead of sitting through them).
async fn prune_until_done<Prune, PruneFut, Pause, PauseFut>(
    mut prune: Prune,
    mut pause: Pause,
    first_wait: std::time::Duration,
    cap: std::time::Duration,
) -> usize
where
    Prune: FnMut() -> PruneFut,
    PruneFut: std::future::Future<Output = anyhow::Result<usize>>,
    Pause: FnMut(std::time::Duration) -> PauseFut,
    PauseFut: std::future::Future<Output = ()>,
{
    let mut wait = first_wait.min(cap);
    loop {
        match prune().await {
            Ok(pruned) => return pruned,
            Err(e) => {
                warn!(
                    error = %e,
                    retry_in_secs = wait.as_secs_f64(),
                    "could not prune removed static clients; they stay registered until a prune succeeds"
                );
                pause(wait).await;
                wait = wait.saturating_mul(2).min(cap);
            }
        }
    }
}

/// With no `default_clients` there is nothing to write, and start-up must keep needing no
/// Redis, as it does for every deployment without static clients
/// (`tests/graceful_shutdown.rs` pins that). The clients an earlier configuration named
/// are pruned in a background task that keeps retrying until one prune succeeds: a removed
/// client with no expiry must not stay registered because Redis was briefly unreachable at
/// start-up.
fn prune_static_clients_in_background(redis_client: &RedisClient) {
    let redis_client = redis_client.clone();
    tokio::spawn(async move {
        let pruned = prune_until_done(
            || redis_client.sync_static_clients(Vec::new()),
            tokio::time::sleep,
            PRUNE_FIRST_RETRY,
            PRUNE_RETRY_CAP,
        )
        .await;
        log_pruned_static_clients(pruned);
    });
}

/// What is logged without `RUST_LOG`. The audit events have a target of their own, which
/// `siwx_oidc=info` does not cover.
const DEFAULT_LOG_FILTER: &str = "siwx_oidc=info,tower_http=info,guest_audit=info,warn";

pub async fn main() {
    // Precedence and the naming contract (SIWXOIDC_ / siwx-oidc.toml, with the
    // legacy SIWEOIDC_ / siwe-oidc.toml still read) live in `config::figment`.
    let figment = config::figment();
    let mut config = figment.extract::<config::Config>().unwrap();
    let legacy_names = config::LegacyNames::detect(&figment);

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));

    match config.log_format.as_str() {
        "json" => {
            fmt()
                .json()
                .with_env_filter(env_filter)
                .with_target(true)
                .init();
        }
        _ => {
            fmt().with_env_filter(env_filter).with_target(true).init();
        }
    }

    // Tracing exists only now, so the legacy-name check made above is reported
    // here. Names only: several of these variables hold secrets.
    if !legacy_names.is_empty() {
        warn!(
            legacy_env_vars = %legacy_names.env_vars.join(","),
            legacy_config_file = %legacy_names
                .file
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            "deprecated configuration names in use: the {} environment prefix is now {} \
             and {} is now {}. The legacy names are still read and no removal is \
             scheduled; where a key is set under both, the new name wins.",
            config::LEGACY_ENV_PREFIX,
            config::ENV_PREFIX,
            config::LEGACY_CONFIG_FILE,
            config::CONFIG_FILE,
        );
    }

    // Secrets that live in files are read here, once, before anything connects or uses
    // them; a refusal exits non-zero and names the setting and the path, never content.
    config
        .read_secret_files()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    // Fail fast when the dual-write flag names a Redis we cannot open. Lazy
    // resolution would degrade to legacy-only, silently and permanently, while
    // the operator believed the shared store was live.
    siwx_oidc::credential_store::probe_at_boot()
        .await
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    // Validate configured DID methods against the aqua-auth registry.
    {
        let registered: Vec<String> = all_did_methods()
            .iter()
            .map(|m| m.method_name().to_string())
            .collect();
        for method in &config.supported_did_methods {
            assert!(
                registered.contains(method),
                "FATAL: configured DID method '{}' is not registered in aqua-auth (registered: {:?})",
                method, registered
            );
        }
        let registered_ns: Vec<String> = all_cipher_suites()
            .iter()
            .map(|cs| cs.namespace().to_string())
            .collect();
        for ns in &config.supported_pkh_namespaces {
            assert!(
                registered_ns.contains(ns),
                "FATAL: configured pkh namespace '{}' is not registered in aqua-auth (registered: {:?})",
                ns, registered_ns
            );
        }
    }

    // Guest mode (S1): a misconfigured guest path exits non-zero here, before anything binds.
    crate::guest::validate_guest_config(&config).unwrap_or_else(|e| panic!("FATAL: {e}"));
    config
        .meeting_delete_old_rooms_before_ms()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    // SS4: flag 1 requires flag 2; a refused combination exits here, before anything binds.
    config
        .check_session_end_flags()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    // Grok D4: refuse invalid/wildcard/non-https account_return_origins before binding.
    config
        .validated_account_return_origins()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    let grant_lifetime = config
        .grant_lifetime()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));
    if grant_lifetime.is_configured() {
        info!(
            global_secs = ?grant_lifetime.global_secs,
            per_client = grant_lifetime.per_client_secs.len(),
            "absolute grant lifetime configured"
        );
    }
    if config.reuse_revokes_grant {
        info!("refresh token reuse enforcement on: a reuse event revokes its grant");
    }
    // Checked whether or not a static client uses it, before anything reads Redis.
    client_policy::validate_mail_domain(config.mail_domain.as_deref())
        .unwrap_or_else(|e| panic!("FATAL: {e}"));
    // The resource servers this provider issues tokens for (RFC 8707): every
    // entry must parse and be canonical before anything is served.
    let resources = siwx_oidc::resource::Registry::parse(&config.resources)
        .unwrap_or_else(|e| panic!("FATAL: {e}"));
    let chat_server = config.synapse_endpoint.is_some()
        && config.mas_shared_secret.is_some()
        && config
            .matrix_server_name
            .as_deref()
            .is_some_and(|name| !name.is_empty());
    resources
        .check_deployment(&config.default_clients, chat_server)
        .unwrap_or_else(|e| panic!("FATAL: {e}"));
    if !resources.is_empty() {
        info!(
            scopes = %resources.scopes().join(" "),
            "resources configured: requests bound to one get RFC 9068 JWT access tokens"
        );
    }
    let redis_client = RedisClient::new(&config.redis_url)
        .await
        .expect("Could not build Redis client")
        .with_grant_lifetime(grant_lifetime)
        .with_reuse_enforcement(config.reuse_revokes_grant);

    // Configured clients are written before the server listens, and a failure stops
    // start-up.
    if config.default_clients.is_empty() && !config.guest_enabled {
        prune_static_clients_in_background(&redis_client);
    } else {
        store_default_clients(&config, &redis_client)
            .await
            .expect("Could not store default_clients");
    }

    // The `kid` is NOT chosen here. Both branches let `EcdsaSigningKey` derive
    // it from the public key, because this used to stamp the literal `"key1"` on
    // BOTH branches — configured key and random fallback shared one identifier,
    // so a restart silently swapped the key underneath a stable `kid` and every
    // durably-stored assertion started failing as "bad signature". See the
    // `EcdsaSigningKey` type doc in `siwx_oidc::signing` (H4). Do not reintroduce
    // a literal.
    let backend = config
        .signing_backend()
        .unwrap_or_else(|e| panic!("FATAL: {e}"));
    let signing_key: Arc<dyn ProviderSigner> = match backend {
        config::SigningBackend::Socket { path, timeout } => {
            // The key lives in the signer process; this one never holds or
            // generates one. A signer that cannot be asked, or that names a `kid`
            // its key does not derive to, stops the start. So does one that would
            // refuse every token this server asks for (another issuer, a token
            // lifetime above its limit, or 0): its healthcheck would stay green
            // while every sign-in failed.
            let signer = siwx_oidc::signing::socket::SocketSigner::connect(path.clone(), timeout)
                .await
                .unwrap_or_else(|e| {
                    let path = path.display();
                    panic!(
                        "FATAL: signing_backend = socket: asking the signer at {path} for its \
                         public key failed: {e}"
                    )
                });
            signer
                .check_fits(
                    config.base_url.as_str(),
                    &[
                        (
                            "id_token_ttl_secs (SIWXOIDC_ID_TOKEN_TTL_SECS)",
                            config.id_token_ttl_secs,
                        ),
                        (
                            "the back-channel logout token lifetime",
                            crate::backchannel::LOGOUT_TOKEN_LIFETIME_SECS.unsigned_abs(),
                        ),
                    ],
                )
                .unwrap_or_else(|e| panic!("FATAL: signing_backend = socket: {e}"));
            Arc::new(signer)
        }
        config::SigningBackend::Pem => {
            let pem = config
                .signing_key_pem
                .as_deref()
                .expect("signing_backend() returns Pem only with signing_key_pem set");
            let key = EcdsaSigningKey::from_pem(pem).expect("Failed to load signing key from PEM");
            info!(
                kid = %key.kid(),
                "Loaded durable ES256 signing key from SIWXOIDC_SIGNING_KEY_PEM. \
                 DID assertions will be minted under this kid."
            );
            Arc::new(key)
        }
        config::SigningBackend::Ephemeral => {
            info!("Generating ephemeral ES256 signing key...");
            let key = EcdsaSigningKey::generate();
            // SECURITY: never log private key material. Log only a non-sensitive
            // fingerprint of the *public* key so operators can correlate the live
            // key without exposing the secret. This key rotates on every restart
            // (ID tokens and signed userinfo issued before it stop verifying; the
            // opaque access/refresh tokens live in Redis and are unaffected); set
            // SIWEOIDC_SIGNING_KEY_PEM to persist.
            //
            // Emitted at `warn!`, not `info!`: this is a degraded-mode announcement
            // with a second, quieter consequence that an operator MUST see, namely
            // that provider-attested DID assertions are suppressed entirely while
            // the key is ephemeral (`did_assertion::mint_did_assertion` returns
            // `None`). A profile that carries `{"did": …}` with no `"proof"` key is
            // explained by this line and by nothing else.
            warn!(
                kid = %key.kid(),
                pubkey_fp = %key.public_key_fingerprint(),
                "Generated ephemeral ES256 signing key (NOT persisted). \
                 Tokens stop verifying on restart AND provider-attested DID \
                 assertions will NOT be minted (no `proof` is written to user \
                 profiles) for as long as this key is ephemeral. \
                 Set SIWXOIDC_SIGNING_KEY_PEM to use a stable key in production."
            );
            Arc::new(key)
        }
    };
    // One line names the backend and the live `kid` in every mode; never key
    // material.
    info!(backend = %signing_key.backend(), kid = %signing_key.kid(), "signing");

    // Retired verification keys (SIWEOIDC_RETIRED_SIGNING_KEYS_PEM).
    //
    // Parsed here, at startup, and PANICS on bad input — deliberately. This
    // config exists so that assertions minted before a key rotation stay
    // verifiable; a server that boots happily while silently dropping a
    // malformed retired key would present exactly the symptom the feature
    // prevents ("unknown kid" at some consumer, months later), with the cause
    // buried in a startup log nobody read. See
    // `oidc::parse_retired_verification_keys`.
    let retired_verification_keys = match &config.retired_signing_keys_pem {
        Some(pem) => {
            let keys = oidc::parse_retired_verification_keys(pem)
                .expect("Failed to parse SIWXOIDC_RETIRED_SIGNING_KEYS_PEM");
            // Log only the derived kids — public, non-sensitive, and exactly
            // the strings an operator needs to match against the `kid` in a
            // stored proof they are debugging.
            let kids: Vec<&str> = keys
                .iter()
                .filter_map(|k| {
                    use openidconnect::JsonWebKey;
                    k.key_id().map(|id| id.as_str())
                })
                .collect();
            info!(
                count = keys.len(),
                kids = ?kids,
                "Publishing retired verification keys in the JWKS. Assertions minted under these \
                 kids remain verifiable; signing still uses the live key only."
            );
            keys
        }
        None => Vec::new(),
    };

    let (wa_config, rp_dispatch) = wa::build_rp_dispatch(
        &config.base_url,
        config.rp_id.as_deref(),
        config.rp_origin.as_deref(),
        config.legacy_rp_id.as_deref(),
    )
    .expect("Failed to initialize WebAuthn: check SIWXOIDC_BASE_URL, SIWXOIDC_RP_ID, SIWXOIDC_RP_ORIGIN, SIWXOIDC_LEGACY_RP_ID");

    // Initialize Synapse client for MSC3861 device lifecycle (optional).
    //
    // The client is given a token store so it can mint itself the admin-scoped
    // access token that `/_synapse/admin/*` and the authenticated client-server
    // API require from Synapse 1.157 on. Without it, `list_devices` /
    // `get_device` / `has_cross_signing_keys` fail closed with a clear error
    // instead of silently presenting a credential Synapse no longer accepts.
    if config.revoke_deletes_device {
        info!("revoke_deletes_device on: revoke ends a Matrix session with its device; teardown is strict");
    }
    let synapse_client = match (&config.synapse_endpoint, &config.mas_shared_secret) {
        (Some(endpoint), Some(secret)) => {
            info!("Synapse client enabled: {}", endpoint);
            Some(Arc::new(
                SynapseClient::new(endpoint.as_str(), secret)
                    .with_admin_mint(
                        redis_client.clone(),
                        config.admin_token_localpart.clone(),
                        // Clamped here, at the configuration boundary, exactly as
                        // `AdminTokenState` clamps it for the HTTP mint endpoint.
                        admin_token::clamp_admin_token_ttl(config.admin_token_ttl_secs),
                    )
                    // SS4 flag 1: every teardown that reaches Synapse is strict.
                    .with_strict_teardown(config.revoke_deletes_device)
                    // SS4 flag 2: every delete plants the deleted-id marker.
                    .with_deleted_markers(
                        config
                            .refuse_deleted_device_ids
                            .then_some(config.deleted_device_marker_ttl_secs),
                    ),
            ))
        }
        _ => None,
    };

    let state = AppState {
        signing_key,
        retired_verification_keys: Arc::new(retired_verification_keys),
        config: config.clone(),
        redis_client,
        webauthn: Arc::new(wa_config.webauthn),
        rp_dispatch: Arc::new(rp_dispatch),
        synapse_client,
    };

    // Back-channel logout: one outbox worker per instance (claims are atomic,
    // so instances never deliver one entry twice at once). Never awaited by a
    // request; it stops with the process.
    tokio::spawn(
        crate::backchannel::Worker {
            redis: state.redis_client.clone(),
            signing_key: state.signing_key.clone(),
            issuer: openidconnect::IssuerUrl::from_url(state.config.base_url.clone())
                .as_str()
                .to_string(),
            guard: crate::backchannel::UriGuard::new(
                &state.config.backchannel_logout_allowed_hosts,
            ),
            policy: crate::backchannel::OutboxPolicy::default(),
        }
        .run(),
    );
    if !state.config.backchannel_logout_allowed_hosts.is_empty() {
        info!(
            hosts = ?state.config.backchannel_logout_allowed_hosts,
            "back-channel logout: these hosts skip the address check"
        );
    }

    // The guest reaper: on every instance, whether or not guests are enabled (a guest is
    // still erased after an operator turns them off). Stopped with the server.
    let (reaper_stop, reaper_stopped) = tokio::sync::watch::channel(false);
    let reaper_stopped_orphan = reaper_stopped.clone();
    let delete_stopped = reaper_stopped.clone();
    let reaper_task = match (
        state.synapse_client.clone(),
        state.config.matrix_server_name.clone(),
    ) {
        (Some(synapse), Some(server_name)) => {
            let policy = crate::guest::reaper::ReaperPolicy::from_config(&state.config);
            let grace = policy.shutdown_grace;
            let reaper = crate::guest::reaper::Reaper::new(
                state.redis_client.clone(),
                synapse,
                server_name,
                policy,
            );
            Some((tokio::spawn(reaper.run(reaper_stopped)), grace))
        }
        _ => {
            info!("guest reaper not started: synapse_endpoint, mas_shared_secret or matrix_server_name is not set");
            None
        }
    };

    // The delete worker: whether or not deletions are enabled, an accepted one is finished.
    let delete_task = match crate::guest::meeting_delete_worker::DeleteWorker::from_config(
        &state.config,
        state.redis_client.clone(),
        state.synapse_client.clone(),
    ) {
        Some(worker) => {
            let grace = worker.policy.shutdown_grace;
            Some((tokio::spawn(worker.run(delete_stopped)), grace))
        }
        None => {
            info!("meeting delete worker not started: synapse_endpoint, mas_shared_secret or matrix_server_name is not set");
            None
        }
    };

    // SS4 flag 3: the device reaper, stopped with the guest reaper. Off: no task.
    let device_reaper_task = crate::device_reaper::spawn(
        &state.config,
        state.redis_client.clone(),
        state.synapse_client.clone(),
        reaper_stopped_orphan.clone(),
    );

    // The report-only orphan scan, beside the reaper and stopped with it.
    let orphan_task = match (
        state.synapse_client.clone(),
        state.config.matrix_server_name.clone(),
        state.config.guest_orphan_report_secs,
    ) {
        (Some(synapse), Some(server_name), secs) if secs > 0 => {
            let scan = crate::guest::orphan::OrphanScan {
                redis: state.redis_client.clone(),
                synapse,
                server_name,
                interval: Duration::from_secs(secs),
                guest_enabled: state.config.guest_enabled,
            };
            Some(tokio::spawn(scan.run(reaper_stopped_orphan)))
        }
        _ => None,
    };

    let guest_router = crate::guest::routes::router_with(
        &state.config,
        state.redis_client.clone(),
        state.synapse_client.clone(),
        Some(state.webauthn.clone()),
    );
    let introspect_state = IntrospectState::from(&state);
    let admin_token_state = AdminTokenState::from(&state);
    let compat_state = compat::CompatState::new(
        state.redis_client.clone(),
        state.synapse_client.clone(),
        &state.config,
    );

    let app = Router::new()
        // `no-cache`: a browser revalidates the page's bundle before it runs it.
        .nest_service(
            "/build",
            Router::<()>::new()
                .fallback_service(ServeDir::new("./static/build"))
                .layer(axum::middleware::map_response(no_cache)),
        )
        .nest_service("/legal", ServeDir::new("./static/legal"))
        .nest_service("/img", ServeDir::new("./static/img"))
        .route_service("/", ServeFile::new("./static/index.html"))
        .route_service("/error", ServeFile::new("./static/error.html"))
        .route_service("/favicon.png", ServeFile::new("./static/favicon.png"))
        .route(oidc::METADATA_PATH, get(provider_metadata))
        .route(oidc::JWK_PATH, get(jwk_set))
        .route(oidc::TOKEN_PATH, post(token))
        .route(oidc::AUTHORIZE_PATH, get(authorize))
        .route(oidc::REGISTER_PATH, post(register))
        .route(oidc::USERINFO_PATH, get(userinfo).post(userinfo_post))
        .route(
            &format!("{}/{{id}}", oidc::CLIENT_PATH),
            get(clientinfo).delete(client_delete).post(client_update),
        )
        .route(oidc::SIGNIN_PATH, get(sign_in))
        .route("/sign_in/request", get(sign_in_request))
        .route(
            oidc::END_SESSION_PATH,
            get(end_session_get).post(end_session_post),
        )
        .route("/webauthn/register/start", post(webauthn_register_start))
        .route("/webauthn/register/finish", post(webauthn_register_finish))
        .route(
            "/webauthn/authenticate/start",
            post(webauthn_authenticate_start),
        )
        .route(
            "/webauthn/authenticate/finish",
            post(webauthn_authenticate_finish),
        )
        .route("/link/webauthn/start", post(webauthn_link_start))
        .route("/link/webauthn/finish", post(webauthn_link_finish))
        .route("/health", get(healthcheck))
        .route("/device_authorization", post(device_authorization_handler))
        .route(
            "/device",
            get(device_page_handler).post(device_approve_handler),
        )
        .route("/device/verify", get(device_verify_handler))
        .route("/device/nonce", get(device_nonce_handler))
        .route("/device/passkey/start", post(device_passkey_start_handler))
        .route(
            "/device/passkey/finish",
            post(device_passkey_finish_handler),
        )
        // Public DID <-> MXID lookup (see the `resolve` module doc).
        .route("/resolve", get(resolve_handler))
        // MSC4191/MSC4312: account management + cross-signing reset
        .route("/account", get(account_page_handler))
        .route("/account/nonce", get(account_nonce_handler))
        .route("/account/wallet", post(account_wallet_handler))
        .route("/account/action", post(account_action_handler))
        .route("/account/sign_out", post(account_sign_out_handler))
        .route(
            "/account/passkey/start",
            post(account_passkey_start_handler),
        )
        .route(
            "/account/passkey/finish",
            post(account_passkey_finish_handler),
        )
        .with_state(state)
        // MSC3861 introspection — separate state (only needs secret + Redis)
        .route(
            "/oauth2/introspect",
            post(introspect::introspect).with_state(introspect_state),
        )
        // Admin-scoped token mint (Synapse 1.157+ dropped the `admin_token`
        // shim, so `/_synapse/admin/*` is reachable only via a token whose
        // introspected scope carries `urn:synapse:admin:*`). Shared-secret
        // authenticated, same secret as introspection.
        .route(
            "/oauth2/admin_token",
            post(admin_token::admin_token).with_state(admin_token_state),
        )
        // MSC3861 compat endpoints — revocation + Matrix legacy login/logout/refresh
        .route(
            "/oauth2/revoke",
            post(compat::revoke).with_state(compat_state.clone()),
        )
        .route("/_matrix/client/v3/login", get(compat::login_flows))
        // Legacy CS-API device management (in-client session manager). Effective
        // only when the deployment proxies these paths to siwx-oidc; harmless
        // otherwise. See docs/2026-06-14-account-management-e2e-findings.md.
        .route(
            "/_matrix/client/v3/devices/{device_id}",
            delete(compat::delete_device).with_state(compat_state.clone()),
        )
        .route(
            "/_matrix/client/v3/delete_devices",
            post(compat::delete_devices).with_state(compat_state.clone()),
        )
        .route(
            "/_matrix/client/v3/logout",
            post(compat::logout).with_state(compat_state.clone()),
        )
        .route(
            "/_matrix/client/v3/logout/all",
            post(compat::logout_all).with_state(compat_state.clone()),
        )
        .route(
            "/_matrix/client/v3/refresh",
            post(compat::refresh).with_state(compat_state),
        );

    let app = with_request_logging(app).layer(
        CorsLayer::new()
            .allow_origin(AllowOrigin::any())
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::OPTIONS,
            ])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]),
    );
    // Merged after the CORS layer so the guest routes inherit none of it: they carry
    // their own origin check, CORS, body cap and headers (`guest::layers`). With guest
    // mode off every `/guest` path answers 503 and nothing else changes.
    let app = app.merge(with_request_logging(guest_router));

    let addr = SocketAddr::from((config.address, config.port));
    // The handlers are installed before the bind and "Listening on" is logged after it, so the
    // line means the port accepts and a SIGTERM or SIGINT is handled from here on.
    // `tests/graceful_shutdown.rs` waits for it, and reads the port from it when asked for
    // port 0; do not move it before the bind.
    let shutdown = shutdown_signal();
    let listener = TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("FATAL: could not bind {addr}: {e}"));
    info!(
        "Listening on {}",
        listener.local_addr().expect("read the bound address")
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
            // The reaper takes no new guest and gives a teardown in flight a bounded time.
            let _ = reaper_stop.send(true);
        })
        .await
        .unwrap();
    // Side by side: together they take as long as the slowest, not the sum. Docker kills
    // the container ten seconds after the signal.
    let ends = |task: Option<(tokio::task::JoinHandle<()>, Duration)>| async move {
        if let Some((task, grace)) = task {
            let _ = tokio::time::timeout(grace + Duration::from_secs(1), task).await;
        }
    };
    let at_once = |task| (task, Duration::ZERO);
    tokio::join!(
        ends(reaper_task),
        ends(delete_task),
        ends(orphan_task.map(at_once)),
        ends(device_reaper_task.map(at_once)),
    );
}

/// Request logging: one `info!` line per request (method and path) and one per
/// response (status and latency). The path only, never the query.
///
/// A query carries credentials (`/device?user_code=…` is the link the device
/// flow hands the user), so it is kept out of the span as well as out of the
/// events. tower-http's default span records the whole URI and prints it in
/// front of every event logged while the request is handled, which at debug
/// level is every line. The span is at `DEBUG`, as the default one is, so it
/// stays off under the default filter. Pinned by
/// `request_logging_names_the_path_and_never_the_query`.
fn with_request_logging(router: Router) -> Router {
    router.layer(
        TraceLayer::new_for_http()
            .make_span_with(|req: &axum::http::Request<_>| {
                tracing::debug_span!(
                    "request",
                    method = %req.method(),
                    path = %req.uri().path(),
                )
            })
            .on_request(|req: &axum::http::Request<_>, _span: &tracing::Span| {
                info!(
                    method = %req.method(),
                    path = %req.uri().path(),
                    "request"
                );
            })
            .on_response(
                |res: &axum::http::Response<_>, latency: Duration, _span: &tracing::Span| {
                    info!(
                        status = res.status().as_u16(),
                        latency_ms = latency.as_millis() as u64,
                        "response"
                    );
                },
            )
            .on_failure(
                |error: ServerErrorsFailureClass, latency: Duration, _span: &tracing::Span| {
                    warn!(
                        error = %error,
                        latency_ms = latency.as_millis() as u64,
                        "request failed"
                    );
                },
            ),
    )
}

/// Resolves on SIGTERM (`docker stop`, Kubernetes) or SIGINT (Ctrl-C); the
/// server then stops accepting, finishes open requests and `main` returns.
///
/// In a container the server is PID 1, and the kernel drops a signal that PID 1
/// has no handler for instead of terminating it. Without this handler
/// `docker stop` waits out its grace period (10 s) and then SIGKILLs, cutting
/// off whatever is in flight. Pinned by `tests/graceful_shutdown.rs`.
///
/// The handlers are installed when this is called, not when the future is
/// first polled, so there is no window in which a signal takes the default
/// action.
#[cfg(unix)]
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
    let mut interrupt = signal(SignalKind::interrupt()).expect("install the SIGINT handler");
    async move {
        let received = tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        info!(
            signal = received,
            "shutting down: no new connections, finishing open requests"
        );
    }
}

#[cfg(not(unix))]
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    async {
        tokio::signal::ctrl_c()
            .await
            .expect("install the Ctrl-C handler");
        info!(
            signal = "ctrl_c",
            "shutting down: no new connections, finishing open requests"
        );
    }
}

#[cfg(test)]
mod unknown_credential_response_tests {
    //! Deterministic, infra-free guards for the stale-passkey server contract.
    //! No Redis or network: they exercise the typed-error mapping and the HTTP
    //! rendering the frontend keys on. The full ceremony path is covered by the
    //! browser E2E (`e2e/browser/stale-credential.spec.mjs`).
    use super::*;
    use crate::webauthn::VerifyError;

    /// H1/H2: the unknown-credential case maps to `CustomError::UnknownCredential`
    /// and renders as HTTP 401 with the machine-readable JSON discriminator
    /// `{error:"unknown_credential", credential_id, message}` (NOT a 500).
    #[tokio::test]
    async fn unknown_credential_maps_to_401_discriminator() {
        let ce: CustomError = VerifyError::UnknownCredential("AAAABBBB".to_string()).into();
        assert!(
            matches!(&ce, CustomError::UnknownCredential(id) if id == "AAAABBBB"),
            "VerifyError::UnknownCredential must map to CustomError::UnknownCredential"
        );

        let resp = ce.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"], "unknown_credential");
        assert_eq!(json["credential_id"], "AAAABBBB");
        assert!(json["message"]
            .as_str()
            .expect("message present")
            .contains("no longer valid"));
    }

    /// H1 isolation: every OTHER verification failure (signature, challenge, flags,
    /// counter, I/O) stays `Other` -> HTTP 500 and is never mistaken for the
    /// unknown-credential discriminator, so a valid passkey is never signaled.
    #[tokio::test]
    async fn other_verify_error_stays_internal_error() {
        let ce: CustomError = VerifyError::Other(anyhow::anyhow!("signature failed")).into();
        assert!(matches!(ce, CustomError::Other(_)));
        let resp = ce.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// H4: the login passkey-finish response now carries the server-REPORTED
    /// new-user signal (`new_user`) and the resolved `mxid`, in addition to the
    /// `ok`/`did` fields the existing frontend already reads. This is a pure
    /// detection signal: the server does NOT block, and provisioning still happens
    /// only at /sign_in (which the browser reaches on confirm). Deterministic,
    /// infra-free: just the wire contract.
    #[test]
    fn login_finish_response_carries_new_user_and_mxid() {
        let json = serde_json::to_value(WebauthnAuthenticateFinishResponse {
            ok: true,
            did: "did:key:zDnNEW".to_string(),
            new_user: true,
            mxid: "@did-key-zdnnew:matrix.example.com".to_string(),
        })
        .unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["did"], "did:key:zDnNEW");
        assert_eq!(json["new_user"], true);
        assert_eq!(json["mxid"], "@did-key-zdnnew:matrix.example.com");

        // Existing-identity / no-Synapse shape: new_user false, mxid empty. The
        // frontend gate (Task 5) only fires on new_user==true, so this is the
        // unchanged-behavior path.
        let json = serde_json::to_value(WebauthnAuthenticateFinishResponse {
            ok: true,
            did: "did:key:zDnEXISTING".to_string(),
            new_user: false,
            mxid: String::new(),
        })
        .unwrap();
        assert_eq!(json["new_user"], false);
        assert_eq!(json["mxid"], "");
    }

    /// H7/H8: the `/webauthn/authenticate/start` wrapper keeps the WebAuthn
    /// challenge fields EXACTLY where the existing JS reads them
    /// (`publicKey.challenge` / `publicKey.allowCredentials`, via `#[serde(flatten)]`)
    /// while adding the scoped-only `detected_mxid` sibling. Unscoped, the extra is
    /// omitted, so the shape is byte-compatible with the previous bare
    /// `RequestChallengeResponse`. Deterministic, infra-free: pure wire contract.
    #[test]
    fn authenticate_start_wrapper_preserves_publickey_and_adds_siblings() {
        // Minimal valid RequestChallengeResponse (deserializable) the wrapper flattens.
        let rcr: RequestChallengeResponse = serde_json::from_value(serde_json::json!({
            "publicKey": {
                "challenge": "AAECAwQFBgcICQ",
                "allowCredentials": [],
                "rpId": "matrix.example.com",
                "userVerification": "preferred"
            }
        }))
        .unwrap();

        // Scoped: detected_mxid present; publicKey untouched at top level.
        let scoped = serde_json::to_value(AuthenticateStartResponse {
            challenge: rcr.clone(),
            detected_mxid: Some("@did-key-zdn:matrix.example.com".to_string()),
            linked_passkey_login: true,
            session_id: None,
        })
        .unwrap();
        assert_eq!(scoped["publicKey"]["challenge"], "AAECAwQFBgcICQ");
        assert_eq!(scoped["publicKey"]["rpId"], "matrix.example.com");
        assert!(scoped["publicKey"]["allowCredentials"].is_array());
        assert_eq!(scoped["detected_mxid"], "@did-key-zdn:matrix.example.com");
        assert_eq!(scoped["linked_passkey_login"], true);

        // Unscoped: extra omitted entirely; publicKey still intact.
        let unscoped = serde_json::to_value(AuthenticateStartResponse {
            challenge: rcr,
            detected_mxid: None,
            linked_passkey_login: false,
            session_id: None,
        })
        .unwrap();
        assert_eq!(unscoped["publicKey"]["challenge"], "AAECAwQFBgcICQ");
        assert!(unscoped.get("detected_mxid").is_none());
        assert!(unscoped.get("linked_passkey_login").is_none());
        // The request flag defaults to the unified RP and reads `legacy: true`.
        let default: AuthenticateStartBody = serde_json::from_str("{}").unwrap();
        assert!(!default.legacy);
        let legacy: AuthenticateStartBody = serde_json::from_str(r#"{"legacy":true}"#).unwrap();
        assert!(legacy.legacy);
    }

    /// H3 (escape hatch): the account/device `{"all":true}` body flag forces
    /// usernameless; everything else (absent, non-bool, unrelated body) means "scope
    /// as normal". Pure wire contract, infra-free.
    #[test]
    fn payload_force_all_reads_escape_hatch_only_on_literal_true() {
        assert!(payload_force_all(&serde_json::json!({ "all": true })));
        assert!(!payload_force_all(&serde_json::json!({ "all": false })));
        // Absent / wrong-typed / unrelated payloads must NOT force open.
        assert!(!payload_force_all(
            &serde_json::json!({ "action": "org.matrix.profile" })
        ));
        assert!(!payload_force_all(
            &serde_json::json!({ "user_code": "ABC-DEF" })
        ));
        assert!(!payload_force_all(&serde_json::json!({ "all": "true" })));
        assert!(!payload_force_all(&serde_json::json!({})));
    }

    /// H3 (cookie extraction + escape hatch): `user_session_token` returns the
    /// opaque `siwx_user` value when present and not forced, `None` for an absent
    /// cookie (first-time visitor, no Cookie header), `None` when another cookie is
    /// present but `siwx_user` is not, and `None` whenever `force_all` is set even if
    /// a valid cookie is present. Pure (no Redis).
    #[test]
    fn user_session_token_reads_cookie_and_honors_escape_hatch() {
        // Absent Cookie header entirely -> None (degrade open; no panic).
        let none: Option<TypedHeader<headers::Cookie>> = None;
        assert_eq!(user_session_token(&none, false), None);
        assert_eq!(user_session_token(&none, true), None);

        // A present `siwx_user` cookie is read out verbatim (the opaque token).
        let hv = axum::http::HeaderValue::from_static("siwx_user=tok123abc; foo=bar");
        let cookie = headers::Cookie::decode(&mut std::iter::once(&hv)).expect("decode cookie");
        let present = Some(TypedHeader(cookie));
        assert_eq!(user_session_token(&present, false), Some("tok123abc"));
        // ...but the `{"all":true}` escape hatch wins even with a valid cookie present.
        assert_eq!(user_session_token(&present, true), None);

        // A Cookie header WITHOUT `siwx_user` -> None (other cookies never scope).
        let hv2 = axum::http::HeaderValue::from_static("acct_session=zzz; foo=bar");
        let cookie2 = headers::Cookie::decode(&mut std::iter::once(&hv2)).expect("decode cookie");
        assert_eq!(user_session_token(&Some(TypedHeader(cookie2)), false), None);
    }

    /// The `detected_mxid` affordance is present ONLY when both a scoped DID and a
    /// configured `matrix_server_name` exist; otherwise `None` (unscoped, or a
    /// standalone deployment with no server_name). No Synapse client is passed in
    /// any branch here: `resolve_identity_or_legacy(..., None)` is infallible and
    /// deterministic (always the legacy localpart, no network), so this stays
    /// infra-free despite `detected_mxid_for` now being async.
    #[tokio::test]
    async fn detected_mxid_only_when_scoped_and_server_named() {
        // Unscoped (no DID) -> None regardless of server_name.
        assert_eq!(
            detected_mxid_for(None, Some("matrix.example.com"), None).await,
            None
        );
        // Scoped but no server_name configured -> None (standalone degrades cleanly).
        assert_eq!(
            detected_mxid_for(None, None, Some("did:key:zDnABC")).await,
            None
        );
        // Scoped + server_name -> @localpart:server.
        let mxid = detected_mxid_for(None, Some("matrix.example.com"), Some("did:key:zDnABC"))
            .await
            .expect("scoped + server_name -> Some");
        assert!(mxid.starts_with('@'), "mxid starts with @: {mxid}");
        assert!(
            mxid.ends_with(":matrix.example.com"),
            "mxid ends with the server name: {mxid}"
        );
    }

    /// H3/AC6 (degrade-open on a Redis ERROR, not merely a miss): the load-bearing
    /// `.ok().flatten()` in `user_session_scope_did` must turn a Redis fault into a
    /// usernameless `None`, NEVER propagate it (which would 500 the picker). A future
    /// refactor to `?` would break this invariant while every miss-path test stayed
    /// green — so pin the error path here. We force a real, fast `WRONGTYPE` error by
    /// storing the `siwx_user/{digest}` key as a SET, so the `GET` in
    /// `lookup_user_session` errors. Needs Redis (`siwx_oidc::test_support::redis`).
    #[tokio::test]
    async fn user_session_scope_did_degrades_open_on_redis_error() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let token = format!("wrongtype{}", uuid::Uuid::new_v4().simple());
        // The digest key the lookup reads first (`OwnSession::PickerHint`).
        let key = format!("siwx_user/{}", siwx_oidc::db::tokens::digest(&token));
        // SET-typed value at the exact key lookup_user_session GETs -> WRONGTYPE error.
        redis
            .sadd_raw(&key, "x")
            .await
            .expect("seed wrong-type key");

        let header = format!("siwx_user={token}");
        let hv = axum::http::HeaderValue::from_str(&header).expect("header value");
        let cookie = headers::Cookie::decode(&mut std::iter::once(&hv)).expect("decode cookie");

        let scope = user_session_scope_did(&redis, &Some(TypedHeader(cookie)), false).await;
        assert!(
            scope.is_none(),
            "a Redis GET error MUST degrade open to None (usernameless), never propagate"
        );

        redis.del_raw(&key).await.ok();
    }

    /// Enumeration safety with a DID-shaped forged value: a `siwx_user` cookie
    /// whose value is the DID of an account with a registered passkey (a
    /// `did:key`, and a `did:pkh` address) is a miss like any other forged
    /// value. The picker stays usernameless with zero credential ids and no
    /// `detected_mxid`, so a client can never name the account it wants listed.
    /// The control: a genuine session for the same DID does scope the picker to
    /// the seeded passkey, so the empty answer is not an empty index.
    #[tokio::test]
    async fn a_did_shaped_forged_user_cookie_yields_usernameless_empty_allow_credentials() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = url::Url::parse("http://localhost:8000").unwrap();
        let (_cfg, dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build rp dispatch");
        let cookie_of = |value: &str| {
            let header = format!("siwx_user={value}");
            let hv = axum::http::HeaderValue::from_str(&header).expect("header value");
            Some(TypedHeader(
                headers::Cookie::decode(&mut std::iter::once(&hv)).expect("decode cookie"),
            ))
        };
        let n = uuid::Uuid::new_v4().simple().to_string();
        let dids = [
            format!("did:key:zDnaeForged{n}"),
            format!("did:pkh:eip155:1:0x{n}00000000"),
        ];
        for (i, did) in dids.iter().enumerate() {
            let cred = URL_SAFE_NO_PAD.encode(format!("cred-{n}-{i}").as_bytes());
            redis.index_add_passkey(did, &cred).await.expect("seed");

            let genuine = redis.create_user_session(did).await.expect("mint");
            let scope = user_session_scope_did(&redis, &cookie_of(&genuine), false).await;
            assert_eq!(scope.as_deref(), Some(did.as_str()), "control: {did}");
            let rcr = wa::authenticate_start(
                &dispatch,
                &redis,
                &format!("didgenuine{n}{i}"),
                scope.as_deref(),
                false,
            )
            .await
            .expect("authenticate_start");
            assert_eq!(
                rcr.public_key.allow_credentials.len(),
                1,
                "control: a genuine session offers the seeded passkey of {did}"
            );

            let forged = cookie_of(did);
            assert_eq!(
                user_session_token(&forged, false),
                Some(did.as_str()),
                "the forged value reaches the lookup"
            );
            let scope = user_session_scope_did(&redis, &forged, false).await;
            assert_eq!(
                scope, None,
                "a DID as the cookie value scopes nothing: {did}"
            );
            let rcr = wa::authenticate_start(
                &dispatch,
                &redis,
                &format!("didforged{n}{i}"),
                scope.as_deref(),
                false,
            )
            .await
            .expect("authenticate_start");
            assert!(
                rcr.public_key.allow_credentials.is_empty(),
                "a DID-shaped forged cookie lists no credential id: {did}"
            );
            assert_eq!(
                detected_mxid_for(None, Some("matrix.example.com"), scope.as_deref()).await,
                None,
                "and detects no account: {did}"
            );

            redis.revoke_own_sessions(did).await.ok();
            redis
                .del_raw(&format!(
                    "{}/{did}",
                    siwx_oidc::db::KV_WEBAUTHN_BY_DID_PREFIX
                ))
                .await
                .ok();
        }
    }
}

#[cfg(test)]
mod registration_refused_response_tests {
    //! Infra-free guards for how `/webauthn/register/finish` renders a refused
    //! registration. The refusal itself is covered against Redis in
    //! `webauthn::tests`.
    use super::*;
    use crate::webauthn::RegisterFinishError;

    /// An already-registered credential id maps to `RegistrationRefused` and
    /// renders as HTTP 400 with exactly `{"error":"registration failed"}`.
    #[tokio::test]
    async fn an_already_registered_credential_id_renders_400_with_a_fixed_body() {
        let ce: CustomError = RegisterFinishError::AlreadyRegistered.into();
        assert!(matches!(ce, CustomError::RegistrationRefused));

        let resp = ce.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json, serde_json::json!({ "error": "registration failed" }));
    }

    /// Every other registration failure keeps its existing 500.
    #[tokio::test]
    async fn other_register_finish_errors_stay_internal_errors() {
        let ce: CustomError = RegisterFinishError::Other(anyhow::anyhow!("no challenge")).into();
        assert!(matches!(ce, CustomError::Other(_)));
        assert_eq!(
            ce.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}

#[cfg(test)]
mod request_logging_tests {
    //! What the request-logging layer may put in the logs. Drives the layer over
    //! a real socket: the span a layer opens is part of every line logged while
    //! the request is handled, so only a request through the real stack shows it.
    use super::*;

    /// A query carries credentials (`/device` takes the user code in its
    /// `verification_uri_complete`), so a request is logged by method and path.
    /// tower-http's default span records the full URI and prints it in front of
    /// every event logged during the request when debug logging is on, which is
    /// the case this guards.
    #[tokio::test]
    async fn request_logging_names_the_path_and_never_the_query() {
        let logs = siwx_oidc::test_support::LogCapture::start();
        let app = with_request_logging(Router::new().route(
            "/device",
            get(|| async {
                // An event inside the handler carries the request's span.
                info!("handling");
                "ok"
            }),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let secret = "QUERYSECRET-WDJB-MJHT";
        let response = reqwest::get(format!(
            "http://{addr}/device?user_code={secret}&access_token=tok-{secret}"
        ))
        .await
        .unwrap();
        assert!(response.status().is_success());
        server.abort();
        let output = logs.output();

        assert!(
            output.contains("path=/device"),
            "the request line names the path; captured:\n{output}"
        );
        assert!(
            output.contains("handling"),
            "the handler's own event was captured; captured:\n{output}"
        );
        assert!(
            !output.contains(secret),
            "a query value appears in the logs:\n{}",
            output
                .lines()
                .filter(|l| l.contains(secret))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(
            !output.contains("user_code="),
            "a query parameter name appears in the logs:\n{output}"
        );
    }
}

#[cfg(test)]
mod token_endpoint_error_tests {
    //! The status and challenge of a failed `POST /token`: RFC 6749 §5.2 makes
    //! `invalid_client` a 401, with a `WWW-Authenticate` challenge when the
    //! client attempted HTTP Basic, and every other token error a 400.
    use super::*;

    fn token_error(error: CoreErrorResponseType) -> CustomError {
        CustomError::BadRequestToken(oidc::TokenError {
            error,
            error_description: "described".to_string(),
        })
    }

    fn respond(error: CustomError, basic_attempted: bool) -> Response {
        TokenEndpointError {
            error,
            basic_attempted,
        }
        .into_response()
    }

    #[test]
    fn invalid_client_is_a_401_and_every_other_token_error_a_400() {
        for (error, expected) in [
            (
                CoreErrorResponseType::InvalidClient,
                StatusCode::UNAUTHORIZED,
            ),
            (CoreErrorResponseType::InvalidGrant, StatusCode::BAD_REQUEST),
            (
                CoreErrorResponseType::InvalidRequest,
                StatusCode::BAD_REQUEST,
            ),
            (
                CoreErrorResponseType::UnsupportedGrantType,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let shown = format!("{error:?}");
            assert_eq!(
                respond(token_error(error), false).status(),
                expected,
                "{shown}"
            );
        }
    }

    #[test]
    fn only_a_failed_basic_attempt_is_challenged() {
        let challenged = respond(token_error(CoreErrorResponseType::InvalidClient), true);
        assert_eq!(challenged.status(), StatusCode::UNAUTHORIZED);
        assert!(challenged
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .is_some_and(|v| v.to_str().unwrap().starts_with("Basic ")));

        for (what, response) in [
            (
                "invalid_client without a Basic attempt",
                respond(token_error(CoreErrorResponseType::InvalidClient), false),
            ),
            (
                "invalid_grant after a Basic attempt",
                respond(token_error(CoreErrorResponseType::InvalidGrant), true),
            ),
        ] {
            assert!(
                response.headers().get(header::WWW_AUTHENTICATE).is_none(),
                "{what}"
            );
        }
    }
}

#[cfg(test)]
mod client_credentials_tests {
    //! What `POST /token` makes of the `Authorization` header.
    use super::*;

    fn form_encode(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    fn with_header(header: impl axum_extra::headers::Header) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.typed_insert(header);
        headers
    }

    /// RFC 6749 §2.3.1: the client id and the secret are encoded with
    /// `application/x-www-form-urlencoded` before they are joined and Base64
    /// encoded into the Basic header, so the server must decode both before it
    /// compares them. A secret with a character that encodes (a space, `+`, `%`,
    /// `&`, `:`, a non-ASCII letter) would otherwise never match.
    #[test]
    fn basic_credentials_are_form_urldecoded_before_they_are_compared() {
        let (id, secret) = ("client id", "p@ss w%rd+x&y:z/\u{e9}");
        let headers = with_header(Authorization::basic(&form_encode(id), &form_encode(secret)));

        let (credentials, basic_attempted) = client_credentials(&headers);
        assert!(basic_attempted);
        assert_eq!(credentials.basic_client_id.as_deref(), Some(id));
        assert_eq!(credentials.secret.as_deref(), Some(secret));
    }

    /// A secret with nothing to encode, the usual generated kind, passes through
    /// unchanged; and a Bearer token is an opaque string, never form-decoded.
    #[test]
    fn a_plain_basic_secret_and_a_bearer_token_are_taken_as_sent() {
        let headers = with_header(Authorization::basic("client", "0123abcdEF-_.~"));
        let (credentials, _) = client_credentials(&headers);
        assert_eq!(credentials.basic_client_id.as_deref(), Some("client"));
        assert_eq!(credentials.secret.as_deref(), Some("0123abcdEF-_.~"));

        let headers = with_header(Authorization::bearer("a%2Bb+c").unwrap());
        let (credentials, basic_attempted) = client_credentials(&headers);
        assert!(!basic_attempted);
        assert_eq!(credentials.basic_client_id, None);
        assert_eq!(credentials.secret.as_deref(), Some("a%2Bb+c"));
    }
}

#[cfg(test)]
mod start_up_write_isolation_tests {
    //! The start-up write deletes every client the real set `clients:static` records and
    //! the configured map no longer names. The Redis a test reaches can be a running
    //! stack's or a developer's deployment's, so a test's start-up write must never go
    //! through that set. Needs Redis.
    use super::*;

    /// The database this test claims, so the real set it writes there is its own.
    const OWN_DB: u8 = 11;

    fn config_naming(id: &str) -> config::Config {
        let mut config = config::Config::default();
        config.default_clients.insert(
            id.to_string(),
            serde_json::json!({
                "secret": "not-a-secret-test-fixture",
                "metadata": {"redirect_uris": ["https://rp.example.org/cb"]},
            })
            .to_string(),
        );
        config
    }

    /// A deployment records its static client in the real set. The start-up write a test
    /// makes through `test_support` records its own client in a set of its own, so it
    /// deletes nothing it did not write. The deployment is a plain client on the database
    /// this test claims: the test never writes to the real set of any other database.
    #[tokio::test]
    async fn the_start_up_write_of_a_test_leaves_a_foreign_static_client_alone() {
        let Some(test_redis) = siwx_oidc::test_support::redis_db(OWN_DB).await else {
            return;
        };
        let deployment = RedisClient::new(&siwx_oidc::test_support::redis_db_url(OWN_DB))
            .await
            .unwrap();
        // Whatever an earlier failed run left in this database's real set.
        deployment.sync_static_clients(Vec::new()).await.unwrap();

        let foreign = format!("foreign-{}", uuid::Uuid::new_v4().simple());
        store_default_clients(&config_naming(&foreign), &deployment)
            .await
            .unwrap();
        let ours = format!("default-{}", uuid::Uuid::new_v4().simple());
        store_default_clients(&config_naming(&ours), &test_redis)
            .await
            .unwrap();

        assert!(
            deployment
                .get_client(foreign.clone())
                .await
                .unwrap()
                .is_some(),
            "a test's start-up write deleted a static client it never wrote"
        );
        assert_eq!(
            deployment.sync_static_clients(Vec::new()).await.unwrap(),
            1,
            "the real set still records the foreign client, and only it"
        );
        assert!(deployment.get_client(foreign).await.unwrap().is_none());
        assert_eq!(
            test_redis.sync_static_clients(Vec::new()).await.unwrap(),
            1,
            "the test client's own set records exactly the client it wrote"
        );
        assert!(test_redis.get_client(ours).await.unwrap().is_none());
    }
}

#[cfg(test)]
mod default_clients_tests {
    //! `default_clients` are configured in the clear and stored as digests.
    //! In process, because the one static client the mock stack configures has no
    //! registration access token. Needs Redis.
    use super::*;

    /// The configured secret and registration access token appear in no key
    /// and no value Redis holds for the client after the start-up write, and
    /// the client authenticates with exactly the configured values.
    #[tokio::test]
    async fn default_clients_are_stored_only_as_digests_and_authenticate() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let id = format!("default-{}", uuid::Uuid::new_v4().simple());
        let secret = format!("configured-secret-{}", uuid::Uuid::new_v4().simple());
        let token = format!("configured-token-{}", uuid::Uuid::new_v4().simple());
        let configured = serde_json::json!({
            "secret": secret,
            "metadata": {"redirect_uris": ["https://rp.example.org/cb"]},
            "access_token": token,
        });
        let mut config = config::Config::default();
        config
            .default_clients
            .insert(id.clone(), configured.to_string());

        store_default_clients(&config, &redis).await.unwrap();

        let key = format!("clients/{id}");
        assert_eq!(
            redis.keys_raw(&format!("*{id}*")).await.unwrap(),
            vec![key.clone()]
        );
        let stored = redis.get_raw(&key).await.unwrap().unwrap();
        assert!(
            !stored.contains(&secret),
            "the secret is stored in the clear: {stored}"
        );
        assert!(
            !stored.contains(&token),
            "the token is stored in the clear: {stored}"
        );
        let entry = redis.get_client(id.clone()).await.unwrap().unwrap();
        assert!(entry.secret_matches(&secret));
        assert!(entry.access_token_matches(&token));
        assert!(!entry.secret_matches(&entry.secret_digest));
        redis.del_raw(&key).await.unwrap();
    }

    /// The start-up parse hands the policy this deployment's settings: a generic client
    /// needs the MAS shared secret and the Synapse endpoint (the Synapse client exists only
    /// with both), and the mail scope needs the mail domain. No Redis: the parse reads none.
    #[test]
    fn a_generic_static_client_is_checked_against_the_deployment_it_runs_in() {
        let entry = r#"{"secret":"not-a-secret-test-fixture","metadata":{"redirect_uris":["https://mail.example.org/cb"]},"class":"generic","allowed_scopes":["openid","io.inblock.mail"]}"#;
        let mut config = config::Config::default();
        config.default_clients.insert("mailer".into(), entry.into());
        let refusal = |config: &config::Config| match parse_default_clients(config) {
            Ok(_) => panic!("the configuration must be refused"),
            Err(refusal) => refusal.to_string(),
        };

        let without_synapse = refusal(&config);
        assert!(
            without_synapse.starts_with("default_clients.mailer:")
                && without_synapse.contains("SIWXOIDC_MAS_SHARED_SECRET"),
            "{without_synapse}"
        );

        config.mas_shared_secret = Some("not-a-secret-test-fixture".into());
        let without_endpoint = refusal(&config);
        assert!(
            without_endpoint.starts_with("default_clients.mailer:")
                && without_endpoint.contains("SIWXOIDC_SYNAPSE_ENDPOINT"),
            "{without_endpoint}"
        );

        config.synapse_endpoint = Some("http://synapse.example.org:8008".parse().unwrap());
        let without_domain = refusal(&config);
        assert!(
            without_domain.starts_with("default_clients.mailer:")
                && without_domain.contains("SIWXOIDC_MAIL_DOMAIN"),
            "{without_domain}"
        );

        config.mail_domain = Some("matrix.example.org".into());
        let parsed = match parse_default_clients(&config) {
            Ok(parsed) => parsed,
            Err(refusal) => panic!("the deployment serves the client: {refusal}"),
        };
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "mailer");
        assert_eq!(parsed[0].1.class, ClientClass::Generic);
    }
}

#[cfg(test)]
mod static_client_prune_tests {
    //! The start-up prune keeps trying until one attempt succeeds. No Redis and no sleeping:
    //! the attempt is a closure and the pause records the wait it was asked for.
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    /// Run `prune_until_done` with an attempt that fails `failures` times and then deletes
    /// `pruned` clients. Returns the result, how many attempts ran, and every wait requested.
    async fn run(
        failures: usize,
        pruned: usize,
        first_wait: Duration,
        cap: Duration,
    ) -> (usize, usize, Vec<Duration>) {
        let attempts = Mutex::new(0usize);
        let waits = Mutex::new(Vec::new());
        let result = prune_until_done(
            || {
                let mut count = attempts.lock().unwrap();
                *count += 1;
                let attempt = *count;
                async move {
                    if attempt <= failures {
                        Err(anyhow::anyhow!("redis is unreachable"))
                    } else {
                        Ok(pruned)
                    }
                }
            },
            |wait| {
                waits.lock().unwrap().push(wait);
                std::future::ready(())
            },
            first_wait,
            cap,
        )
        .await;
        let attempts = *attempts.lock().unwrap();
        let waits = waits.into_inner().unwrap();
        (result, attempts, waits)
    }

    #[tokio::test]
    async fn a_prune_that_works_at_once_runs_once_and_never_waits() {
        let (result, attempts, waits) = run(0, 3, PRUNE_FIRST_RETRY, PRUNE_RETRY_CAP).await;
        assert_eq!(result, 3);
        assert_eq!(attempts, 1);
        assert!(waits.is_empty(), "no failure, so no wait: {waits:?}");
    }

    /// The prune is retried until Redis answers once, and what the successful attempt
    /// deleted is what comes back.
    #[tokio::test]
    async fn a_prune_that_fails_is_retried_until_it_succeeds() {
        let (result, attempts, waits) =
            run(3, 5, Duration::from_secs(1), Duration::from_secs(60)).await;
        assert_eq!(result, 5, "the successful attempt's count is returned");
        assert_eq!(attempts, 4, "three failures, then the success");
        assert_eq!(waits.len(), 3, "one wait after each failure: {waits:?}");
    }

    /// The wait doubles after every failure and stops growing at the cap, so an outage of
    /// any length is polled about once per cap and never gives up.
    #[tokio::test]
    async fn the_wait_doubles_up_to_the_cap_and_stays_there() {
        let (_, attempts, waits) = run(8, 0, Duration::from_secs(1), Duration::from_secs(60)).await;
        let seconds: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
        assert_eq!(seconds, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(attempts, 9);
    }

    /// A first wait above the cap is clamped to it, so `cap` is a true upper bound.
    #[tokio::test]
    async fn no_wait_ever_exceeds_the_cap() {
        let (_, _, waits) = run(3, 0, Duration::from_secs(90), Duration::from_secs(60)).await;
        assert_eq!(waits.len(), 3);
        assert!(
            waits.iter().all(|wait| *wait <= Duration::from_secs(60)),
            "{waits:?}"
        );
    }
}

#[cfg(test)]
mod invalid_token_response_tests {
    //! The RFC 6750 answer to a bearer token that cannot be used. No Redis and no network: the
    //! variant `oidc::userinfo` returns for such a token, rendered as the endpoint sends it.
    use super::*;

    fn challenges(response: &Response) -> Vec<&str> {
        response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .map(|value| value.to_str().expect("an ASCII challenge"))
            .collect()
    }

    /// A resource server reads the status and the challenge, not the body: a 401 with
    /// `error="invalid_token"` says the credential is dead, where a 400 reads as a fault in the
    /// server's own request and may be retried as a temporary failure.
    #[tokio::test]
    async fn an_invalid_token_is_a_401_with_the_rfc_6750_challenge() {
        let response = CustomError::InvalidToken("Unknown token.".to_string()).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(challenges(&response), [r#"Bearer error="invalid_token""#]);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Unknown token.");
    }

    /// Only a rejected bearer token is a Bearer challenge. A client that fails to
    /// authenticate (`Unauthorized`) and a malformed request keep the answers they had.
    #[test]
    fn no_other_error_carries_a_bearer_challenge() {
        let others = [
            CustomError::BadRequest("Missing access token.".to_string()),
            CustomError::Unauthorized("Bad secret.".to_string()),
            CustomError::NotFound,
        ];
        for other in others {
            let what = other.to_string();
            let response = other.into_response();
            assert!(
                challenges(&response).is_empty(),
                "{what}: no Bearer challenge on this answer"
            );
        }
    }
}

#[cfg(test)]
mod login_session_tests {
    //! The login page's passkey ceremonies tell an expired login session from every other
    //! refusal, so the page can hand over to `/sign_in` (#68).
    use super::*;
    use headers::HeaderMapExt;

    #[tokio::test]
    async fn a_ceremony_without_the_login_cookie_answers_login_session_expired() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "siwx_user=other".parse().unwrap());
        let other_cookie_only = headers.typed_get::<headers::Cookie>().map(TypedHeader);
        for cookies in [None, other_cookie_only] {
            let response = login_session(cookies).unwrap_err().into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(&body[..], br#"{"error":"login_session_expired"}"#);
        }

        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "session=abc; siwx_user=x".parse().unwrap());
        let (_, session_id) =
            login_session(headers.typed_get::<headers::Cookie>().map(TypedHeader)).unwrap();
        assert_eq!(session_id, "abc");
    }

    /// Another try at a passkey starts clean: the DID a finished ceremony stored goes.
    /// A session without one, or one already signed in, is not written. Needs Redis.
    #[tokio::test]
    async fn a_new_passkey_start_forgets_the_verified_did() {
        use siwx_oidc::db::{DBClient, SessionEntry};
        let Some(db) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let mut conn =
            siwx_oidc::test_support::raw_connection(&siwx_oidc::test_support::redis_url())
                .await
                .unwrap();
        for (verified, signed_in, written) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let id = format!("again-{}", uuid::Uuid::new_v4().simple());
            // Under the key an older build used, with a shorter life: a write of the
            // session removes that key.
            let planted = format!("sessions/{id}");
            let entry = SessionEntry {
                siwe_nonce: "n".into(),
                secret: "s".into(),
                signin_count: 0,
                verified_did: verified.then(|| "did:key:zAgain".to_string()),
                request: None,
                guest_id: None,
            };
            let _: () = bb8_redis::redis::cmd("SET")
                .arg(&planted)
                .arg(serde_json::to_string(&entry).unwrap())
                .arg("EX")
                .arg(100)
                .query_async(&mut conn)
                .await
                .unwrap();
            if signed_in {
                assert!(db.try_mark_session_signed_in(id.clone()).await.unwrap());
            }
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, format!("session={id}").parse().unwrap());
            let _ = webauthn_authenticate_start(
                State(super::token_store_fault_tests::state(db.clone())),
                headers.typed_get::<headers::Cookie>().map(TypedHeader),
                Query(AuthenticateStartQuery::default()),
                None,
            )
            .await
            .expect("start");
            let kept = db.get_session(id).await.unwrap().unwrap().verified_did;
            assert_eq!(
                kept.is_some(),
                verified && !written,
                "signed in: {signed_in}"
            );
            let old_key_left = db.ttl_raw(&planted).await.unwrap() > 0;
            assert_eq!(old_key_left, !written, "verified: {verified}");
        }
    }

    /// The page an expired sign-in shows when the client cannot be told: a 400 HTML page
    /// that is never cached and says what happened.
    #[tokio::test]
    async fn an_expired_login_session_renders_the_timed_out_page() {
        let response = CustomError::LoginSessionExpired.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Sign-in timed out"));
    }
}

#[cfg(test)]
mod token_store_fault_tests {
    //! What `POST /token` answers when the store fails under it. matrix-js-sdk ends a
    //! session on any 4xx from the token endpoint and on any error body with an
    //! `errcode` (`oauth/tokenRefresher.ts`, `oauth/index.ts`); it retries every other
    //! failure. A store fault decides nothing about the grant, so it is a 503 with an
    //! RFC 6749 body and no `errcode`.
    use super::*;
    use siwx_oidc::db::grant::{GrantId, KV_GRANT_PREFIX};
    use siwx_oidc::db::tokens;

    pub(super) fn state(redis: RedisClient) -> AppState {
        let base = url::Url::parse("http://localhost:8000").unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build rp dispatch");
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                mas_shared_secret: Some("mas-secret".into()),
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: None,
        }
    }

    /// A value of the wrong type where the grant is read: every read of it fails.
    async fn plant_store_fault(key: &str) {
        let mut conn =
            siwx_oidc::test_support::raw_connection(&siwx_oidc::test_support::redis_url())
                .await
                .unwrap();
        let _: () = bb8_redis::redis::cmd("SET")
            .arg(key)
            .arg("planted store fault")
            .arg("EX")
            .arg(60)
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_store_fault_at_the_token_endpoint_is_a_retryable_503_without_an_errcode() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let rt = tokens::new_refresh_token(&tokens::new_grant_handle());
        let handle = tokens::parse_refresh_token(&rt).unwrap().handle;
        plant_store_fault(&format!(
            "{}/{}",
            KV_GRANT_PREFIX,
            GrantId::of_handle(handle).as_str()
        ))
        .await;

        let response = token(
            State(state(redis)),
            HeaderMap::new(),
            Form(oidc::TokenForm {
                code: None,
                client_id: Some("any-client".into()),
                client_secret: None,
                grant_type: openidconnect::core::CoreGrantType::RefreshToken,
                code_verifier: None,
                refresh_token: Some(rt),
                device_code: None,
                resource: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let retry_after = response.headers().get(header::RETRY_AFTER).cloned();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a store fault is not the client's error: {body}"
        );
        assert!(body.get("errcode").is_none(), "no errcode: {body}");
        assert_eq!(body["error"], "temporarily_unavailable", "{body}");
        assert!(retry_after.is_some(), "the 503 says when to retry");
    }
}

#[cfg(test)]
mod signer_fault_tests {
    //! With `signing_backend = socket` and the signer down, `POST /token` answers the
    //! retryable 503 of a server-side fault (with `Retry-After`, no `errcode`, no
    //! token) and signed userinfo answers 503: nothing unsigned is handed out. A
    //! signer that refuses the message itself is a 500 without `Retry-After`.
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use headers::authorization::Bearer;
    use openidconnect::core::{CoreClientAuthMethod, CoreJwsSigningAlgorithm};
    use openidconnect::RedirectUrl;
    use sha2::{Digest, Sha256};
    use siwx_oidc::signing::socket::SocketSigner;
    use siwx_oidc::test_support::TestSigner;

    const DID: &str = "did:key:zSignerBackendTestFixture";
    const VERIFIER: &str = "a-pkce-verifier-for-the-signer-fault-tests-0123456789";

    /// Generic mode (no MAS shared secret) at the base URL a test signer expects.
    fn state(redis: RedisClient, signer: Arc<dyn ProviderSigner>) -> AppState {
        let config = config::Config {
            ens_api_url: None,
            eth_provider: None,
            ..config::Config::default()
        };
        let base = url::Url::parse("http://localhost:8000").unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build rp dispatch");
        AppState {
            signing_key: signer,
            retired_verification_keys: Arc::new(Vec::new()),
            config,
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: None,
        }
    }

    fn client(signed: bool) -> ClientEntry {
        let mut metadata = SiwxClientMetadata::new(
            vec![RedirectUrl::new("https://rp.example.org/cb".into()).unwrap()],
            LogoutClientMetadata::default(),
        )
        .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None));
        if signed {
            metadata = metadata
                .set_userinfo_signed_response_alg(Some(CoreJwsSigningAlgorithm::EcdsaP256Sha256));
        }
        ClientEntry::new("client-secret", metadata, None)
    }

    /// A client with signed userinfo, a code for it, and an access token of
    /// its grant: `(client_id, code, access_token)`.
    async fn fixture(redis: &RedisClient) -> (String, String, String) {
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let client_id = format!("signer-fault-{tag}");
        redis
            .set_client(client_id.clone(), client(true))
            .await
            .unwrap();
        let code = format!("code-{tag}");
        redis
            .set_code(
                code.clone(),
                CodeEntry {
                    exchange_count: 0,
                    did: DID.to_string(),
                    nonce: None,
                    client_id: client_id.clone(),
                    auth_time: chrono::Utc::now(),
                    code_challenge: Some(URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER))),
                    code_challenge_method: Some("S256".into()),
                    device_id: None,
                    localpart: Some(siwx_oidc::mxid::localpart_for(DID)),
                    scope: Some("openid".into()),
                    client_class: Some(ClientClass::Matrix),
                    resource: None,
                },
            )
            .await
            .unwrap();
        let access = redis
            .issue_grant(&siwx_oidc::db::grant::NewGrant {
                kind: siwx_oidc::db::grant::GrantKind::Oidc,
                username: siwx_oidc::mxid::localpart_for(DID),
                did: DID.to_string(),
                client_id: client_id.clone(),
                confidential_client: false,
                device_id: String::new(),
                scope: "openid".to_string(),
                name: DID.to_string(),
                auth_ms: None,
                access_ttl: ACCESS_TOKEN_TTL,
                refresh_inactivity_secs: Some(REFRESH_TOKEN_TTL),
                absolute_deadline: None,
                resource: None,
            })
            .await
            .unwrap()
            .access_token;
        (client_id, code, access)
    }

    /// `POST /token` for `code`: status, `Retry-After`, body.
    async fn exchange(
        state: &AppState,
        client_id: &str,
        code: &str,
    ) -> (StatusCode, Option<header::HeaderValue>, serde_json::Value) {
        let response = token(
            State(state.clone()),
            HeaderMap::new(),
            Form(oidc::TokenForm {
                code: Some(code.to_string()),
                client_id: Some(client_id.to_string()),
                client_secret: None,
                grant_type: openidconnect::core::CoreGrantType::AuthorizationCode,
                code_verifier: Some(VERIFIER.to_string()),
                refresh_token: None,
                device_code: None,
                resource: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let retry_after = response.headers().get(header::RETRY_AFTER).cloned();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, retry_after, body)
    }

    /// Signed userinfo for `access`: status and `Retry-After`.
    async fn signed_userinfo(
        state: &AppState,
        access: &str,
    ) -> (StatusCode, Option<header::HeaderValue>) {
        let response = userinfo(
            State(state.clone()),
            Some(TypedHeader(
                Authorization::<Bearer>::bearer(access).unwrap(),
            )),
        )
        .await
        .into_response();
        let retry_after = response.headers().get(header::RETRY_AFTER).cloned();
        (response.status(), retry_after)
    }

    #[tokio::test]
    async fn a_stopped_signer_is_a_retryable_503_at_the_token_endpoint_and_at_signed_userinfo() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let service = TestSigner::start(EcdsaSigningKey::generate(), TestSigner::options());
        let signer = SocketSigner::connect(&service.socket, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        let (client_id, code, access) = fixture(&redis).await;
        service.stop();
        let state = state(redis, Arc::new(signer));

        let (status, retry_after, body) = exchange(&state, &client_id, &code).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"], "temporarily_unavailable", "{body}");
        assert!(body.get("errcode").is_none(), "no errcode: {body}");
        assert!(body.get("id_token").is_none() && body.get("access_token").is_none());
        assert!(retry_after.is_some(), "the 503 says when to retry");

        let (status, _) = signed_userinfo(&state, &access).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// AUDIT PR83 F6: a signer that refuses the message (`shape`; here a
    /// signer started for another issuer, which the start check would have
    /// stopped) fails the same way on every retry. It is a 500 `server_error`
    /// without `Retry-After`, never the retryable 503, and no token.
    #[tokio::test]
    async fn a_shape_refusal_is_a_500_without_retry_after_never_the_retryable_503() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let mut options = TestSigner::options();
        options.issuer = "https://other.example.org".to_string();
        let service = TestSigner::start(EcdsaSigningKey::generate(), options);
        let signer = SocketSigner::connect(&service.socket, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        let (client_id, code, access) = fixture(&redis).await;
        let state = state(redis, Arc::new(signer));

        let (status, retry_after, body) = exchange(&state, &client_id, &code).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"], "server_error", "{body}");
        assert!(retry_after.is_none(), "no Retry-After for a refusal");
        assert!(body.get("id_token").is_none() && body.get("access_token").is_none());

        let (status, retry_after) = signed_userinfo(&state, &access).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(retry_after.is_none());
        drop(service);
    }
}

#[cfg(test)]
mod headless_client_interop_tests {
    //! The headless client (`siwx-oidc-auth`) against this server's own `/authorize`
    //! handler, over a socket: what the server answers for a client id it does not
    //! know is what `AuthError::UnknownClient` is made from. The client's own tests
    //! stub that answer; this pins the stub to the real thing, so a change of the
    //! status or of the route breaks here and not in a consumer that re-registers on
    //! it.
    use super::*;
    use openidconnect::core::CoreClientAuthMethod;
    use openidconnect::RedirectUrl;
    use siwx_oidc_auth::{authenticate_with_scope, is_unknown_client, AuthError, SiwxKey};

    const REDIRECT: &str = "https://rp.example.org/cb";

    fn state(redis: RedisClient) -> AppState {
        let base = url::Url::parse("http://localhost:8000").unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build rp dispatch");
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: None,
        }
    }

    /// `/authorize` as the server routes it, with its real error rendering.
    async fn serve(state: AppState) -> String {
        let app = Router::new()
            .route("/authorize", get(authorize))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    fn public_client() -> ClientEntry {
        ClientEntry::new(
            "client-secret",
            SiwxClientMetadata::new(
                vec![RedirectUrl::new(REDIRECT.into()).unwrap()],
                LogoutClientMetadata::default(),
            )
            .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None)),
            None,
        )
    }

    #[tokio::test]
    async fn an_unregistered_client_id_is_the_typed_unknown_client_error() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve(state(redis.clone())).await;
        let key = SiwxKey::generate_ed25519();
        let tag = uuid::Uuid::new_v4().simple().to_string();

        let unknown = format!("no-such-client-{tag}");
        let error = authenticate_with_scope(&base, &unknown, REDIRECT, &key, "openid")
            .await
            .expect_err("the server does not know this client");
        assert_eq!(
            error.downcast_ref::<AuthError>(),
            Some(&AuthError::UnknownClient),
            "{error:#}"
        );
        assert!(is_unknown_client(&error));

        // What `UnknownClient` is told from a proxy's auth wall by: the server's
        // own 401 carries no `WWW-Authenticate` header (a wall's does, and the
        // client types that as `AuthError::Unauthorized`). If this server ever
        // challenges here, `UnknownClient` would stop being recognised.
        let raw = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("{base}/authorize"))
            .query(&[
                ("client_id", unknown.as_str()),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("response_type", "code"),
                ("state", "s"),
                ("code_challenge", "c"),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(raw.status(), StatusCode::UNAUTHORIZED);
        assert!(
            raw.headers().get(header::WWW_AUTHENTICATE).is_none(),
            "{:?}",
            raw.headers()
        );

        // A client the server knows is not that, with its redirect URI or with
        // one that is not registered: the answers differ from the 401.
        let known = format!("known-client-{tag}");
        redis
            .set_client(known.clone(), public_client())
            .await
            .unwrap();
        for redirect in [REDIRECT, "https://elsewhere.example.org/cb"] {
            let error = authenticate_with_scope(&base, &known, redirect, &key, "openid")
                .await
                .expect_err("the stub server has no /sign_in");
            assert!(!is_unknown_client(&error), "{redirect}: {error:#}");
        }
    }
}

#[cfg(test)]
mod account_passkey_two_rp_tests {
    //! Two-RP `/account/passkey/{start,finish}` tests (M2, H0 / Grok D1).
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    const TWO_RP_BASE: &str = "https://dev.siwx.inblock.io";
    const UNIFIED_RP: &str = "inblock.io";
    const LEGACY_RP: &str = "dev.siwx.inblock.io";

    fn two_rp_state_with_synapse(
        redis: RedisClient,
        synapse: Option<Arc<SynapseClient>>,
    ) -> AppState {
        let base = url::Url::parse(TWO_RP_BASE).unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, Some(UNIFIED_RP), Some(TWO_RP_BASE), Some(LEGACY_RP))
                .expect("build two-RP dispatch");
        assert!(rp_dispatch.unified.is_some());
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                mas_shared_secret: Some("mas-secret".into()),
                rp_id: Some(UNIFIED_RP.to_string()),
                rp_origin: Some(TWO_RP_BASE.to_string()),
                legacy_rp_id: Some(LEGACY_RP.to_string()),
                matrix_server_name: Some("matrix.inblock.io".to_string()),
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: synapse,
        }
    }

    fn two_rp_state(redis: RedisClient) -> AppState {
        two_rp_state_with_synapse(redis, None)
    }

    fn single_rp_state_with_synapse(
        redis: RedisClient,
        synapse: Option<Arc<SynapseClient>>,
    ) -> AppState {
        let base = url::Url::parse(TWO_RP_BASE).unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build single-RP dispatch");
        assert!(rp_dispatch.unified.is_none());
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                matrix_server_name: Some("matrix.inblock.io".to_string()),
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: synapse,
        }
    }

    fn single_rp_state(redis: RedisClient) -> AppState {
        single_rp_state_with_synapse(redis, None)
    }

    async fn seed_legacy_passkey(redis: &RedisClient, pk: &aqua_auth::SoftPasskey) -> String {
        let cred_b64 = URL_SAFE_NO_PAD.encode(&pk.credential_id);
        let spki = pk.spki_der();
        assert_eq!(spki.len(), 91);
        assert_eq!(spki[26], 0x04);
        let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/passkey_webauthn_rs_0_6_0_dev.json"
        ))
        .unwrap();
        fixture["cred"]["cred_id"] = serde_json::json!(cred_b64);
        fixture["cred"]["cred"]["key"]["EC_EC2"]["x"] =
            serde_json::json!(URL_SAFE_NO_PAD.encode(&spki[27..59]));
        fixture["cred"]["cred"]["key"]["EC_EC2"]["y"] =
            serde_json::json!(URL_SAFE_NO_PAD.encode(&spki[59..91]));
        redis
            .set_raw(
                &format!("webauthn:credential/{cred_b64}"),
                &fixture.to_string(),
            )
            .await
            .unwrap();
        redis.index_add_passkey(&pk.did(), &cred_b64).await.unwrap();
        cred_b64
    }

    async fn serve_account_passkey(state: AppState) -> String {
        let app = Router::new()
            .route("/account", get(account_page_handler))
            .route("/account/sign_out", post(account_sign_out_handler))
            .route(
                "/account/passkey/start",
                post(account_passkey_start_handler),
            )
            .route(
                "/account/passkey/finish",
                post(account_passkey_finish_handler),
            )
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    fn pkc_json(a: &aqua_auth::AssertionJson) -> serde_json::Value {
        serde_json::json!({
            "id": a.id,
            "rawId": a.raw_id,
            "type": "public-key",
            "response": {
                "authenticatorData": a.response.authenticator_data,
                "clientDataJSON": a.response.client_data_json,
                "signature": a.response.signature,
                "userHandle": a.response.user_handle,
            }
        })
    }

    #[tokio::test]
    async fn account_passkey_start_returns_unified_rp_id_in_two_rp_mode() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis)).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["publicKey"]["rpId"], UNIFIED_RP,
            "two-RP /account/passkey/start must default to unified rpId ({UNIFIED_RP}), got: {body}"
        );
        assert_eq!(body["linked_passkey_login"], true);
    }

    #[tokio::test]
    async fn account_passkey_finish_accepts_unified_assertion_with_did_hint_cookie() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis)).await;
        let client = reqwest::Client::new();
        let start: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let session_id = start["session_id"].as_str().unwrap().to_string();
        let ch_b64 = start["publicKey"]["challenge"].as_str().unwrap();
        let challenge = URL_SAFE_NO_PAD.decode(ch_b64).unwrap();

        let pk = aqua_auth::SoftPasskey::new_seeded(201, UNIFIED_RP);
        let assertion = pk.assert(&aqua_auth::AssertOpts::new(&challenge, TWO_RP_BASE));
        let mut body = pkc_json(&assertion);
        body["action"] = serde_json::json!("org.matrix.profile");
        body["session_id"] = serde_json::json!(session_id);

        let hint_val = format!("aqua_did_hint={}", pk.did());
        let resp = client
            .post(format!("{base}/account/passkey/finish"))
            .header(header::COOKIE, hint_val)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "unified assertion with aqua_did_hint must succeed, got {status}: {text}"
        );
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["status"], "completed");
        assert_eq!(json["kind"], "profile");
    }

    #[tokio::test]
    async fn account_passkey_finish_without_hint_returns_need_second_assertion_without_side_effects(
    ) {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis)).await;
        let client = reqwest::Client::new();
        let start: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let session_id = start["session_id"].as_str().unwrap().to_string();
        let challenge = URL_SAFE_NO_PAD
            .decode(start["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();

        let pk = aqua_auth::SoftPasskey::new_seeded(202, UNIFIED_RP);
        let assertion = pk.assert(&aqua_auth::AssertOpts::new(&challenge, TWO_RP_BASE));
        let mut body = pkc_json(&assertion);
        body["action"] = serde_json::json!("org.matrix.profile");
        body["session_id"] = serde_json::json!(session_id);

        // Tap 1 without hint -> 200 NeedSecondAssertion, zero cookies, zero side effects
        let resp1 = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status1 = resp1.status();
        let set_cookies1: Vec<String> = resp1
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let text1 = resp1.text().await.unwrap();
        assert_eq!(
            status1,
            StatusCode::OK,
            "tap 1 without hint must return HTTP 200 NeedSecondAssertion, got {status1}: {text1}"
        );
        let json1: serde_json::Value = serde_json::from_str(&text1).unwrap();
        assert_eq!(json1["ok"], false);
        assert_eq!(json1["need_second_assertion"], true);
        assert!(
            set_cookies1.is_empty(),
            "NeedSecondAssertion must set ZERO cookies, got {set_cookies1:?}"
        );

        // Tap 2 with same session_id -> completed + acct_session + siwx_user + aqua_did_hint
        let ch2 = URL_SAFE_NO_PAD
            .decode(json1["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let assertion2 = pk.assert(&aqua_auth::AssertOpts::new(&ch2, TWO_RP_BASE));
        let mut body2 = pkc_json(&assertion2);
        body2["action"] = serde_json::json!("org.matrix.profile");
        body2["session_id"] = serde_json::json!(session_id);

        let resp2 = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&body2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let set_cookies2: Vec<String> = resp2
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(set_cookies2.iter().any(|c| c.starts_with("acct_session=")));
        assert!(set_cookies2.iter().any(|c| c.starts_with("siwx_user=")));
        assert!(set_cookies2.iter().any(|c| c.starts_with("aqua_did_hint=")));
        let json2: serde_json::Value = resp2.json().await.unwrap();
        assert_eq!(json2["status"], "completed");
        assert_eq!(json2["kind"], "profile");
    }

    #[tokio::test]
    async fn account_passkey_switching_to_different_key_with_foreign_hint_falls_through_to_second_assertion(
    ) {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis)).await;
        let client = reqwest::Client::new();
        let start: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile", "all": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(start.get("detected_mxid").is_none());
        let session_id = start["session_id"].as_str().unwrap().to_string();
        let challenge = URL_SAFE_NO_PAD
            .decode(start["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();

        let other_hint_pk = aqua_auth::SoftPasskey::new_seeded(203, UNIFIED_RP);
        let actual_pk = aqua_auth::SoftPasskey::new_seeded(204, UNIFIED_RP);
        let assertion = actual_pk.assert(&aqua_auth::AssertOpts::new(&challenge, TWO_RP_BASE));
        let mut body = pkc_json(&assertion);
        body["action"] = serde_json::json!("org.matrix.profile");
        body["session_id"] = serde_json::json!(session_id);

        // Foreign aqua_did_hint must NOT block: must fall through to NeedSecondAssertion.
        let resp1 = client
            .post(format!("{base}/account/passkey/finish"))
            .header(
                header::COOKIE,
                format!("aqua_did_hint={}", other_hint_pk.did()),
            )
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let json1: serde_json::Value = resp1.json().await.unwrap();
        assert_eq!(json1["need_second_assertion"], true);

        let ch2 = URL_SAFE_NO_PAD
            .decode(json1["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let assertion2 = actual_pk.assert(&aqua_auth::AssertOpts::new(&ch2, TWO_RP_BASE));
        let mut body2 = pkc_json(&assertion2);
        body2["action"] = serde_json::json!("org.matrix.profile");
        body2["session_id"] = serde_json::json!(session_id);
        let resp2 = client
            .post(format!("{base}/account/passkey/finish"))
            .header(
                header::COOKIE,
                format!("aqua_did_hint={}", other_hint_pk.did()),
            )
            .json(&body2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let set_cookies2: Vec<String> = resp2
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let hint_cookie = set_cookies2
            .iter()
            .find(|c| c.starts_with("aqua_did_hint="))
            .expect("tap 2 mints new aqua_did_hint");
        assert!(hint_cookie.contains(&actual_pk.did()));
    }

    #[tokio::test]
    async fn account_passkey_legacy_fallback_and_escape_hatch_and_single_rp() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let pk_legacy = aqua_auth::SoftPasskey::new_seeded(205, LEGACY_RP);
        let cred_b64 = seed_legacy_passkey(&redis, &pk_legacy).await;
        let user_tok = redis.create_user_session(&pk_legacy.did()).await.unwrap();

        let base = serve_account_passkey(two_rp_state(redis.clone())).await;
        let client = reqwest::Client::new();

        // Scoped legacy fallback -> rpId = LEGACY_RP, allowCredentials has seeded key, detected_mxid present.
        let scoped: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .header(header::COOKIE, format!("siwx_user={user_tok}"))
            .json(&serde_json::json!({ "action": "org.matrix.profile", "legacy": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(scoped["publicKey"]["rpId"], LEGACY_RP);
        assert_eq!(scoped["linked_passkey_login"], true);
        assert!(scoped.get("detected_mxid").is_some());
        assert_eq!(
            scoped["publicKey"]["allowCredentials"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Escape hatch all=true on legacy -> scope_did forced to None (no allowCredentials, no detected_mxid).
        let unscoped: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .header(header::COOKIE, format!("siwx_user={user_tok}"))
            .json(
                &serde_json::json!({ "action": "org.matrix.profile", "legacy": true, "all": true }),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unscoped["publicKey"]["rpId"], LEGACY_RP);
        assert!(unscoped.get("detected_mxid").is_none());
        assert!(unscoped["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .is_empty());

        // Legacy finish succeeds, sets acct_session + siwx_user, does NOT set aqua_did_hint.
        let session_id = unscoped["session_id"].as_str().unwrap().to_string();
        let ch = URL_SAFE_NO_PAD
            .decode(unscoped["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let assertion = pk_legacy.assert(&aqua_auth::AssertOpts::new(&ch, TWO_RP_BASE));
        let mut body = pkc_json(&assertion);
        body["action"] = serde_json::json!("org.matrix.profile");
        body["session_id"] = serde_json::json!(session_id);
        let fin = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(fin.status(), StatusCode::OK);
        let cookies: Vec<String> = fin
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(cookies.iter().any(|c| c.starts_with("acct_session=")));
        assert!(cookies.iter().any(|c| c.starts_with("siwx_user=")));
        assert!(!cookies.iter().any(|c| c.starts_with("aqua_did_hint=")));

        // Single-RP unchanged: linked_passkey_login is false and rpId is LEGACY_RP.
        let single_base = serve_account_passkey(single_rp_state(redis.clone())).await;
        let single_start: serde_json::Value = client
            .post(format!("{single_base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(single_start["publicKey"]["rpId"], LEGACY_RP);
        assert_eq!(single_start["linked_passkey_login"], false);

        redis
            .del_raw(&format!("webauthn:credential/{cred_b64}"))
            .await
            .ok();
        redis
            .index_remove_passkey(&pk_legacy.did(), &cred_b64)
            .await
            .ok();
        redis.revoke_own_sessions(&pk_legacy.did()).await.ok();
    }

    #[tokio::test]
    async fn account_passkey_unified_enforces_guest_new_identity_and_deactivated_gates() {
        use std::collections::HashSet;

        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let pk_existing = aqua_auth::SoftPasskey::new_seeded(206, UNIFIED_RP);
        let pk_new = aqua_auth::SoftPasskey::new_seeded(207, UNIFIED_RP);
        let pk_deact = aqua_auth::SoftPasskey::new_seeded(208, UNIFIED_RP);
        let pk_guest = aqua_auth::SoftPasskey::new_seeded(209, UNIFIED_RP);

        let lp_existing = siwx_oidc::mxid::localpart_for(&pk_existing.did());
        let lp_deact = siwx_oidc::mxid::localpart_for(&pk_deact.did());
        let lp_guest = siwx_oidc::mxid::localpart_for(&pk_guest.did());

        let (synapse, handle) = account::gate_test_helpers::spawn_gate_homeserver(
            HashSet::from([lp_existing, lp_deact.clone(), lp_guest.clone()]),
            HashSet::from([lp_deact]),
        )
        .await;

        let guest_key = siwx_oidc::db::guest_invites::guest_account_key(&lp_guest);
        redis.sadd_raw_for_test(&guest_key, "x").await;

        let base = serve_account_passkey(two_rp_state_with_synapse(
            redis.clone(),
            Some(Arc::new(synapse)),
        ))
        .await;
        let client = reqwest::Client::new();

        async fn finish_unified(
            client: &reqwest::Client,
            base: &str,
            pk: &aqua_auth::SoftPasskey,
            action: &str,
        ) -> reqwest::Response {
            let start: serde_json::Value = client
                .post(format!("{base}/account/passkey/start"))
                .json(&serde_json::json!({ "action": action }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let sid = start["session_id"].as_str().unwrap().to_string();
            let ch = URL_SAFE_NO_PAD
                .decode(start["publicKey"]["challenge"].as_str().unwrap())
                .unwrap();
            let assertion = pk.assert(&aqua_auth::AssertOpts::new(&ch, TWO_RP_BASE));
            let mut body = pkc_json(&assertion);
            body["action"] = serde_json::json!(action);
            body["session_id"] = serde_json::json!(sid);
            client
                .post(format!("{base}/account/passkey/finish"))
                .header(header::COOKIE, format!("aqua_did_hint={}", pk.did()))
                .json(&body)
                .send()
                .await
                .unwrap()
        }

        // 1. Guest DID refused with 403 guest_identity.
        let r_guest = finish_unified(&client, &base, &pk_guest, "org.matrix.profile").await;
        assert_eq!(r_guest.status(), StatusCode::FORBIDDEN);

        // 2. New identity (no Synapse account) refused.
        let r_new = finish_unified(&client, &base, &pk_new, "org.matrix.profile").await;
        assert_eq!(r_new.status(), StatusCode::BAD_REQUEST);

        // 3. Deactivated account refused (401 Unauthorized) on normal action, EXEMPT on Reactivate.
        let r_deact = finish_unified(&client, &base, &pk_deact, "org.matrix.profile").await;
        assert_eq!(r_deact.status(), StatusCode::UNAUTHORIZED);

        let r_react =
            finish_unified(&client, &base, &pk_deact, "io.inblock.account_reactivate").await;
        assert_eq!(
            r_react.status(),
            StatusCode::OK,
            "Reactivate must be exempt from reject_if_deactivated on unified path"
        );

        // 4. Existing active account succeeds.
        let r_ok = finish_unified(&client, &base, &pk_existing, "org.matrix.profile").await;
        assert_eq!(r_ok.status(), StatusCode::OK);

        redis.del_raw(&guest_key).await.ok();
        handle.abort();
    }

    #[tokio::test]
    async fn account_sign_out_clears_sessions_and_page_exposes_return_origins() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let mut st = two_rp_state(redis.clone());
        st.config.account_return_origins = vec!["https://element.example.org".to_string()];
        let base = serve_account_passkey(st).await;
        let client = reqwest::Client::new();

        // GET /account renders validated return origins and two-RP UI.
        let html = client
            .get(format!("{base}/account?action=org.matrix.profile"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("data-return-origins=\"[&quot;https://element.example.org&quot;]\""));
        assert!(html.contains("id=\"acct-header\""));

        // POST /account/sign_out ends both acct_session and siwx_user.
        let did = "did:pkh:eip155:1:0xSIGNOUTTEST";
        let (acct_tok, _csrf) = account::create_account_session(&redis, did).await.unwrap();
        let user_tok = redis.create_user_session(did).await.unwrap();
        let resp = client
            .post(format!("{base}/account/sign_out"))
            .header(
                header::COOKIE,
                format!("acct_session={acct_tok}; siwx_user={user_tok}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cookies: Vec<String> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(cookies
            .iter()
            .any(|c| c.starts_with("acct_session=;") && c.contains("Max-Age=0")));
        assert!(cookies
            .iter()
            .any(|c| c.starts_with("siwx_user=;") && c.contains("Max-Age=0")));
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["signed_out"], true);
        assert!(account::lookup_account_session(&redis, &acct_tok)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn account_passkey_rejects_cross_ceremony_session_id_and_action_or_device_mismatch() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis.clone())).await;
        let client = reqwest::Client::new();

        // (a) Submitting a device_passkey_* or login session_id to /account/passkey/finish is rejected (400).
        for foreign_sid in ["device_passkey_ABCD-1234", "login_session_uuid_5678"] {
            let pk_foreign = aqua_auth::SoftPasskey::new_seeded(210, UNIFIED_RP);
            let _ = wa::authenticate_start(
                two_rp_state(redis.clone()).rp_dispatch.as_ref(),
                &redis,
                foreign_sid,
                None,
                false,
            )
            .await
            .unwrap();
            let mut body =
                pkc_json(&pk_foreign.assert(&aqua_auth::AssertOpts::new(b"ignored", TWO_RP_BASE)));
            body["action"] = serde_json::json!("org.matrix.profile");
            body["session_id"] = serde_json::json!(foreign_sid);
            let resp = client
                .post(format!("{base}/account/passkey/finish"))
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "foreign session_id {foreign_sid} must be rejected 400"
            );
        }

        // (b) Tap 1 started for org.matrix.profile -> Tap 2 submitted with io.inblock.account_erase -> rejected 400!
        let start_b: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sid_b = start_b["session_id"].as_str().unwrap().to_string();
        let ch_b = URL_SAFE_NO_PAD
            .decode(start_b["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_b = aqua_auth::SoftPasskey::new_seeded(211, UNIFIED_RP);
        let mut tap1_b = pkc_json(&pk_b.assert(&aqua_auth::AssertOpts::new(&ch_b, TWO_RP_BASE)));
        tap1_b["action"] = serde_json::json!("org.matrix.profile");
        tap1_b["session_id"] = serde_json::json!(sid_b);
        let r1_b = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap1_b)
            .send()
            .await
            .unwrap();
        assert_eq!(r1_b.status(), StatusCode::OK);
        let j1_b: serde_json::Value = r1_b.json().await.unwrap();
        assert_eq!(j1_b["need_second_assertion"], true);

        let ch2_b = URL_SAFE_NO_PAD
            .decode(j1_b["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut tap2_b = pkc_json(&pk_b.assert(&aqua_auth::AssertOpts::new(&ch2_b, TWO_RP_BASE)));
        tap2_b["action"] = serde_json::json!("io.inblock.account_erase");
        tap2_b["session_id"] = serde_json::json!(sid_b);
        let r2_b = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap2_b)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r2_b.status(),
            StatusCode::BAD_REQUEST,
            "swapping action between Tap 1 and Tap 2 must be rejected 400"
        );

        // (c) Tap 1 started for device_id DEV_A -> Tap 2 submitted with DEV_B -> rejected 400!
        let start_c: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.device_view", "device_id": "DEV_A" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sid_c = start_c["session_id"].as_str().unwrap().to_string();
        let ch_c = URL_SAFE_NO_PAD
            .decode(start_c["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_c = aqua_auth::SoftPasskey::new_seeded(212, UNIFIED_RP);
        let mut tap1_c = pkc_json(&pk_c.assert(&aqua_auth::AssertOpts::new(&ch_c, TWO_RP_BASE)));
        tap1_c["action"] = serde_json::json!("org.matrix.device_view");
        tap1_c["device_id"] = serde_json::json!("DEV_A");
        tap1_c["session_id"] = serde_json::json!(sid_c);
        let r1_c = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap1_c)
            .send()
            .await
            .unwrap();
        assert_eq!(r1_c.status(), StatusCode::OK);
        let j1_c: serde_json::Value = r1_c.json().await.unwrap();
        assert_eq!(j1_c["need_second_assertion"], true);

        let ch2_c = URL_SAFE_NO_PAD
            .decode(j1_c["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut tap2_c = pkc_json(&pk_c.assert(&aqua_auth::AssertOpts::new(&ch2_c, TWO_RP_BASE)));
        tap2_c["action"] = serde_json::json!("org.matrix.device_view");
        tap2_c["device_id"] = serde_json::json!("DEV_B");
        tap2_c["session_id"] = serde_json::json!(sid_c);
        let r2_c = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap2_c)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r2_c.status(),
            StatusCode::BAD_REQUEST,
            "swapping device_id between Tap 1 and Tap 2 must be rejected 400"
        );

        // (d) Tap 2 replay rejection after Done on org.matrix.profile.
        let start_d: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sid_d = start_d["session_id"].as_str().unwrap().to_string();
        let ch_d = URL_SAFE_NO_PAD
            .decode(start_d["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_d = aqua_auth::SoftPasskey::new_seeded(213, UNIFIED_RP);
        let mut tap1_d = pkc_json(&pk_d.assert(&aqua_auth::AssertOpts::new(&ch_d, TWO_RP_BASE)));
        tap1_d["action"] = serde_json::json!("org.matrix.profile");
        tap1_d["session_id"] = serde_json::json!(sid_d);
        let j1_d: serde_json::Value = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap1_d)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(j1_d["need_second_assertion"], true);

        let ch2_d = URL_SAFE_NO_PAD
            .decode(j1_d["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut tap2_d = pkc_json(&pk_d.assert(&aqua_auth::AssertOpts::new(&ch2_d, TWO_RP_BASE)));
        tap2_d["action"] = serde_json::json!("org.matrix.profile");
        tap2_d["session_id"] = serde_json::json!(sid_d);
        let ok_d = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap2_d)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_d.status(), StatusCode::OK);

        let replay_d = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&tap2_d)
            .send()
            .await
            .unwrap();
        assert_eq!(
            replay_d.status(),
            StatusCode::BAD_REQUEST,
            "Tap 2 replay after Done must be rejected 400"
        );
    }

    #[tokio::test]
    async fn account_passkey_unknown_credential_401_and_detected_mxid_only_when_scoped() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let base = serve_account_passkey(two_rp_state(redis.clone())).await;
        let client = reqwest::Client::new();

        // siwx_user cookie for a DID with 0 stored credentials -> allowCredentials empty -> NO detected_mxid!
        let unscoped_did = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
        let user_tok = redis.create_user_session(unscoped_did).await.unwrap();
        for legacy in [false, true] {
            let start: serde_json::Value = client
                .post(format!("{base}/account/passkey/start"))
                .header(header::COOKIE, format!("siwx_user={user_tok}"))
                .json(&serde_json::json!({ "action": "org.matrix.profile", "legacy": legacy }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(start["publicKey"]["allowCredentials"]
                .as_array()
                .unwrap()
                .is_empty());
            assert!(
                start.get("detected_mxid").is_none(),
                "detected_mxid must be omitted when allowCredentials is empty (legacy={legacy})"
            );
        }

        // Legacy RP assertion with an unregistered credential -> 401 unknown_credential.
        let start_leg: serde_json::Value = client
            .post(format!("{base}/account/passkey/start"))
            .json(&serde_json::json!({ "action": "org.matrix.profile", "legacy": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch = URL_SAFE_NO_PAD
            .decode(start_leg["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_unknown = aqua_auth::SoftPasskey::new_seeded(214, LEGACY_RP);
        let mut body = pkc_json(&pk_unknown.assert(&aqua_auth::AssertOpts::new(&ch, TWO_RP_BASE)));
        body["action"] = serde_json::json!("org.matrix.profile");
        body["session_id"] = start_leg["session_id"].clone();
        let resp = client
            .post(format!("{base}/account/passkey/finish"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let err: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(err["error"], "unknown_credential");
        assert_eq!(
            err["credential_id"],
            URL_SAFE_NO_PAD.encode(&pk_unknown.credential_id)
        );
        redis.revoke_own_sessions(unscoped_did).await.ok();
    }

    #[tokio::test]
    async fn account_passkey_legacy_and_single_rp_enforce_guest_and_deactivated_gates() {
        use std::collections::HashSet;

        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let pk_active = aqua_auth::SoftPasskey::new_seeded(215, LEGACY_RP);
        let pk_deact = aqua_auth::SoftPasskey::new_seeded(216, LEGACY_RP);
        let pk_guest = aqua_auth::SoftPasskey::new_seeded(217, LEGACY_RP);

        let c_active = seed_legacy_passkey(&redis, &pk_active).await;
        let c_deact = seed_legacy_passkey(&redis, &pk_deact).await;
        let c_guest = seed_legacy_passkey(&redis, &pk_guest).await;

        let lp_active = siwx_oidc::mxid::localpart_for(&pk_active.did());
        let lp_deact = siwx_oidc::mxid::localpart_for(&pk_deact.did());
        let lp_guest = siwx_oidc::mxid::localpart_for(&pk_guest.did());

        let (synapse, handle) = account::gate_test_helpers::spawn_gate_homeserver(
            HashSet::from([lp_active, lp_deact.clone(), lp_guest.clone()]),
            HashSet::from([lp_deact]),
        )
        .await;
        let synapse = Arc::new(synapse);

        let guest_key = siwx_oidc::db::guest_invites::guest_account_key(&lp_guest);
        redis.sadd_raw_for_test(&guest_key, "x").await;

        let two_rp_base = serve_account_passkey(two_rp_state_with_synapse(
            redis.clone(),
            Some(synapse.clone()),
        ))
        .await;
        let single_rp_base =
            serve_account_passkey(single_rp_state_with_synapse(redis.clone(), Some(synapse))).await;
        let client = reqwest::Client::new();

        async fn finish_legacy(
            client: &reqwest::Client,
            base: &str,
            pk: &aqua_auth::SoftPasskey,
            action: &str,
            legacy_flag: bool,
        ) -> reqwest::Response {
            let start: serde_json::Value = client
                .post(format!("{base}/account/passkey/start"))
                .json(&serde_json::json!({ "action": action, "legacy": legacy_flag }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let ch = URL_SAFE_NO_PAD
                .decode(start["publicKey"]["challenge"].as_str().unwrap())
                .unwrap();
            let mut body = pkc_json(&pk.assert(&aqua_auth::AssertOpts::new(&ch, TWO_RP_BASE)));
            body["action"] = serde_json::json!(action);
            body["session_id"] = start["session_id"].clone();
            client
                .post(format!("{base}/account/passkey/finish"))
                .json(&body)
                .send()
                .await
                .unwrap()
        }

        for (label, base, legacy_flag) in [
            ("two-RP legacy arm", two_rp_base.as_str(), true),
            ("single-RP arm", single_rp_base.as_str(), false),
        ] {
            let r_guest =
                finish_legacy(&client, base, &pk_guest, "org.matrix.profile", legacy_flag).await;
            assert_eq!(r_guest.status(), StatusCode::FORBIDDEN, "{label} guest");

            let r_deact =
                finish_legacy(&client, base, &pk_deact, "org.matrix.profile", legacy_flag).await;
            assert_eq!(
                r_deact.status(),
                StatusCode::UNAUTHORIZED,
                "{label} deactivated"
            );

            let r_react = finish_legacy(
                &client,
                base,
                &pk_deact,
                "io.inblock.account_reactivate",
                legacy_flag,
            )
            .await;
            assert_eq!(
                r_react.status(),
                StatusCode::OK,
                "{label} reactivate exempt"
            );

            let r_ok =
                finish_legacy(&client, base, &pk_active, "org.matrix.profile", legacy_flag).await;
            assert_eq!(r_ok.status(), StatusCode::OK, "{label} active");
        }

        redis.del_raw(&guest_key).await.ok();
        for (pk, c) in [
            (&pk_active, &c_active),
            (&pk_deact, &c_deact),
            (&pk_guest, &c_guest),
        ] {
            redis
                .del_raw(&format!("webauthn:credential/{c}"))
                .await
                .ok();
            redis.index_remove_passkey(&pk.did(), c).await.ok();
            redis.revoke_own_sessions(&pk.did()).await.ok();
        }
        handle.abort();
    }
}

#[cfg(test)]
mod device_passkey_two_rp_tests {
    //! Two-RP `/device/passkey/{start,finish}` tests (M2, REQ-SD-003, Grok D1).
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use openidconnect::RedirectUrl;

    const TWO_RP_BASE: &str = "https://dev.siwx.inblock.io";
    const UNIFIED_RP: &str = "inblock.io";
    const LEGACY_RP: &str = "dev.siwx.inblock.io";

    fn two_rp_state(redis: RedisClient) -> AppState {
        let base = url::Url::parse(TWO_RP_BASE).unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, Some(UNIFIED_RP), Some(TWO_RP_BASE), Some(LEGACY_RP))
                .expect("build two-RP dispatch");
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                mas_shared_secret: Some("mas-secret".into()),
                rp_id: Some(UNIFIED_RP.to_string()),
                rp_origin: Some(TWO_RP_BASE.to_string()),
                legacy_rp_id: Some(LEGACY_RP.to_string()),
                matrix_server_name: Some("matrix.inblock.io".to_string()),
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: None,
        }
    }

    async fn serve_device_passkey(state: AppState) -> String {
        let app = Router::new()
            .route("/device/passkey/start", post(device_passkey_start_handler))
            .route(
                "/device/passkey/finish",
                post(device_passkey_finish_handler),
            )
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    async fn issue_code(redis: &RedisClient, cfg: &config::Config) -> String {
        let client_id = format!("dev-2rp-{}", uuid::Uuid::new_v4().simple());
        redis
            .set_client(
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
        device_auth::device_authorization(
            cfg,
            redis,
            device_auth::DeviceAuthRequest {
                client_id,
                scope: None,
                login_hint: None,
            },
        )
        .await
        .unwrap()
        .user_code
    }

    fn pkc_json(a: &aqua_auth::AssertionJson) -> serde_json::Value {
        serde_json::json!({
            "id": a.id,
            "rawId": a.raw_id,
            "type": "public-key",
            "response": {
                "authenticatorData": a.response.authenticator_data,
                "clientDataJSON": a.response.client_data_json,
                "signature": a.response.signature,
                "userHandle": a.response.user_handle,
            }
        })
    }

    #[tokio::test]
    async fn device_passkey_two_rp_one_tap_with_hint_and_two_tap_without_hint() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let state = two_rp_state(redis.clone());
        let cfg = state.config.clone();
        let base = serve_device_passkey(state).await;
        let client = reqwest::Client::new();

        // 1-tap with aqua_did_hint cookie
        let code1 = issue_code(&redis, &cfg).await;
        let start1: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code1 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(start1["publicKey"]["rpId"], UNIFIED_RP);
        assert_eq!(start1["linked_passkey_login"], true);
        assert_eq!(
            start1["session_id"].as_str(),
            Some(format!("device_passkey_{code1}").as_str())
        );
        let ch1 = URL_SAFE_NO_PAD
            .decode(start1["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk1 = aqua_auth::SoftPasskey::new_seeded(301, UNIFIED_RP);
        let mut body1 = pkc_json(&pk1.assert(&aqua_auth::AssertOpts::new(&ch1, TWO_RP_BASE)));
        body1["user_code"] = serde_json::json!(code1);
        body1["session_id"] = start1["session_id"].clone();

        let fin1 = client
            .post(format!("{base}/device/passkey/finish"))
            .header(header::COOKIE, format!("aqua_did_hint={}", pk1.did()))
            .json(&body1)
            .send()
            .await
            .unwrap();
        assert_eq!(fin1.status(), StatusCode::OK);
        let cookies1: Vec<String> = fin1
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(cookies1.iter().any(|c| c.starts_with("aqua_did_hint=")));
        let json1: serde_json::Value = fin1.json().await.unwrap();
        assert_eq!(json1["status"], "approved");

        // 2-tap without hint: tap 1 returns NeedSecondAssertion with ZERO approval + ZERO cookies
        let code2 = issue_code(&redis, &cfg).await;
        let start2: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code2 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch2 = URL_SAFE_NO_PAD
            .decode(start2["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk2 = aqua_auth::SoftPasskey::new_seeded(302, UNIFIED_RP);
        let mut tap1 = pkc_json(&pk2.assert(&aqua_auth::AssertOpts::new(&ch2, TWO_RP_BASE)));
        tap1["user_code"] = serde_json::json!(code2);
        tap1["session_id"] = start2["session_id"].clone();

        let resp_tap1 = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&tap1)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_tap1.status(), StatusCode::OK);
        let tap1_cookies: Vec<String> = resp_tap1
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(
            tap1_cookies.is_empty(),
            "NeedSecondAssertion must set zero cookies"
        );
        let tap1_json: serde_json::Value = resp_tap1.json().await.unwrap();
        assert_eq!(tap1_json["ok"], false);
        assert_eq!(tap1_json["need_second_assertion"], true);
        let (_, entry_after_tap1) = redis
            .get_device_code_by_user_code(&code2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            entry_after_tap1.status,
            DeviceCodeStatus::Pending,
            "tap 1 NeedSecondAssertion must not approve the device"
        );

        // Tap 2 with same user_code + session_id completes approval & sets aqua_did_hint
        let ch2_2 = URL_SAFE_NO_PAD
            .decode(
                tap1_json["options"]["publicKey"]["challenge"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let mut tap2 = pkc_json(&pk2.assert(&aqua_auth::AssertOpts::new(&ch2_2, TWO_RP_BASE)));
        tap2["user_code"] = serde_json::json!(code2);
        tap2["session_id"] = start2["session_id"].clone();

        let resp_tap2 = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&tap2)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_tap2.status(), StatusCode::OK);
        let tap2_cookies: Vec<String> = resp_tap2
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(tap2_cookies.iter().any(|c| c.starts_with("aqua_did_hint=")));
        let tap2_json: serde_json::Value = resp_tap2.json().await.unwrap();
        assert_eq!(tap2_json["status"], "approved");
        let (_, entry_after_tap2) = redis
            .get_device_code_by_user_code(&code2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry_after_tap2.status, DeviceCodeStatus::Approved);
        assert_eq!(entry_after_tap2.did.as_deref(), Some(pk2.did().as_str()));
    }

    #[tokio::test]
    async fn device_passkey_legacy_fallback_and_guest_refusal() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let state = two_rp_state(redis.clone());
        let cfg = state.config.clone();
        let base = serve_device_passkey(state).await;
        let client = reqwest::Client::new();

        // Seed legacy passkey
        let pk_legacy = aqua_auth::SoftPasskey::new_seeded(303, LEGACY_RP);
        let cred_b64 = URL_SAFE_NO_PAD.encode(&pk_legacy.credential_id);
        let spki = pk_legacy.spki_der();
        let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/passkey_webauthn_rs_0_6_0_dev.json"
        ))
        .unwrap();
        fixture["cred"]["cred_id"] = serde_json::json!(cred_b64);
        fixture["cred"]["cred"]["key"]["EC_EC2"]["x"] =
            serde_json::json!(URL_SAFE_NO_PAD.encode(&spki[27..59]));
        fixture["cred"]["cred"]["key"]["EC_EC2"]["y"] =
            serde_json::json!(URL_SAFE_NO_PAD.encode(&spki[59..91]));
        redis
            .set_raw(
                &format!("webauthn:credential/{cred_b64}"),
                &fixture.to_string(),
            )
            .await
            .unwrap();

        let code = issue_code(&redis, &cfg).await;
        let start: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code, "legacy": true, "all": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(start["publicKey"]["rpId"], LEGACY_RP);
        assert!(start.get("detected_mxid").is_none());

        let ch = URL_SAFE_NO_PAD
            .decode(start["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut body = pkc_json(&pk_legacy.assert(&aqua_auth::AssertOpts::new(&ch, TWO_RP_BASE)));
        body["user_code"] = serde_json::json!(code);
        let fin = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(fin.status(), StatusCode::OK);
        let cookies: Vec<String> = fin
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(!cookies.iter().any(|c| c.starts_with("aqua_did_hint=")));
        let fin_json: serde_json::Value = fin.json().await.unwrap();
        assert_eq!(fin_json["status"], "approved");

        // Guest DID refused on unified device approval
        let pk_guest = aqua_auth::SoftPasskey::new_seeded(304, UNIFIED_RP);
        let lp_guest = siwx_oidc::mxid::localpart_for(&pk_guest.did());
        let guest_key = siwx_oidc::db::guest_invites::guest_account_key(&lp_guest);
        redis.sadd_raw_for_test(&guest_key, "x").await;
        let code_g = issue_code(&redis, &cfg).await;
        let start_g: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code_g }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch_g = URL_SAFE_NO_PAD
            .decode(start_g["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut body_g =
            pkc_json(&pk_guest.assert(&aqua_auth::AssertOpts::new(&ch_g, TWO_RP_BASE)));
        body_g["user_code"] = serde_json::json!(code_g);
        let fin_g = client
            .post(format!("{base}/device/passkey/finish"))
            .header(header::COOKIE, format!("aqua_did_hint={}", pk_guest.did()))
            .json(&body_g)
            .send()
            .await
            .unwrap();
        assert_eq!(fin_g.status(), StatusCode::FORBIDDEN);

        redis.del_raw(&guest_key).await.ok();
        redis
            .del_raw(&format!("webauthn:credential/{cred_b64}"))
            .await
            .ok();
    }

    #[tokio::test]
    async fn device_passkey_unknown_credential_tap2_replay_and_detected_mxid_only_when_scoped() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let state = two_rp_state(redis.clone());
        let cfg = state.config.clone();
        let base = serve_device_passkey(state).await;
        let client = reqwest::Client::new();

        // 1. siwx_user cookie with 0 stored credentials -> allowCredentials empty -> NO detected_mxid!
        let unscoped_did = "did:pkh:eip155:1:0x2222222222222222222222222222222222222222";
        let user_tok = redis.create_user_session(unscoped_did).await.unwrap();
        let code_scope = issue_code(&redis, &cfg).await;
        for legacy in [false, true] {
            let start: serde_json::Value = client
                .post(format!("{base}/device/passkey/start"))
                .header(header::COOKIE, format!("siwx_user={user_tok}"))
                .json(&serde_json::json!({ "user_code": code_scope, "legacy": legacy }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(start["publicKey"]["allowCredentials"]
                .as_array()
                .unwrap()
                .is_empty());
            assert!(
                start.get("detected_mxid").is_none(),
                "device start detected_mxid must be omitted when allowCredentials is empty"
            );
        }

        // 2. Legacy RP assertion with unregistered credential -> 401 unknown_credential.
        let code_unk = issue_code(&redis, &cfg).await;
        let start_unk: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code_unk, "legacy": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch_unk = URL_SAFE_NO_PAD
            .decode(start_unk["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_unk = aqua_auth::SoftPasskey::new_seeded(305, LEGACY_RP);
        let mut body_unk =
            pkc_json(&pk_unk.assert(&aqua_auth::AssertOpts::new(&ch_unk, TWO_RP_BASE)));
        body_unk["user_code"] = serde_json::json!(code_unk);
        body_unk["session_id"] = start_unk["session_id"].clone();
        let resp_unk = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&body_unk)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_unk.status(), StatusCode::UNAUTHORIZED);
        let err_unk: serde_json::Value = resp_unk.json().await.unwrap();
        assert_eq!(err_unk["error"], "unknown_credential");
        assert_eq!(
            err_unk["credential_id"],
            URL_SAFE_NO_PAD.encode(&pk_unk.credential_id)
        );

        // 3. Tap 2 replay after approval is rejected 400.
        let code_rep = issue_code(&redis, &cfg).await;
        let start_rep: serde_json::Value = client
            .post(format!("{base}/device/passkey/start"))
            .json(&serde_json::json!({ "user_code": code_rep }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch1 = URL_SAFE_NO_PAD
            .decode(start_rep["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let pk_rep = aqua_auth::SoftPasskey::new_seeded(306, UNIFIED_RP);
        let mut tap1 = pkc_json(&pk_rep.assert(&aqua_auth::AssertOpts::new(&ch1, TWO_RP_BASE)));
        tap1["user_code"] = serde_json::json!(code_rep);
        tap1["session_id"] = start_rep["session_id"].clone();
        let j1: serde_json::Value = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&tap1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(j1["need_second_assertion"], true);

        let ch2 = URL_SAFE_NO_PAD
            .decode(j1["options"]["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let mut tap2 = pkc_json(&pk_rep.assert(&aqua_auth::AssertOpts::new(&ch2, TWO_RP_BASE)));
        tap2["user_code"] = serde_json::json!(code_rep);
        tap2["session_id"] = start_rep["session_id"].clone();
        let ok_rep = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&tap2)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_rep.status(), StatusCode::OK);

        let replay = client
            .post(format!("{base}/device/passkey/finish"))
            .json(&tap2)
            .send()
            .await
            .unwrap();
        assert_eq!(
            replay.status(),
            StatusCode::BAD_REQUEST,
            "device Tap 2 replay after approval must be rejected 400"
        );

        redis.revoke_own_sessions(unscoped_did).await.ok();
    }
}

#[cfg(test)]
mod link_guest_cookie_isolation_tests {
    //! Defensive check 2c: `/sign_in` MUST NOT mint or emit `Set-Cookie: siwx_user=...`
    //! on a plain-link guest sign-in, so a guest login can never overwrite a member's
    //! passkey-picker cookie. Ordinary Path B sign-in serves as the positive control.
    use super::*;
    use chrono::{Duration, Utc};
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use headers::HeaderMapExt;
    use openidconnect::core::CoreClientAuthMethod;
    use openidconnect::RedirectUrl;
    use siwx_oidc::db::{AuthorizationRequest, ClientClass, SessionEntry, SESSION_COOKIE_NAME};

    const REDIRECT: &str = "https://meet.example.org/callback";
    const DOMAIN: &str = "meet.example.org";
    const SERVER_NAME: &str = "matrix.example.org";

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

    fn build_state(redis: RedisClient, synapse: SynapseClient) -> AppState {
        let base = url::Url::parse("https://siwx.example.org").unwrap();
        let (wa_config, rp_dispatch) =
            wa::build_rp_dispatch(&base, None, None, None).expect("build rp dispatch");
        AppState {
            signing_key: Arc::new(EcdsaSigningKey::generate()),
            retired_verification_keys: Arc::new(Vec::new()),
            config: config::Config {
                base_url: base,
                supported_did_methods: vec!["key".into()],
                matrix_server_name: Some(SERVER_NAME.into()),
                mas_shared_secret: Some("mas-secret".into()),
                ens_api_url: None,
                eth_provider: None,
                ..config::Config::default()
            },
            redis_client: redis,
            webauthn: Arc::new(wa_config.webauthn),
            rp_dispatch: Arc::new(rp_dispatch),
            synapse_client: Some(Arc::new(synapse)),
        }
    }

    async fn run_sign_in(
        state: AppState,
        statement: &str,
        incoming_member_cookie: Option<&str>,
    ) -> (HeaderMap, String, String) {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let client_id = format!("cookie-iso-{nonce}");
        let mut client = ClientEntry::new(
            "secret",
            SiwxClientMetadata::new(
                vec![RedirectUrl::new(REDIRECT.into()).unwrap()],
                LogoutClientMetadata::default(),
            )
            .set_token_endpoint_auth_method(Some(CoreClientAuthMethod::None)),
            None,
        );
        client.class = ClientClass::Matrix;
        state
            .redis_client
            .set_client(client_id.clone(), client)
            .await
            .unwrap();
        let session_id = format!("cookie-iso-sess-{nonce}");
        state
            .redis_client
            .set_session(
                session_id.clone(),
                SessionEntry {
                    siwe_nonce: nonce.clone(),
                    secret: "s".into(),
                    signin_count: 0,
                    verified_did: None,
                    request: Some(AuthorizationRequest {
                        client_id,
                        redirect_uri: REDIRECT.into(),
                        state: "s".into(),
                        response_mode: None,
                        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                        scope: Some("openid".into()),
                        nonce: None,
                        resource: None,
                    }),
                    guest_id: None,
                },
            )
            .await
            .unwrap();

        let key = ed_key();
        let did = ed_did(&key);
        let exp = (Utc::now() + Duration::minutes(15)).to_rfc3339();
        let msg = format!(
            "{DOMAIN} wants you to sign in with your Ed25519 key:\n\
             {}\n\
             \n\
             {statement}\n\
             \n\
             URI: {REDIRECT}\n\
             Version: 1\n\
             Nonce: {nonce}\n\
             Issued At: 2026-12-11T21:00:00.000Z\n\
             Expiration Time: {exp}\n\
             Resources:\n\
             - {REDIRECT}",
            did.strip_prefix("did:key:").unwrap(),
        );
        let sig = hex::encode(key.sign(msg.as_bytes()).to_bytes());
        let siwx = urlencoding::encode(
            &serde_json::to_string(&oidc::SiwxCookie {
                did: did.clone(),
                message: msg,
                signature: sig,
            })
            .unwrap(),
        )
        .into_owned();

        let mut cookie_str = format!("{SESSION_COOKIE_NAME}={session_id}; siwx={siwx}");
        if let Some(member_tok) = incoming_member_cookie {
            cookie_str.push_str(&format!("; {USER_SESSION_COOKIE}={member_tok}"));
        }
        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::COOKIE, cookie_str.parse().unwrap());
        let typed = req_headers.typed_get::<headers::Cookie>().unwrap();

        let (resp_headers, redirect) =
            sign_in(State(state), Some(TypedHeader(typed)), RawQuery(None))
                .await
                .expect("sign_in HTTP handler must succeed");
        let location = redirect
            .into_response()
            .headers()
            .get(header::LOCATION)
            .expect("redirect must have Location header")
            .to_str()
            .unwrap()
            .to_string();
        (resp_headers, location, did)
    }

    #[tokio::test]
    async fn link_guest_sign_in_does_not_set_or_overwrite_siwx_user_cookie() {
        let Some(redis) = siwx_oidc::test_support::redis().await else {
            return;
        };
        let (_mock, synapse, server) =
            crate::oidc::link_guest_tests::spawn_mock_synapse(&redis).await;
        let state = build_state(redis.clone(), synapse);

        // Pre-existing member `siwx_user` cookie on the same browser.
        let member_did = "did:key:z6MkExistingMemberCookieOwner";
        let member_token = redis.create_user_session(member_did).await.unwrap();

        let (guest_headers, guest_location, guest_did) = run_sign_in(
            state.clone(),
            &format!("You are signing in to {DOMAIN} as a guest."),
            Some(&member_token),
        )
        .await;
        assert!(
            !guest_headers.get_all(header::SET_COOKIE).iter().any(|v| v
                .to_str()
                .unwrap_or("")
                .starts_with(&format!("{USER_SESSION_COOKIE}="))),
            "link-guest sign-in MUST NOT emit Set-Cookie: siwx_user=...: {guest_headers:?}"
        );
        assert_eq!(
            redis
                .lookup_user_session(&member_token)
                .await
                .unwrap()
                .as_deref(),
            Some(member_did),
            "existing member siwx_user session in Redis must stay intact"
        );
        // Inspect the issued authorization code and verify CodeEntry.did equals the guest DID,
        // NOT the incoming `siwx_user` member DID.
        let guest_redirect_url = url::Url::parse(&guest_location).unwrap();
        let guest_code = guest_redirect_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("link-guest redirect must carry an authorization code");
        let guest_code_entry = redis
            .try_consume_code(guest_code)
            .await
            .unwrap()
            .expect("link-guest code must be stored in Redis");
        assert_eq!(
            guest_code_entry.did, guest_did,
            "issued code must belong to the guest DID"
        );
        assert_ne!(
            guest_code_entry.did, member_did,
            "issued code must never adopt the incoming siwx_user member DID"
        );

        // Positive control: ordinary non-guest Path B sign-in DOES set `siwx_user=...`.
        let (ordinary_headers, ordinary_location, ordinary_did) =
            run_sign_in(state, &format!("You are signing in to {DOMAIN}."), None).await;
        assert!(
            ordinary_headers
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap_or("").starts_with(&format!("{USER_SESSION_COOKIE}="))),
            "ordinary Path B sign-in must still emit Set-Cookie: siwx_user=...: {ordinary_headers:?}"
        );
        let ordinary_code = url::Url::parse(&ordinary_location)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("ordinary redirect must carry an authorization code");
        let ordinary_entry = redis
            .try_consume_code(ordinary_code)
            .await
            .unwrap()
            .expect("ordinary code must be stored in Redis");
        assert_eq!(ordinary_entry.did, ordinary_did);

        server.abort();
    }
}

#[cfg(test)]
mod default_log_filter_tests {
    use super::DEFAULT_LOG_FILTER;
    use tracing::{enabled, Level};
    use tracing_subscriber::EnvFilter;

    #[test]
    fn the_audit_events_are_logged_without_rust_log() {
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(DEFAULT_LOG_FILTER))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert!(enabled!(target: "guest_audit", Level::INFO));
            assert!(!enabled!(target: "guest_audit", Level::DEBUG));
            assert!(!enabled!(target: "another_crate", Level::INFO));
        });
    }
}
