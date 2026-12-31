//! Resource indicators (RFC 8707) and JWT access tokens (RFC 9068) on the
//! wire, through the whole wallet code flow: a dynamically registered client
//! asks `/authorize` for the configured resource `mcpe2e`, signs in, exchanges
//! the code, and holds a JWT for that resource that verifies against `/jwk`;
//! the token endpoint refuses the code for another resource; a refresh yields
//! a new JWT for the same resource; and an ordinary request still gets an
//! opaque token. The resource is `SIWXOIDC_RESOURCES__MCPE2E` in `e2e/env.sh`
//! and the CI job.
//!
//! Targets the MOCK stack brought up by `e2e/up.sh`. Run single-threaded with
//! the stack up:
//!   bash e2e/up.sh
//!   cargo test --test e2e_resource_binding -- --ignored --test-threads=1 --nocapture

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use k256::ecdsa::{RecoveryId, Signature, SigningKey};
use p256::ecdsa::signature::Verifier;
use rand::rngs::OsRng;
use reqwest::{redirect::Policy, Client, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashMap;

/// The resource `e2e/env.sh` configures, byte for byte.
const RESOURCE: &str = "http://mcp.test/mcp";

fn oidc() -> String {
    std::env::var("SIWEOIDC_HOST").unwrap_or_else(|_| "http://localhost:8080".to_string())
}

struct Wallet {
    key: SigningKey,
    address: String,
    did: String,
}

fn eip55_checksum(addr: &[u8; 20]) -> String {
    let hex = hex::encode(addr);
    let hash = Keccak256::digest(hex.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in hex.chars().enumerate() {
        let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0xf;
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn new_wallet() -> Wallet {
    let key = SigningKey::random(&mut OsRng);
    let point = key.verifying_key().to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    let address = eip55_checksum(&addr);
    let did = format!("did:pkh:eip155:1:{address}");
    Wallet { key, address, did }
}

fn eip191_sign(key: &SigningKey, message: &str) -> String {
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", message.len(), message);
    let digest = Keccak256::digest(prefixed.as_bytes());
    let (sig, rid): (Signature, RecoveryId) = key.sign_prehash_recoverable(&digest).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + rid.to_byte());
    format!("0x{}", hex::encode(bytes))
}

fn pkce_pair() -> (String, String) {
    use rand::Rng;
    let verifier: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(64)
        .map(char::from)
        .collect();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn no_redirect_client() -> Client {
    Client::builder().redirect(Policy::none()).build().unwrap()
}

fn parse_query(url: &str) -> HashMap<String, String> {
    let full = if url.starts_with("http") {
        url.to_string()
    } else {
        format!("http://dummy{url}")
    };
    reqwest::Url::parse(&full)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

struct RegisteredClient {
    client_id: String,
    redirect_uri: String,
}

/// A public client that may refresh, as an MCP client registers.
async fn register_client(c: &Client, base: &str) -> RegisteredClient {
    let redirect_uri = format!("{base}/callback");
    let reg: Value = c
        .post(format!("{base}/register"))
        .json(&json!({
            "redirect_uris": [&redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    RegisteredClient {
        client_id: reg["client_id"].as_str().unwrap().to_string(),
        redirect_uri,
    }
}

fn header_value(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get(name)
        .unwrap_or_else(|| panic!("{name} header"))
        .to_str()
        .unwrap()
        .to_string()
}

/// `/authorize` for `rc`, with or without a resource. On a 303 to the login
/// page, returns the session cookie, the nonce and the domain; on a 303 back
/// to the client, the query it carries.
enum Authorized {
    LoginPage {
        session_cookie: String,
        nonce: String,
        domain: String,
    },
    BackToClient(HashMap<String, String>),
}

async fn authorize(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    challenge: &str,
    scope: &str,
    resource: Option<&str>,
) -> Authorized {
    authorize_with(nrc, base, rc, challenge, scope, resource, "").await
}

/// [`authorize`] with more query parameters (`&name=value`).
async fn authorize_with(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    challenge: &str,
    scope: &str,
    resource: Option<&str>,
    extra: &str,
) -> Authorized {
    let mut url = format!(
        "{base}/authorize?client_id={}&redirect_uri={}&scope={}&response_type=code&state=rs&code_challenge={}&code_challenge_method=S256",
        urlencoding::encode(&rc.client_id),
        urlencoding::encode(&rc.redirect_uri),
        urlencoding::encode(scope),
        urlencoding::encode(challenge),
    );
    if let Some(resource) = resource {
        url.push_str(&format!("&resource={}", urlencoding::encode(resource)));
    }
    url.push_str(extra);
    let resp = nrc.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "authorize 303");
    let location = header_value(&resp, "location");
    if location.starts_with(&rc.redirect_uri) {
        return Authorized::BackToClient(parse_query(&location));
    }
    let session_cookie = header_value(&resp, "set-cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let q = parse_query(&location);
    Authorized::LoginPage {
        session_cookie,
        nonce: q["nonce"].clone(),
        domain: q["domain"].clone(),
    }
}

fn login_message(w: &Wallet, base: &str, domain: &str, nonce: &str, resource: &str) -> String {
    let now = chrono::Utc::now();
    let issued_at = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    format!(
        "{domain} wants you to sign in with your Ethereum account:\n\
         {addr}\n\n\
         You are signing-in to {domain}.\n\n\
         URI: {base}\n\
         Version: 1\n\
         Chain ID: 1\n\
         Nonce: {nonce}\n\
         Issued At: {issued_at}\n\
         Resources:\n\
         - {resource}",
        addr = w.address,
    )
}

/// Sign in with the wallet and return the code.
async fn sign_in(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    w: &Wallet,
    session_cookie: &str,
    nonce: &str,
    domain: &str,
) -> String {
    let message = login_message(w, base, domain, nonce, &rc.redirect_uri);
    let signature = eip191_sign(&w.key, &message);
    let siwx =
        serde_json::to_string(&json!({ "did": w.did, "message": message, "signature": signature }))
            .unwrap();
    let resp = nrc
        .get(format!("{base}/sign_in"))
        .header(
            "cookie",
            format!("{session_cookie}; siwx={}", urlencoding::encode(&siwx)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "sign_in 303");
    parse_query(&header_value(&resp, "location"))
        .get("code")
        .expect("sign_in carries the code")
        .clone()
}

async fn code_flow(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    w: &Wallet,
    scope: &str,
    resource: Option<&str>,
) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let Authorized::LoginPage {
        session_cookie,
        nonce,
        domain,
    } = authorize(nrc, base, rc, &challenge, scope, resource).await
    else {
        panic!("authorize must show the login page");
    };
    let code = sign_in(nrc, base, rc, w, &session_cookie, &nonce, &domain).await;
    (code, verifier)
}

async fn exchange(
    c: &Client,
    base: &str,
    rc: &RegisteredClient,
    code: &str,
    verifier: &str,
    resource: Option<&str>,
) -> (StatusCode, Value) {
    let mut form = vec![
        ("code", code.to_string()),
        ("client_id", rc.client_id.clone()),
        ("grant_type", "authorization_code".to_string()),
        ("code_verifier", verifier.to_string()),
    ];
    if let Some(resource) = resource {
        form.push(("resource", resource.to_string()));
    }
    let resp = c
        .post(format!("{base}/token"))
        .form(&form)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    (status, resp.json().await.unwrap())
}

async fn refresh(c: &Client, base: &str, rc: &RegisteredClient, rt: &str) -> Value {
    let resp = c
        .post(format!("{base}/token"))
        .form(&[
            ("refresh_token", rt),
            ("client_id", rc.client_id.as_str()),
            ("grant_type", "refresh_token"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "refresh");
    resp.json().await.unwrap()
}

fn segment(token: &str, i: usize) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(i).expect("a compact JWS"))
            .unwrap(),
    )
    .unwrap()
}

/// The published key with the token's `kid`.
async fn published_key(c: &Client, base: &str, kid: &str) -> p256::ecdsa::VerifyingKey {
    let jwks: Value = c
        .get(format!("{base}/jwk"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid)
        .unwrap_or_else(|| panic!("no published key has kid {kid}"));
    let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
    let y = URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap();
    let point = p256::EncodedPoint::from_affine_coordinates(
        x.as_slice().into(),
        y.as_slice().into(),
        false,
    );
    p256::ecdsa::VerifyingKey::from_encoded_point(&point).unwrap()
}

/// The token is an RFC 9068 JWT that verifies against `/jwk`; its claims.
async fn verified_claims(c: &Client, base: &str, token: &str) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "a compact JWS, not an opaque token: {token}"
    );
    let header = segment(token, 0);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "at+jwt");
    let key = published_key(c, base, header["kid"].as_str().unwrap()).await;
    let raw = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert_eq!(raw.len(), 64, "raw r||s");
    let signature = p256::ecdsa::Signature::from_slice(&raw).unwrap();
    key.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("the token verifies against the published key");
    segment(token, 1)
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn a_request_for_the_resource_gets_a_jwt_for_it_and_refreshes_into_another() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    let w = new_wallet();
    let rc = register_client(&c, &base).await;

    // Discovery lists the resource's scopes.
    let discovery: Value = c
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes = discovery["scopes_supported"].as_array().unwrap();
    assert!(scopes.iter().any(|s| s == "aqua:read"), "{scopes:?}");

    // No openid needed; openid and a foreign scope asked for are dropped.
    let (code, verifier) = code_flow(
        &nrc,
        &base,
        &rc,
        &w,
        "openid aqua:write aqua:read offline_access",
        Some(RESOURCE),
    )
    .await;
    let (status, body) = exchange(&c, &base, &rc, &code, &verifier, Some(RESOURCE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.get("id_token").is_none(),
        "no ID token for a resource: {body}"
    );
    // RFC 6749 section 5.1: the token type is case-insensitive (this server writes `bearer`).
    assert!(
        body["token_type"]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case("bearer"),
        "{body}"
    );
    assert_eq!(body["scope"], "aqua:read aqua:write offline_access");
    assert_eq!(body["expires_in"], 300);
    let claims = verified_claims(&c, &base, body["access_token"].as_str().unwrap()).await;
    let issuer = discovery["issuer"].as_str().unwrap();
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["sub"], w.did, "the DID, exact case");
    assert_eq!(claims["aud"], RESOURCE);
    assert_eq!(claims["client_id"], rc.client_id);
    assert_eq!(claims["scope"], "aqua:read aqua:write offline_access");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        300
    );

    // The JWT is no bearer credential of this provider's: userinfo refuses it.
    let userinfo = c
        .get(format!("{base}/userinfo"))
        .bearer_auth(body["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);

    // A refresh: a new JWT for the same resource, a rotated refresh token.
    let refreshed = refresh(&c, &base, &rc, body["refresh_token"].as_str().unwrap()).await;
    let again = verified_claims(&c, &base, refreshed["access_token"].as_str().unwrap()).await;
    assert_eq!(again["aud"], RESOURCE);
    assert_eq!(again["sub"], w.did);
    assert_eq!(again["scope"], "aqua:read aqua:write offline_access");
    assert_ne!(again["jti"], claims["jti"]);
    assert_ne!(refreshed["refresh_token"], body["refresh_token"]);
    assert!(refreshed.get("id_token").is_none());
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn a_code_for_the_resource_is_refused_for_another_and_an_unknown_resource_is_invalid_target()
{
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    let w = new_wallet();
    let rc = register_client(&c, &base).await;

    // /authorize: an unconfigured resource goes back to the client.
    let (_, challenge) = pkce_pair();
    let Authorized::BackToClient(q) = authorize(
        &nrc,
        &base,
        &rc,
        &challenge,
        "aqua:read",
        Some("http://other.test/mcp"),
    )
    .await
    else {
        panic!("an unknown resource never reaches the login page");
    };
    assert_eq!(q["error"], "invalid_target");
    assert_eq!(q["state"], "rs");
    // /authorize: none of the resource's scopes asked for.
    let Authorized::BackToClient(q) =
        authorize(&nrc, &base, &rc, &challenge, "openid", Some(RESOURCE)).await
    else {
        panic!("nothing to issue a token for");
    };
    assert_eq!(q["error"], "invalid_scope");

    // /token: the code's resource or none, never another.
    let (code, verifier) = code_flow(&nrc, &base, &rc, &w, "aqua:read", Some(RESOURCE)).await;
    let (status, body) = exchange(
        &c,
        &base,
        &rc,
        &code,
        &verifier,
        Some("http://other.test/mcp"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_target");

    // An ordinary request: an opaque token and an ID token, as before, and a
    // resource named at /token for it is refused.
    let (code, verifier) = code_flow(&nrc, &base, &rc, &w, "openid", None).await;
    let (status, body) = exchange(&c, &base, &rc, &code, &verifier, Some(RESOURCE)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_target");
    let (code, verifier) = code_flow(&nrc, &base, &rc, &w, "openid", None).await;
    let (status, body) = exchange(&c, &base, &rc, &code, &verifier, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["id_token"].is_string());
    assert!(
        body["access_token"].as_str().unwrap().starts_with("mat_"),
        "opaque: {}",
        body["access_token"]
    );
}

// -- A receiver with named apps, existing accounts only, and a sentence ---------

/// `SIWXOIDC_RESOURCES__DIRE2E` and `SIWXOIDC_DEFAULT_CLIENTS__DIRE2E` in `e2e/env.sh`.
const DIR_RESOURCE: &str = "http://directory.test/io.inblock/directory";
const DIR_APP_ID: &str = "dire2e";
const DIR_APP_NAME: &str = "Aqua Directory E2E";
const DIR_APP_SECRET: &str = "not-a-secret-e2e-fixture";
const DIR_APP_REDIRECT: &str = "http://localhost:0/callback";
const DIR_SENTENCE: &str =
    "Aqua Directory E2E may search the directory for you and learns which Element account is yours.";
const DIR_SCOPE: &str = "directory:search offline_access";

fn dir_app() -> RegisteredClient {
    RegisteredClient {
        client_id: DIR_APP_ID.to_string(),
        redirect_uri: DIR_APP_REDIRECT.to_string(),
    }
}

fn mock() -> String {
    std::env::var("SYNAPSE_MOCK").unwrap_or_else(|_| {
        let port = std::env::var("SYNAPSE_MOCK_PORT").unwrap_or_else(|_| "8090".to_string());
        format!("http://localhost:{port}")
    })
}

/// The mock homeserver's state, once its call log has been still for a moment (a
/// sign-in may publish profile fields after it has answered).
async fn mock_state(c: &Client) -> Value {
    let mut last: Option<Value> = None;
    for _ in 0..20 {
        let state: Value = c
            .get(format!("{}/__state", mock()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if last.as_ref().is_some_and(|l| l["calls"] == state["calls"]) {
            return state;
        }
        last = Some(state);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("the mock homeserver's call log never came to rest");
}

/// The calls since `before` that could write at the homeserver.
fn writes_since(before: &Value, after: &Value) -> Vec<String> {
    after["calls"]
        .as_array()
        .unwrap()
        .iter()
        .skip(before["calls"].as_array().unwrap().len())
        .map(|call| call.as_str().unwrap().to_string())
        .filter(|call| {
            let (method, path) = call.split_once(' ').unwrap();
            method != "GET" && path != "/_matrix/client/v3/keys/query"
        })
        .collect()
}

fn has_account(state: &Value, did: &str) -> bool {
    let names = [
        siwx_oidc::mxid::localpart_for(did),
        siwx_oidc::mxid::legacy_localpart(did),
    ];
    state["existing_users"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| names.iter().any(|n| u == n.as_str()))
}

/// A login session, as `/authorize` left it.
struct Session {
    cookie: String,
    nonce: String,
    domain: String,
    verifier: String,
}

async fn open_session(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    scope: &str,
    resource: Option<&str>,
    extra: &str,
) -> Session {
    let (verifier, challenge) = pkce_pair();
    match authorize_with(nrc, base, rc, &challenge, scope, resource, extra).await {
        Authorized::LoginPage {
            session_cookie,
            nonce,
            domain,
        } => Session {
            cookie: session_cookie,
            nonce,
            domain,
            verifier,
        },
        Authorized::BackToClient(q) => panic!("authorize went back to the app: {q:?}"),
    }
}

async fn dir_session(nrc: &Client, base: &str, extra: &str) -> Session {
    open_session(nrc, base, &dir_app(), DIR_SCOPE, Some(DIR_RESOURCE), extra).await
}

/// `GET /sign_in/request`, as the page calls it.
async fn sign_in_request(nrc: &Client, base: &str, s: &Session) -> reqwest::Response {
    nrc.get(format!("{base}/sign_in/request"))
        .header("cookie", &s.cookie)
        .send()
        .await
        .unwrap()
}

/// The `siwx_told=...` pair the answer set, if it set one.
fn told_set_cookie(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|v| v.starts_with("siwx_told="))
}

async fn told(nrc: &Client, base: &str, s: &Session) -> String {
    let resp = sign_in_request(nrc, base, s).await;
    assert_eq!(resp.status(), StatusCode::OK, "sign_in/request");
    let cookie = told_set_cookie(&resp).expect("a siwx_told cookie");
    cookie.split(';').next().unwrap().to_string()
}

/// `/sign_in` with the wallet's signature; where it sends the browser.
async fn sign_in_location(
    nrc: &Client,
    base: &str,
    rc: &RegisteredClient,
    w: &Wallet,
    s: &Session,
    told: Option<&str>,
) -> String {
    let message = login_message(w, base, &s.domain, &s.nonce, &rc.redirect_uri);
    let signature = eip191_sign(&w.key, &message);
    let siwx =
        serde_json::to_string(&json!({ "did": w.did, "message": message, "signature": signature }))
            .unwrap();
    let mut cookie = format!("{}; siwx={}", s.cookie, urlencoding::encode(&siwx));
    if let Some(told) = told {
        cookie.push_str(&format!("; {told}"));
    }
    let resp = nrc
        .get(format!("{base}/sign_in"))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    if status != StatusCode::SEE_OTHER {
        panic!("sign_in answered {status}: {}", resp.text().await.unwrap());
    }
    header_value(&resp, "location")
}

/// An ordinary sign-in with a public client, which makes the chat account.
async fn make_account(nrc: &Client, c: &Client, base: &str, w: &Wallet) {
    let before = mock_state(c).await;
    let rc = register_client(c, base).await;
    let (code, verifier) = code_flow(nrc, base, &rc, w, "openid", None).await;
    let (status, body) = exchange(c, base, &rc, &code, &verifier, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = mock_state(c).await;
    assert!(
        has_account(&after, &w.did),
        "the ordinary sign-in made the account"
    );
    // Proof that the "no writing call" checks below can see a write at all.
    assert!(!writes_since(&before, &after).is_empty());
}

/// A token request of the fixed app, with or without its secret.
async fn dir_token(
    c: &Client,
    base: &str,
    secret: bool,
    form: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut req = c.post(format!("{base}/token")).form(form);
    if secret {
        req = req.basic_auth(DIR_APP_ID, Some(DIR_APP_SECRET));
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// Sign in to the directory with a key that has an account; the token response.
async fn dir_tokens(nrc: &Client, c: &Client, base: &str, w: &Wallet) -> Value {
    let s = dir_session(nrc, base, "").await;
    let cookie = told(nrc, base, &s).await;
    let location = sign_in_location(nrc, base, &dir_app(), w, &s, Some(&cookie)).await;
    let code = parse_query(&location)
        .get("code")
        .unwrap_or_else(|| panic!("no code: {location}"))
        .clone();
    let (status, body) = dir_token(
        c,
        base,
        true,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", DIR_APP_ID),
            ("redirect_uri", DIR_APP_REDIRECT),
            ("code_verifier", &s.verifier),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn matrix_account(did: &str) -> String {
    format!("@{}:matrix.test", siwx_oidc::mxid::localpart_for(did))
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn a_new_key_goes_back_to_the_app_with_no_account_and_nothing_is_made() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    for (extra, fragment) in [("&response_mode=fragment", true), ("", false)] {
        let w = new_wallet();
        let before = mock_state(&c).await;
        let s = dir_session(&nrc, &base, extra).await;
        let cookie = told(&nrc, &base, &s).await;
        let location = sign_in_location(&nrc, &base, &dir_app(), &w, &s, Some(&cookie)).await;
        assert!(location.starts_with(DIR_APP_REDIRECT), "{location}");
        let url = reqwest::Url::parse(&location).unwrap();
        let carried = if fragment {
            assert!(url.query().is_none(), "in the fragment: {location}");
            url.fragment()
        } else {
            assert!(url.fragment().is_none(), "in the query: {location}");
            url.query()
        };
        let q = parse_query(&format!("?{}", carried.expect("an answer")));
        assert_eq!(
            q.get("error").map(String::as_str),
            Some("no_account"),
            "{location}"
        );
        assert_eq!(q.get("state").map(String::as_str), Some("rs"), "{location}");
        assert!(!q.contains_key("code"), "{location}");
        let after = mock_state(&c).await;
        assert!(!has_account(&after, &w.did), "no account was made");
        assert_eq!(writes_since(&before, &after), Vec::<String>::new());
    }
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn a_key_with_an_account_gets_a_pass_that_names_it_and_so_does_the_renewal() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    let w = new_wallet();
    make_account(&nrc, &c, &base, &w).await;

    // The sign-in for the receiver writes nothing at the homeserver.
    let before = mock_state(&c).await;
    let body = dir_tokens(&nrc, &c, &base, &w).await;
    let after = mock_state(&c).await;
    assert_eq!(writes_since(&before, &after), Vec::<String>::new());

    let pass = body["access_token"].as_str().unwrap();
    let claims = verified_claims(&c, &base, pass).await;
    assert_eq!(claims["aud"], DIR_RESOURCE);
    assert_eq!(claims["sub"], w.did);
    assert_eq!(claims["client_id"], DIR_APP_ID);
    assert_eq!(claims["matrix_account"], matrix_account(&w.did), "{claims}");
    assert!(claims.get("mxid").is_none(), "{claims}");

    // The homeserver itself does not accept the pass.
    let secret = std::env::var("SIWEOIDC_MAS_SHARED_SECRET")
        .or_else(|_| std::env::var("SIWXOIDC_MAS_SHARED_SECRET"))
        .unwrap_or_else(|_| "testsecret".to_string());
    let resp = c
        .post(format!("{base}/oauth2/introspect"))
        .bearer_auth(secret)
        .form(&[("token", pass)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "introspect");
    let introspected: Value = resp.json().await.unwrap();
    assert_eq!(introspected["active"], false, "{introspected}");

    // Renewal: refused without the client's secret, and the ticket survives that.
    let rt = body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_string();
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", rt.as_str()),
        ("client_id", DIR_APP_ID),
    ];
    let (status, refused) = dir_token(&c, &base, false, &form).await;
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "{status} {refused}"
    );
    assert!(refused.get("access_token").is_none(), "{refused}");
    let (status, renewed) = dir_token(&c, &base, true, &form).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let again = verified_claims(&c, &base, renewed["access_token"].as_str().unwrap()).await;
    assert_eq!(again["aud"], DIR_RESOURCE);
    assert_eq!(again["matrix_account"], matrix_account(&w.did), "{again}");
    assert_ne!(again["jti"], claims["jti"]);
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn an_app_that_calls_itself_by_the_same_name_is_not_the_named_app() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    let redirect_uri = format!("{base}/callback");
    let reg: Value = c
        .post(format!("{base}/register"))
        .json(&json!({
            "client_name": DIR_APP_NAME,
            "redirect_uris": [&redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rc = RegisteredClient {
        client_id: reg["client_id"].as_str().unwrap().to_string(),
        redirect_uri,
    };
    let (_, challenge) = pkce_pair();
    match authorize(&nrc, &base, &rc, &challenge, DIR_SCOPE, Some(DIR_RESOURCE)).await {
        Authorized::BackToClient(q) => {
            assert_eq!(
                q.get("error").map(String::as_str),
                Some("unauthorized_client"),
                "{q:?}"
            );
            assert_eq!(q["state"], "rs");
        }
        Authorized::LoginPage { .. } => panic!("another app must not reach the login page"),
    }
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn without_the_told_cookie_there_is_no_code_and_the_session_stays() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();
    let w = new_wallet();
    make_account(&nrc, &c, &base, &w).await;

    let s = dir_session(&nrc, &base, "").await;
    let other = dir_session(&nrc, &base, "").await;
    let others_cookie = told(&nrc, &base, &other).await;
    // No cookie, then the cookie of another session.
    for cookie in [None, Some(others_cookie.as_str())] {
        let location = sign_in_location(&nrc, &base, &dir_app(), &w, &s, cookie).await;
        assert!(location.starts_with(DIR_APP_REDIRECT), "{location}");
        let q = parse_query(&location);
        assert_eq!(
            q.get("error").map(String::as_str),
            Some("temporarily_unavailable"),
            "{location}"
        );
        assert!(!q.contains_key("code"), "{location}");
    }
    // The same session, with its own cookie, finishes.
    let cookie = told(&nrc, &base, &s).await;
    let location = sign_in_location(&nrc, &base, &dir_app(), &w, &s, Some(&cookie)).await;
    assert!(parse_query(&location).contains_key("code"), "{location}");
}

#[tokio::test]
#[ignore = "requires live e2e stack (e2e/up.sh)"]
async fn sign_in_request_says_what_the_page_has_to_show() {
    let base = oidc();
    let nrc = no_redirect_client();
    let c = Client::new();

    let s = dir_session(&nrc, &base, "").await;
    let resp = sign_in_request(&nrc, &base, &s).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header_value(&resp, "cache-control"), "no-store");
    let cookie = told_set_cookie(&resp).expect("a siwx_told cookie");
    for attribute in ["Path=/sign_in", "HttpOnly", "SameSite=Strict"] {
        assert!(cookie.contains(attribute), "{attribute}: {cookie}");
    }
    assert_eq!(
        cookie.contains("Secure"),
        base.starts_with("https"),
        "{cookie}"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body,
        json!({ "app": DIR_APP_NAME, "receiver": { "sentence": DIR_SENTENCE, "account": "existing" } })
    );

    // An ordinary request of an app without a name: its return host, no receiver, no cookie.
    let rc = register_client(&c, &base).await;
    let s = open_session(&nrc, &base, &rc, "openid", None, "").await;
    let resp = sign_in_request(&nrc, &base, &s).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header_value(&resp, "cache-control"), "no-store");
    assert!(told_set_cookie(&resp).is_none());
    let body: Value = resp.json().await.unwrap();
    let host = reqwest::Url::parse(&base).unwrap();
    let host = host.host_str().unwrap();
    assert_eq!(body, json!({ "app": host, "receiver": null }));

    // Without a login session.
    let resp = nrc
        .get(format!("{base}/sign_in/request"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
