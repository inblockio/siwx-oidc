# Architecture

How siwx-oidc is put together: the layers, how to extend them, the sign-in flows, the DID
methods, the frontend, what lives in Redis, and where the project came from. The per-file code
map and the rules that protect all of this are in [AGENTS.md](../AGENTS.md). Matrix-specific
wiring (Synapse, tokens, devices, account management) is in
[matrix-integration.md](matrix-integration.md); identifiers and the published DID are in
[identity-model.md](identity-model.md).

## Crates

| Crate | Where | What |
|---|---|---|
| `siwx-oidc` | `src/` | The Axum server (binary `siwx-oidc`), the operator tools `migrate-credentials` and `remint-did-assertions` (the server binary under a second name), and a small library crate `siwx_oidc` (Redis layer, pure MXID and alias derivation, credential store) that integration tests link against. |
| `siwx-oidc-auth` | `siwx-oidc-auth/` | Headless client, library and CLI: key-based sign-in, refresh, device flow, DID verification. See [agents.md](agents.md). |
| `aqua-auth` | external, [inblockio/aqua-auth](https://github.com/inblockio/aqua-auth) | DID parsing and CAIP-122 signature verification, WebAuthn assertion verification, the optional credential store. Pinned by git tag (`v0.7.0` at the time of writing) in both `Cargo.toml` files. |

## Three layers

```
Layer 1: aqua-auth          DID parsing + CAIP-122 proof verification (DIDMethod, CipherSuite)
Layer 2: src/<ceremony>.rs  server-side ceremonies that end in a verified DID
                            (webauthn.rs for passkeys, device_auth.rs for RFC 8628 approval)
Layer 3: src/oidc.rs        OIDC: authorize, sign_in, token, userinfo, discovery, JWKS
```

**The boundary:** aqua-auth verifies CAIP-122 proofs and nothing else. Any other way of
proving control of a key (WebAuthn today; SSH or PGP later) is a server-layer module that
produces a verified DID and stores it in the Redis session. `DIDMethod` is not extended for
non-CAIP-122 proofs.

**Why the ceremony lives in the server.** A cryptographic check is necessary but not
sufficient. NIST SP 800-63B makes authenticator verification the verifier's responsibility;
the W3C WebAuthn assertion procedure (Level 2, §7.2) is mostly checks against session and
origin state (challenge binding, origin, RP ID hash, flags, sign counter), with only the
signature step being cryptography; and webauthn-rs exposes the ceremony as one safe API for
that reason. All of that state is in the server, so that is where the ceremony runs.
Registration uses webauthn-rs; assertions are verified with aqua-auth's
`verify_webauthn_assertion` against the stored challenge.

**One issuance point.** Authorization codes are created only in `sign_in`. Tokens are minted by
`POST /token` (all grants), by `POST /_matrix/client/v3/refresh` (the Matrix client-server
refresh, in `compat.rs`) and, for siwx-oidc's own calls to Synapse, by
`POST /oauth2/admin_token`. A ceremony endpoint never issues a code; it stores `verified_did`
in the session and redirects to `/sign_in`, which enforces the configured DID methods and
`did:pkh` namespaces for every path.

## Extending the layers

aqua-auth has two traits:

- **`DIDMethod`**: the only trait the server sees. One implementation per DID method
  (`PkhMethod`, `KeyMethod`, `PeerMethod`). It parses the DID, supplies the fields of the
  CAIP-122 message and the OIDC `sub` (`canonical_subject`, the full DID), and verifies the
  signature.
- **`CipherSuite`**: internal to `did:pkh`, one per namespace (`Eip155Suite`, `Ed25519Suite`,
  `P256Suite`). The server never imports it.

The registries are plain functions, `all_did_methods()` and `all_cipher_suites()`, with no
`inventory`-style auto-registration (it is not WASM-safe). At startup the server asserts that
every configured method and namespace is registered, and panics otherwise.

| To add | Where | Guide |
|---|---|---|
| A DID method | one file plus one registry line in aqua-auth, then a tag bump here | [skills/add-did-method.md](../skills/add-did-method.md) |
| A `did:pkh` namespace | one file plus one registry line in aqua-auth, then a tag bump here | [skills/add-cipher-suite.md](../skills/add-cipher-suite.md) |
| An auth ceremony | a server module in `src/`, routes, and the verified-DID path of `sign_in` | [skills/add-auth-ceremony.md](../skills/add-auth-ceremony.md) |

New methods and namespaces are opt-in: operators enable them in
[configuration](configuration.md).

## Sign-in flows

**CAIP-122 (wallet, or any key the browser can sign with):**

1. `GET /authorize` validates the client, the redirect URI (exact match against the
   registration, query included), `response_type=code` (the only one accepted) and the `S256`
   PKCE challenge. It creates a session (`session/{sha256(id)}`, 300 s) that binds the validated
   request (client, redirect URI, state, response mode, challenge), sets the `session` cookie,
   and redirects to the login page with a nonce and the request's values, each percent-encoded
   so the page reads back the exact redirect URI its CAIP-122 message must bind.
2. The page builds a CAIP-122 message (for Ethereum, an EIP-4361 message) containing the
   nonce, has the wallet sign it, and sets the `siwx` cookie to `{did, message, signature}`.
3. `GET /sign_in` checks the DID method and namespace against configuration, verifies the
   signature through `find_did_method(did).verify(…)`, checks the nonce and that the bound
   redirect URI is in the message's `Resources:`, then issues a single-use code for the request
   bound to the session. `/sign_in` reads no authorization parameter from its query while the
   session lives (the page appends them to its link; they never decide the code). When the
   session has expired (it and its cookie live 300 s), it reads `client_id`, `redirect_uri`,
   `state` and `response_mode` there only to send the user back: an `access_denied` redirect
   when the client is registered and the redirect URI is one of its registered ones, else a
   400 page saying the sign-in timed out (`oidc::expired_sign_in`). The passkey ceremonies
   answer a missing `session` cookie with a 400 `{"error":"login_session_expired"}`, on which
   the page goes to `/sign_in`.
4. `POST /token` exchanges the code, with its PKCE `S256` verifier, for an ES256 ID token, an
   access token and a refresh token. PKCE is mandatory: `/authorize` refuses a request without a
   `code_challenge`, and `/token` refuses a code without one.

**Server-verified ceremony (passkey):**

1. `GET /authorize` as above.
2. `/webauthn/authenticate/start` and `/finish` run the WebAuthn ceremony. On success the
   server derives `did:key:zDn…` from the passkey's P-256 key (or takes the linked wallet DID,
   see [passkeys.md](passkeys.md)) and stores it as `verified_did` in the session.
3. `GET /sign_in` reads `verified_did` from the session (trusted, server-side) and issues the
   code for the bound request.
4. `POST /token` as above.

**Headless agent:** the same CAIP-122 flow, driven by `siwx-oidc-auth` with a local Ed25519 or
P-256 key (`did:key`), no browser. See [agents.md](agents.md).

**Device authorization (RFC 8628, used for Element X QR login):**

1. `POST /device_authorization` returns `device_code`, a `user_code` such as `WDJ-BMJ`, and the
   verification URI `/device`. An optional `login_hint` (`mxid:@localpart:server_name`) names the
   one account that may approve the code.
2. The device polls `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
3. The user opens `/device?user_code=…` and approves with a wallet signature or a passkey.
4. The next poll returns tokens and provisions the Synapse device.

The device-code grant is available only when siwx-oidc runs with a Synapse (`mas_shared_secret`
set). Details: [matrix-integration.md](matrix-integration.md).

## DID methods

| Method | Key types | Implemented in | Enabled by default |
|---|---|---|---|
| `did:pkh` | namespaces `eip155` (Ethereum, EIP-191), `ed25519`, `p256` | aqua-auth `pkh` (suites in `pkh` and `key`) | yes, all three namespaces |
| `did:key` | Ed25519 (`z6Mk…`), P-256 (`zDn…`) | aqua-auth `key` | yes |
| `did:peer` | numalgo 0, and numalgo 2 (first `V` key) | aqua-auth `peer` | no, opt-in |
| `did:web` | none | not implemented; would need an async resolver | no |

Passkeys produce `did:key:zDn…`, so `"key"` must stay in `supported_did_methods` for passkey
login. None of these is presented here as a finished standard: `did:key` is a W3C Credentials
Community Group draft, CAIP-122 has Review status at the Chain Agnostic Standards Alliance, and
the `ed25519`/`p256` `did:pkh` namespaces are aqua-auth extensions, not CAIP-standard
namespaces. EIP-4361 (Sign-In with Ethereum) is Final.

## Frontend

`js/ui/src/App.svelte` is the login page (Svelte 4, webpack 5, built into `static/build`).
Passkey sign-in is the default, highlighted method; the wallet is offered below it.

- **Wallet:** `@wagmi/core` with the `injected()` connector, i.e. whatever EIP-1193 wallet the
  browser exposes (MetaMask, Brave, Coinbase extension). The SIWE message is built with
  `viem/siwe` (`createSiweMessage`). There is no WalletConnect/Reown and no project id.
  The wallet step is `js/ui/src/wallet.ts`, and Ethereum mainnet (chain id 1) is its one
  network. The page asks the wallet for the `eth_accounts` permission, one `personal_sign`
  and, for a wallet on another network, a switch to mainnet (declining it does not stop the
  sign-in). It sends no transaction, reads no balance, signs no typed data and adds no
  network; `js/ui/test/wallet.test.mjs` fails on any other request. The wording of the
  wallet's own connect dialog ("see your accounts and balances, suggest transactions") is the
  wallet's text for the `eth_accounts` permission; a page cannot narrow it.
- **Passkey:** the browser WebAuthn API against `/webauthn/authenticate/*`, with a "register a
  new passkey" path. No cookie carries the result; the verified DID stays in Redis.
- **Linking:** after a wallet sign-in the page offers to link a passkey to the wallet DID
  (`/link/webauthn/*`), so later passkey logins resolve to the wallet's account.

Wallet availability is detected locally (is a provider injected?); the server does not predict
which methods a user has. The `/device` approval page and the `/account` page are rendered by
the server (`device_auth.rs`, `account.rs`) with their own inline scripts.

## Redis keyspace

All state lives in one Redis (`redis_url`). Prefixes are defined in `src/db/mod.rs`,
`src/db/grant.rs`, `src/webauthn.rs` and `src/account.rs`.

A credential a client holds (a token, an authorization code, a device or user code, a login
session id, a ceremony id, a server-issued nonce, a client secret, a registration access token)
appears in a key or value only as its lowercase hex SHA-256 (`db::tokens::digest`). Each
digest-keyed prefix differs from the raw-keyed one an earlier build used, which the server still
reads, and uses once, for the entry's remaining lifetime: a client presenting a stored digest as
its credential reads a raw-keyed prefix nothing writes. A client entry keeps its key and stores
its two credentials under member names an earlier build did not use, for the same reason. The
`siwx_user` and `acct_session` cookies are digest-keyed the same way, and indexed per DID so
`logout/all`, deactivation and erasure end them all. The account session's CSRF token is kept in
its value: it authorizes nothing without the cookie. Passkey credential ids are keys too:
they are public identifiers the server hands out in `allowCredentials`, not credentials.

| Key | TTL | Holds |
|---|---|---|
| `session/{sha256(id)}` | 300 s | `SessionEntry`: the CAIP-122 nonce, `verified_did`, sign-in count, and the authorization request `/authorize` bound to it (client, redirect URI, state, response mode, PKCE challenge, scope, OIDC nonce) |
| `session/{sha256(id)}/signed_in` | 300 s | one-shot flag against double sign-in |
| `code/{sha256(code)}` | 300 s | `CodeEntry` (DID, client, PKCE challenge, device id, localpart, requested scope); read and deleted in one atomic step on exchange |
| `sessions/{id}` (+ `/signed_in`), `codes/{code}` (+ `/consumed`) | 300 s | legacy: written by builds before digest keys and read until they expire. A legacy session moves to its digest key on its first write (a wallet sign-in writes none, so a session the previous build started keeps its raw key, spent, until it expires); a legacy signed-in flag still counts; a legacy code is consumed like a new one, unless a `/consumed` marker (left by older builds, which kept exchanged codes) exists. A legacy session holds the scope and the OIDC nonce beside its request; they are read into it |
| `clients/{client_id}` | none (static), 30 d from last use (dynamic) | `ClientEntry`: metadata, the digests of the client secret and the registration access token (`secret_digest`, `access_token_digest`), and the client's class and scope policy (`class`, `allowed_scopes`, `always_granted_scopes`; an entry without them is a `matrix` client); `default_clients` are written, digested and with no expiry, at every start. An entry an earlier build wrote (`secret`, `access_token` in the clear) authenticates as it is and is replaced by its digest-only form, keeping its expiry, on its first read |
| `clients:static` | none | SET of the static client ids, written by the start-up sync (`sync_static_clients`): a start records each id of `default_clients` before it writes the entry (with no TTL), and deletes each recorded id the map no longer names. The same step reads the stored entry first and, when a generic-class client is removed or changes class or allowed scopes, sets `epoch:client/{client_id}` (`client_policy::grant_end`). The ids are not credentials |
| `grant/{sha256(handle)}` | 90 d after the last rotation, never past `absolute_exp`; a grant with no refresh token lives as long as its access token | the grant (`src/db/grant.rs`): kind, owner, client, device id, scope, `auth_time`, `auth_ms` (the authentication in milliseconds, compared with the epochs) and, when a cap applies, `absolute_exp` (all Redis `TIME`), generation, digests of the current and previous refresh token, whether the successor is used, and the sealed successor pair while it is unused. No token is stored |
| `at/{sha256(access token)}` | the token's lifetime: 300 s, admin 30–900 s, never past the grant's `absolute_exp` | grant id, generation, kind, `iat`, `exp` |
| `idx:grants:user/{username}`, `idx:grants:user_device/{username}/{device_id}` | the longest grant TTL written | SETs of grant ids, for atomic revocation |
| `idx:grants:sid/{sid}` | the grant's TTL, extended with it | the grant id whose `sid` this is, for RP-initiated logout; deleted with the grant |
| `outbox:backchannel_logout` | none (entries leave on delivery or after the last attempt) | sorted set of back-channel logout entries `{client_id, sub, sid, grant, attempt}` (no credential), scored by the Unix millisecond each is due; queued by `drop_grant` for every deleted `oidc` grant (not for one discarded because its tokens were never answered), claimed under a lease by the worker in `src/backchannel.rs` |
| `token/{token}`, `idx:user_device/{username}/{device_id}` | access 300 s, refresh 90 d | legacy: tokens written before the grant record (`TokenMetadata`, classified by `db::legacy_token_kind`). Legacy access tokens stay readable until they expire; a legacy refresh token is lifted into a grant when it is first presented, which deletes its entry and index member; revocation still sweeps both keys. Nothing new is written there |
| `legacy_rt/{sha256(legacy refresh token)}` | 90 d from the lift | the grant id a legacy refresh token was lifted into, so a replay of it is judged like the grant's previous token |
| `epoch:global`, `epoch:client/{client_id}`, `epoch:user/{username}` | none | not-before epochs (I9), Unix milliseconds from Redis `TIME`, only moving later: every grant whose `auth_ms` is at or before the largest that applies is refused. `logout/all`, deactivation and erasure set the user epoch; the start-up sync sets a client epoch for a generic-class static client whose configuration ended its grants (`clients:static`); an operator sets the global epoch and any other |
| `tombstone:device/{username}/{device_id}` | 900 s | holds the sign-out time (ms); refuses the issue and refresh of grants of that device authenticated at or before it, and a refused refresh deletes the grant (and the lift of a legacy refresh token of that device); a later sign-in on the same device id is untouched |
| `tombstone:user/{username}` | 900 s | legacy: planted by builds before the user epoch; still read by the rotation and lift scripts for one release, never written |
| `deleted:device/{localpart lowercased}/{device_id}` | `deleted_device_marker_ttl_secs` (365 d) | only with `SIWXOIDC_REFUSE_DELETED_DEVICE_IDS`: the delete time (ms) of a device siwx-oidc deleted; a Matrix-class sign-in that proposes the id is refused (`invalid_scope`), never recreated. Read with `EXISTS` only |
| `device_reaper:lease` | `device_reaper_interval_secs` | only with `SIWXOIDC_DEVICE_REAPER_ENABLED`: the instance that set it (`NX`) runs this interval's reaper pass |
| `caip122/{category}/{sha256(nonce)}` | 300 s | server-issued nonce for device approval (bound to the user code's digest) and account re-auth (bound to the action); read and deleted on use |
| `device_code/{sha256(device code)}` (+ `/redeemed`) | 1800 s | `DeviceCodeEntry` (RFC 8628, with the user code's digest) and its single-redemption claim |
| `user_code/{sha256(user code)}` | 1800 s | the device code's digest; the user code is hashed exactly as presented |
| `device_passkey_offer/{sha256(user code)}` | 1800 s (60 s for a "none" answer) | `GET /device/verify` for a code that names an account (`login_hint`): `offered`, `no_passkey` or `no_account`, so repeating the request for a settled code asks neither the homeserver nor the credential store again. A separate key, never a field of the device code entry, so it cannot race an approval |
| `caip122_nonce/{category}/{nonce}` (+ `/consumed`), `device_codes/{device_code}` (+ `/redeemed`), `user_codes/{user_code}` | 300 s / 1800 s | legacy: read until they expire. A legacy device code is found by either code and updated and deleted in place; its claim is digest-keyed, and a legacy claim still counts |
| `acct_session/{sha256(cookie)}` | 600 s | `/account` session (`acct_session` cookie, `Path=/account`): `{did, csrf, exp}` |
| `siwx_user/{sha256(cookie)}` | 30 d | DID behind the opaque `siwx_user` cookie (passkey-picker scoping) |
| `idx:own_sessions/{sha256(canonical DID)}` | the longest session it names | sorted set of the DID's `siwx_user/…` and `acct_session/…` keys, scored by expiry (Unix ms, Redis `TIME`); written with the session in one script, pruned of expired members on each write, emptied with the sessions by `logout/all`, deactivation and erasure |
| `account_session/{token}`, `user:session/{token}` | 600 s / 30 d | legacy own sessions: read until they expire, ended by the account page's sign-out, and found by a prefix scan when the user's sessions are revoked |
| `guest:invite/{id}` | the invite's lifetime + `guest_session_max_secs` + 300 s | HASH of one guest invitation: host (`username`) and DID, room id, label, kind, state, `max_guests`, `used`, `session_secs`, `secret_hash` (SHA-256 of the `gi_` secret, never the secret), `created_at`, `expires_at` (Redis `TIME`) |
| `guest:by_host/{host}`, `guest:by_room/{host}/{sha256(room_id)}` | as the longest invite | SETs of invite ids, for the host's list, the quotas and `meetings/end` |
| `meeting:delete:job/{sha256(room_id)}`, `meeting:delete:due`, `meeting:delete:by_caller/{username}`, `meeting:delete:lease/{sha}`, `meeting:delete:rate/{username}`, `meeting:delete:rate-all`, `meeting:delete:stuck/{job id}` | an unfinished job: none; a finished one: 7 days; the counts and the mark of a warning: 1 hour | Erasing a meeting room: the job, when the worker looks next, whose it is, the lease, the hourly limits, that a stuck job was warned about |
| `guest:quota/host_invites_hour/{host}/{hour}` | 3600 s | links a host made in one Redis `TIME` hour |
| `guest:acct/{localpart}`, `guest:control` | none | read by the host API only: a guest record (S3 writes it; a missing `promoted_at` bars the account from hosting) and the kill switch (`disabled` refuses every host call) |
| `webauthn:ceremony/{sha256(ceremony id)}` | 120 s | registration or authentication ceremony state, read and deleted in one step; the ceremony id is the `session` cookie, the `session_id` the account re-auth start returns, or `device_passkey_{user_code}` |
| `webauthn:link_ceremony/{sha256(session id)}` | 120 s | link ceremony state |
| `webauthn:challenge/{id}`, `webauthn:link_challenge/{id}` | 120 s | legacy ceremony state, read until it expires |
| `webauthn:credential/{cred_id_b64}` | none | stored passkey (serialized `webauthn_rs::Passkey`) |
| `webauthn:link/{cred_id_b64}` | none | `{primary_did, label}`: the passkey signs in as this DID |
| `webauthn:by_did/{did}` | none | SET of credential ids for a DID (advisory index) |
| `webauthn:no_passkey/{sha256(did)}` | 600 s | the device approval page's scan marker: `scanning` (30 s) while one request runs the credential scan for the DID, claimed by an atomic `SET NX EX` before the scan so concurrent requests do not each scan; `1` (600 s) once a scan found no passkey, and while it lives that page skips the scan. Read only by `credential_store::did_has_credential_bounded`, after the `by_did` index, so a passkey registered or linked later is still seen |
| `aqua:webauthn:cred:{cred_id_b64}`, `aqua:webauthn:did:{did}` | none | aqua-auth credential store, only when `AQUA_WEBAUTHN_REDIS_URL` is set (may be another Redis) |

Passkeys and links have no TTL but are only as durable as Redis persistence; a flushed Redis
loses them. Troubleshooting commands: [troubleshooting.md](troubleshooting.md).

## Logging

`tracing` with an `EnvFilter` (default `siwx_oidc=info,tower_http=info,guest_audit=info,warn`, overridden by
`RUST_LOG`) and a human-readable or JSON formatter. Every request and response is logged with
method, path (never the query), status and latency. Credentials appear in logs only as
fingerprints. Level rules: [AGENTS.md](../AGENTS.md#logging-conventions);
settings: [configuration.md](configuration.md#logging).

## Lineage

siwx-oidc began as a fork of [siwe-oidc](https://github.com/spruceid/siwe-oidc) by Spruce
Systems, Inc. and contributors, an Ethereum-only Sign-In with Ethereum OpenID Connect provider
(licensed "MIT OR Apache-2.0", used here under Apache-2.0; `NOTICE` keeps the upstream
notices). Upstream has had no commits since July 2024. siwx-oidc generalised it from Ethereum
addresses to DIDs, added passkeys, RFC 8628 and the Matrix integration, and removed the
Cloudflare Workers target. `wrangler_example.toml` and the `example/demo` relying party were
upstream leftovers that nothing used, and have been removed.

**Breaking changes relative to siwe-oidc:**

1. The `sub` claim is the full DID: `eip155:1:0xAddr` became `did:pkh:eip155:1:0xAddr`.
2. The wallet cookie is `siwx` (was `siwe`), with payload `{did, message, signature}`.
3. `CodeEntry.address` became `CodeEntry.did` (a string). Flush Redis when upgrading.
4. Configuration adds `supported_did_methods` and `supported_pkh_namespaces`.

The configuration prefix and file name still accept the upstream spellings (`SIWEOIDC_`,
`siwe-oidc.toml`); see [configuration.md](configuration.md#names-and-precedence).

**Redis flushes in this project's own history:** two schema changes required or recommended a
flush. The move to refresh tokens changed standalone-mode token storage from `CodeEntry` to
`TokenMetadata` (the old `CodeEntry` path is still read as a fallback), and the Matrix
compliance work made `did` and `name` required fields of `TokenMetadata`. There are no tagged
releases, so a deployment that tracks `main` across such a change should flush Redis, or
accept that existing sessions end.
