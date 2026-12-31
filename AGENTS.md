# AGENTS.md: rules for contributors to siwx-oidc

This file is the canonical rules file for human and AI contributors. Claude Code reads it
through `CLAUDE.md`; Cursor, Codex, Copilot and other agents read it directly. Background
lives in [`docs/`](docs/README.md); this file holds what you must know before changing code.

## What this is

siwx-oidc is an OpenID Connect provider where the account is a key. People sign in with a
passkey (`did:key`, P-256) or a wallet (CAIP-122 / Sign-In with Ethereum, `did:pkh`);
software agents sign in with their own Ed25519 or P-256 key through the headless
`siwx-oidc-auth` client. The OIDC `sub` is the user's DID. For Matrix it implements the
OAuth 2.0 authentication API and acts as the auth service in Synapse's
`matrix_authentication_service` integration, and it publishes a provider-signed DID↔MXID
binding in the profile field `io.inblock.did`.

**Status:** siwx-oidc is a pathfinder project for agent identity on Matrix, run by inblock.io
assets GmbH on a non-commercial basis. It is provided as is, without warranty (Apache-2.0
§§7–8). There is no support offering, no SLA, and no commitment to maintain it for third-party
deployments; the maintainers maintain it for their own use, and interfaces may change without
notice. There are no tagged releases yet; `main` is what runs.

## Code map

Workspace: the root package `siwx-oidc` (library crate `siwx_oidc` in `src/lib.rs`, binaries
`siwx-oidc`, `migrate-credentials` and `siwx-signer`; `remint-did-assertions` is `siwx-oidc` under a second name) plus `siwx-oidc-auth/`. Crypto comes from the external
crate [aqua-auth](https://github.com/inblockio/aqua-auth), pinned by tag in both manifests.
Modules marked **lib** are compiled into the library crate, so `tests/*.rs` can link them;
everything else exists only in the binary crate.

| `src/` | Role |
|---|---|
| `main.rs` | Binary entry point. Declares the binary-only modules and calls `axum_lib::main`, unless the process is called `remint-did-assertions` (or has it as first argument), which runs `remint::cli_main`. |
| `lib.rs` | Library crate root. `synapse_client` is deliberately not re-exported (see Invariants). |
| `axum_lib.rs` | Startup: loads config through `config::figment()`, validates it (DID methods and pkh namespaces against the aqua-auth registries, signing key, retired keys, WebAuthn), `store_default_clients` (digested, no expiry, prunes the clients the map no longer names), `AppState`, the router, handler glue, the `siwx_user` / `acct_session` cookies, the CORS layer. |
| `config.rs` | `Config`, its defaults, and `figment()`: the one place config names and precedence are defined. `Config::read_secret_files` reads `mas_shared_secret_file` and `redis_password_file` once at start. `Config` is deliberately not `Debug` (it holds secrets). Reference: [docs/configuration.md](docs/configuration.md). |
| `oidc.rs` | OIDC core: discovery, JWKS, `authorize`, `sign_in`, `token` (authorization-code, refresh-token and device-code grants; `authenticate_code_client` and `authenticate_refresh_client` authenticate the client for the first two, and `client_is_confidential` decides which clients must present a secret; `exchange_issuance` decides what a code exchange issues, by deployment mode and client class), `userinfo`, client registration, RP-initiated logout (`end_session`, `verify_id_token_hint`), retired-key parsing, ENS claims, `provision_synapse_account` (the account half of provisioning and the single DID-publication site) and `provision_synapse_device` (calls it, then adds the device half). |
| `introspect.rs` | `POST /oauth2/introspect` (RFC 7662) for Synapse, inactive for an `oidc` grant's token; opaque `mat_`/`mcr_` token generation. |
| `admin_token.rs` | `POST /oauth2/admin_token`: short-TTL token whose scope carries `urn:synapse:admin:*`. |
| `compat.rs` | `POST /oauth2/revoke` (RFC 7009) and the Matrix client-server endpoints siwx-oidc answers (login flows, logout, logout/all, refresh, device deletion); `TeardownPolicy`, and `CompatState` (`new`, `acts_on`) with which grants the Matrix routes act on. |
| `device_auth.rs` | RFC 8628 device authorization: `/device_authorization` (with the optional `login_hint`, `parse_login_hint`), the `/device` approval page (wallet and passkey), server-issued CAIP-122 nonces, and `check_expected_account`, which both approval routes run for a code that names its account. |
| `account.rs` | MSC4191 `/account` page and actions, MSC4312 cross-signing reset, and the two non-spec actions `io.inblock.account_erase` / `io.inblock.account_reactivate`. `SUPPORTED_ACTIONS` is the single source of truth for discovery and dispatch; `canonical_action` maps `session_*` aliases to `device_*` and the legacy `org.matrix.account_erase` / `org.matrix.account_reactivate` names to the new ones. The account session (`create_account_session`) lives in the `OwnSession::Account` layout; the page's sign-out is `POST /account/sign_out` (handler in `axum_lib.rs`). |
| `webauthn.rs` | Passkey ceremonies (register, authenticate, link), the new-identity and deactivation gates (`reject_if_new_identity`, `reject_if_deactivated`), picker scoping. |
| `synapse_client.rs` | Synapse client with two credentials: the MAS shared secret on `/_synapse/mas/*` (`provision_user`, `upsert_device`, `update_device_display_name`, `allow_cross_signing_reset`, `localpart_status`, `delete_device`, `deactivate_user`, `reactivate_user`) and a minted admin-scoped token (`admin_request`) on `/_synapse/admin/*` and the client-server API (`list_devices`, `get_device`, `has_cross_signing_keys`, `read_profile`, `publish_did_field`, `read_did_field`). |
| `did_assertion.rs` | `DID_PROFILE_FIELD`, `mint_did_assertion` (compact ES256 JWS), `did_profile_value`, `DidPublication`. |
| `resolve.rs` | `GET /resolve`, the public DID↔MXID lookup. |
| `backchannel.rs` | OpenID Connect Back-Channel Logout: `mint_logout_token`, the SSRF guard (`refused_class`, `UriGuard`), `deliver`, and the outbox `Worker` started by `axum_lib::main`. |
| `localpart.rs` | Grandfathering policy: `resolve_identity` (fallible) and `resolve_identity_or_legacy` (fail-safe to legacy). |
| `mxid.rs` (lib) | Pure localpart derivation: `localpart_for`, `legacy_localpart`, `canonicalize`. `sha2` only. |
| `redact.rs` (lib) | `fingerprint`, `redact_key`, `redact_url`: what a log line may say about a credential. `redact_url` rebuilds a URL from scheme, host, port and path, so a password in the user information, the `pass` query of a unix-socket URL or a fragment never survives. |
| `secret_file.rs` (lib) | Secrets read from mounted files: `read` (an absolute path to a regular file, so a named pipe cannot block start-up; one trailing line ending removed, and what is left must not be empty, start or end with whitespace, hold a control character or start with a BOM, because Synapse strips surrounding whitespace from the file it shares; every error names the setting and, for an absolute path, the path, and never content, and a path that is not absolute is not shown), `redis_url_with_password_file` (the one rule for every Redis password file: a URL that already carries a password and every unix-socket scheme are refused, because the client reads a unix-socket password only from `pass`), `url_with_password` (`Url::set_password` leaves `%` alone, so it encodes `%` first; without that the Redis client decodes `%41` to `A`), `url_carries_password`, `both_set`. |
| `signing/` (lib) | The provider's signing interface `ProviderSigner` and its backends (`signing_backend`): `EcdsaSigningKey` (ES256, key-derived `kid`, `fingerprint_of_public`, `verification_jwk`; `pem` and `ephemeral`) and `socket::SocketSigner` (`socket`); `sign_jwt` and `CaptureKey`, which sign an openidconnect token through an async backend. `protocol.rs` (the `siwx-signer` wire protocol), `shape.rs` (what the signer signs, per purpose), `server.rs` (the signer's socket service, `bind`). In the library so `siwx-signer` reuses the key type and the `kid` derivation. Guide: [docs/signer.md](docs/signer.md). |
| `alias.rs` (lib) | `alias_for(did)`: the generated `Firstname Surname` a new account is seeded with. |
| `credential_identity.rs` (lib) | Which identity a stored passkey authenticates: a `webauthn:link/*` entry overrides the derived `did:key`. |
| `credential_store.rs` (lib) | Optional aqua-auth credential store, dual-write and read-through, enabled by `AQUA_WEBAUTHN_REDIS_URL` (its password may come from the file `AQUA_WEBAUTHN_REDIS_PASSWORD_FILE`: `resolve_url`, under the rules of `redis_password_file`); `did_has_credential_bounded`, the scan-bounded passkey check of the device page. |
| `credential_migration.rs` (lib) | Additive backfill of passkey credentials into the aqua-auth store. |
| `resource.rs` (lib) | Resource indicators (RFC 8707): `Registry::parse` (the configured `resources`, validated at start: canonical URI, no reserved scope), `find`, `scopes` (for discovery) and `grant` (what a request bound to a resource is granted: the requested scopes the resource lists, then `offline_access` under the refresh rule). An entry may also name its `apps`, take `account: "existing"` and carry a `sentence` (`check_deployment` holds the start rules that need the rest of the configuration). Pure. |
| `access_token.rs` (lib) | RFC 9068 JWT access tokens for a resource: `mint` (header `alg`/`typ: at+jwt`/`kid`, claims `iss`, `sub`, `aud`, `client_id`, `scope`, `iat`, `exp`, `jti` in that order, signed through `ProviderSigner` under `Purpose::AccessToken`). |
| `client_policy.rs` (lib) | Pure rules for generic-class clients: `grant_for` (the scopes a client is granted), `mailbox_claim` (what userinfo asks: every condition of the mailbox claim) and `mailbox_for` (the one place its value is built), `validate_mail_domain`, `validate_static_client`, and `parse_static_clients`, which start-up runs on `default_clients` before anything is written, and `grant_end` (whether replacing or deleting a static client's stored entry ends its grants, and why). |
| `db/mod.rs` (lib) | `DBClient` trait, entry types (`CodeEntry`, `SessionEntry` with its bound `AuthorizationRequest`, `ClientEntry` with the digests of its secret and registration access token, its `ClientClass` and scope policy, and `client_entry_without_plaintext`, `DeviceCodeEntry` and the `DeviceCodeRef` naming its layout, `TokenMetadata` with its `TokenKind` and the `GrantKind` of its grant, `grant_kind`, which only `AccessGrant::metadata` sets and which is never stored), `Ceremony`, `OwnSession` (the `siwx_user` and `acct_session` layouts), `legacy_token_kind`, Redis key prefixes and TTLs. |
| `db/redis.rs` (lib) | Redis implementation, incl. `revoke_device_tokens`, `revoke_all_user_tokens` (grants, then legacy `token/*` entries), `get_passkeys_for_did`, the own sessions (`create_own_session`, `lookup_own_session`, `end_own_session`, `revoke_own_sessions`; `lookup_user_session` for the picker), `purge_identity`, `sync_static_clients` (the start-up sync of `default_clients`, against the tracking set the client carries; it sets a generic client's epoch when its change ends its grants). |
| `db/outbox.rs` (lib) | The back-channel logout outbox (`outbox:backchannel_logout`): `LogoutEntry`, claim under a lease, retry, complete. Entries are queued by `drop_grant` in `db/grant.rs`. |
| `db/grant.rs` (lib) | The grant record and its Lua scripts: `issue_grant`, the access check `check_access_token` (with the legacy read fallback), `is_matrix_credential` (which grants the Matrix side acts on), `rotate_refresh_token` (the one rotation script), `ReuseEvent`, grant revocation, and the legacy migration (`peek_refresh_token`, `lift_legacy_refresh_token`). Keyspace and decision table in its module docs. |
| `db/tokens.rs` (lib) | Token formats (`mat_`, `msa_`, `mcr_{handle}_{secret}`), `parse_refresh_token` (never panics), `digest` (the SHA-256 every credential a client holds is stored as). |
| `db/seal.rs` (lib) | The sealed successor pair: AES-256-GCM under a key HKDF-derived from the previous refresh token, so only its presenter can open it. |
| `bin/migrate-credentials.rs` | Operator tool for the credential backfill. Dry run unless `--apply`. |
| `remint.rs` | Operator tool `remint-did-assertions`: signs again, under the current key, the `io.inblock.did` bindings a key rotation left unverifiable. Dry run unless `--apply`, idempotent, counts-only output, `--limit` and `--delay-ms`. Lives in the binary crate because it needs `config`, `synapse_client` and `did_assertion`; the image links `siwx-oidc` under its name. The DID comes from `DidAuthority`, whose production form (`DerivationAuthority`) confirms a claim found in the profile only if siwx-oidc's own derivation binds it to exactly that account and the claim is DID text in the exact form a sign-in writes (`in_sign_in_form`). An account with no field at all is given a claim from the account itself (`absent_field_claim`): its name when the localpart is exactly a legacy wallet one (`account_name_claim`, EIP-55 checksummed), else its display name when it starts with `did:` (`display_name_claim`, read from the admin user list row, never for an account that has the field), and the same confirmation decides; counted as `created_from_account_name` / `created_from_display_name`. The field read is `SynapseClient::read_did_value_strict`: only a 404 with JSON `errcode` `M_NOT_FOUND` is "no field"; any other 404 (no JSON, `M_UNRECOGNIZED`, another errcode) is a `read_profile` error and no write, while `read_did_value` / `read_did_field` (`GET /resolve`) keep reading every 404 as unset. It refuses a signing key the server does not publish at `/jwk` (`check_key_is_published`) before it reads anything, so it runs after the new key is live. A 429 on its anonymous profile read (Synapse `rc_profile`) is waited out (`read_published`: the server's hint, at most 60 s, 1 s by default, 30 reads in a row before giving up) and counted as `rate_limited_waits`; the shared client only hands the 429 back typed (`ProfileRateLimited`), it never sleeps. `invoked_as_tool` is the dispatch decision `main` makes over `args_os`. |
| `bin/siwx-signer.rs` | The signer process for `signing_backend = socket`: `serve`, `self-test`, `keygen`, `kid`. Non-dumpable, prints no key bytes. |

| `siwx-oidc-auth/src/` | Role |
|---|---|
| `lib.rs` | `SiwxKey` (PEM, hex, generated), `authenticate`, `authenticate_with_device`, `authenticate_with_scope`, `authenticate_with_scope_using`, `refresh`, `authenticate_device_flow`, `AuthTokens`. |
| `did_assertion.rs` | The shipped verifier: `fetch_and_verify_did`, `verify_did_assertion`, `VerifiedDid`, `DidAssertionError`, `DID_PROFILE_FIELD`. The public functions are `parse_proof`, `fetch_issuer_keys` and `verify_parsed` in that order (the `alg` gate still runs before any fetch); the directory client calls the three apart so it can cache the keys. |
| `directory.rs` | The directory client for services ([docs/directory.md](docs/directory.md)): `register_public_client`, `ServiceSession` (key sign-in on a fixed device, in-memory tokens, single-flight refresh), `DirectoryClient` (`search_for_asker` through the homeserver's directory module, `search_as_user` through Synapse's user directory), `DirectoryResults` (`Serialize` only, like `VerifiedDid`). |
| `main.rs` | CLI: `--key-file`, `--print-did`, `--server`, `--refresh-token`, `--device-flow`, `--verify-did <MXID> --homeserver <url>`. |

Other paths: `tests/` (integration suites, mostly `#[ignore]`d; see below), `e2e/` (mock
stack, Playwright suites, Element Web suites), `js/ui/` (Svelte login page, built into
`static/build`), `static/` (served pages and assets), `docs/api/` (OpenAPI document),
`docs/audits/` and `docs/design/` (evidence and design records), `security/` plus
`.cargo/audit.toml` (advisory exceptions, VEX), `scripts/` (live checks against a deployment),
`skills/` (agent skills), `synapse-modules/` (the Synapse module `inblock_directory`, the server
side of the directory, and its tests; [docs/directory-search.md](docs/directory-search.md)).

## Architecture in brief

Three layers. **aqua-auth** verifies CAIP-122 proofs through the `DIDMethod` trait (and, inside
`did:pkh`, `CipherSuite`). **Ceremony modules** in `src/` (WebAuthn, the RFC 8628 approval page)
verify other proofs server-side and store a verified DID in the Redis session. **`oidc.rs`**
issues codes and tokens: authorization codes only in `sign_in`, tokens at `POST /token`
(authorization-code, refresh and device-code grants). Two more endpoints mint tokens:
`POST /_matrix/client/v3/refresh` (`compat.rs`) and `POST /oauth2/admin_token`
(`admin_token.rs`). Ceremonies never issue either and never extend `DIDMethod`. Full picture,
sign-in flows, Redis keyspace and lineage: [docs/architecture.md](docs/architecture.md).

## Build and test

```bash
cargo build --workspace
cargo fmt --all -- --check && cargo clippy --workspace --all-targets   # CI: RUSTFLAGS=-Dwarnings
docker run -d --rm --name siwx-redis -p 6379:6379 redis:7-alpine   # Redis on localhost:6379
cargo test --workspace                        # unit tests + non-ignored tests/; many need Redis
cargo run                                     # the server (needs Redis; see below)
cargo run -p siwx-oidc-auth -- --help         # the headless client
synapse-modules/run-tests.sh                  # the Synapse module, in Synapse's own test framework
```

- **Most `tests/*.rs` tests are `#[ignore]`d.** They need a running siwx-oidc (and most a Synapse
  mock). Run a suite explicitly: `cargo test --test e2e_race_teardown -- --ignored --test-threads=1`.
  `cargo test --workspace` runs the unit tests of both crates plus 73 tests in sixteen files:
  `openapi_covers_every_route` (2), `localpart_vectors` (1), `graceful_shutdown` (7),
  `static_client_startup` (10), `secret_files_startup` (12, one of which serves requests from
  database 3 of the test Redis), `audit_pr82_findings` (4, the pins of the audit of the
  secret-file change; one of them takes database 1 of the test Redis),
  `log_hygiene_credential_store` (1),
  `log_capture_callsite_interest` (1), `siwx_signer_cli` (10) and `signing_backend_startup` (4),
  which need nothing; `account_linking_dual_write` (6), which needs the test Redis, `log_hygiene`
  (4, one of them needs it) and `remint_did_assertions_cli` (7, three of them need it; the real
  binary against a fake homeserver and key set);
  `credential_migration_live` (2), which needs its own disposable, empty Redis named by
  `MIGRATION_TEST_REDIS_URL`; and the pure check `an_absent_strict_skips_variable_means_strict`
  in `e2e_account_lifecycle_live` and in `e2e_did_field_live` (1 each). In the headless
  client's crate it also runs the three pure checks of `siwx-oidc-auth/tests/live_upgrade.rs`'s
  helpers and the 169 unit and hermetic tests of the rotation canary
  (`siwx-oidc-auth/tests/rotation_canary_unit.rs`, which compiles the modules of
  `examples/rotation_canary.rs`; the hermetic ones talk to a fake server inside the test process),
  and the directory client's suites: `siwx-oidc-auth/tests/directory.rs` (151 tests through the
  public API against a fake siwx-oidc and a fake homeserver on local sockets, `tests/directory/support.rs`,
  with a clock the tests move by hand) and the shared vectors in `siwx-oidc-auth/tests/vectors/directory/`
  (`every_vector_gives_its_expected_result`; the `#[ignore]`d `regenerate_directory_vectors` makes them
  with a key created in memory).
- **Redis-backed tests** get their Redis from `siwx_oidc::test_support` (`src/test_support.rs`):
  `SIWX_TEST_REDIS_URL`, default `redis://localhost`. When it is unreachable each test prints
  one `SKIP <test>: …` line to stderr and passes; with `SIWX_TEST_REQUIRE_REDIS=1` it fails
  instead, and so does `credential_migration_live` when `MIGRATION_TEST_REDIS_URL` is unset.
  CI sets both. Use the helper in any new Redis-backed test: `RedisClient::new` never connects
  (bb8 builds the pool with `min_idle` 0), so a `RedisClient::new(..).ok()` guard never skips,
  and without Redis the test fails after bb8's 30-second timeout.
- **A test never prunes a static client it did not write.** The start-up sync
  (`store_default_clients`, `DBClient::sync_static_clients`) deletes every client its tracking
  set records that the configured map no longer names, and the default `redis://localhost` can
  be a running stack's Redis or a developer's deployment's. Every client the helper returns
  therefore records static clients in a set of its own (`RedisClient::with_static_clients_key`,
  a fresh `clients:static:test-…` key per client), never the real `clients:static`; only a
  production client records there. A test that syncs static clients uses the helper's client,
  never `RedisClient::new` on the test Redis, and one that needs the real set, as a deployment
  would write it, claims a database of its own through `redis_db` (the numbers taken are in its
  doc). Pin: `the_start_up_write_of_a_test_leaves_a_foreign_static_client_alone`,
  `static_clients_never_expire`.
- **Tests that pin what is logged** use `siwx_oidc::test_support::LogCapture`, which records the
  calling thread's log output at debug level (use it in a current-thread `#[tokio::test]`). The
  checks that apply to every log site live in `tests/log_hygiene.rs`.
- **Mock stack:** `e2e/up.sh` / `e2e/down.sh` start Redis, `e2e/synapse_mock.py` and siwx-oidc
  in podman; `bash e2e/run-all.sh` runs everything. See [e2e/README.md](e2e/README.md).
  `--test-threads=1` is required: the suites share one stack and reset the mock.
  `e2e_backchannel_logout` needs a second siwx-oidc in generic mode (no MAS shared secret, its
  own port and Redis database, `localhost` in `SIWXOIDC_BACKCHANNEL_LOGOUT_ALLOWED_HOSTS`) and
  uses the stub relying party in the Synapse mock (`/__rp/*`); see e2e/README.md.
  `e2e_resource_binding` needs the resource `mcpe2e` (`SIWXOIDC_RESOURCES__MCPE2E`, which
  `e2e/env.sh` and the CI job set; mode-independent).
  `e2e_generic_client` needs the generic-class static client `maile2e` and
  `SIWXOIDC_MAIL_DOMAIN` on the Matrix-mode server only (`e2e/env.sh` and the CI step set them);
  the generic-mode server starts without both, because it refuses a generic-class client.
- **Live suites** need a real Synapse and run in no CI job: `e2e_did_field_live` (a patched
  Synapse), `e2e_account_lifecycle_live`, five of the six `e2e_msc4191_live` tests,
  `e2e_msc3861::msc4191_metadata_advertised_and_forwarded` and `e2e_messaging`. Set
  `E2E_STRICT_SKIPS=1` so a skipped assertion fails instead of passing. The headless client's
  `siwx-oidc-auth/tests/live_deployment.rs` runs against a whole deployment named by
  `SIWX_SERVER` and `SIWX_HOMESERVER`, and creates and deactivates a throwaway account; see
  e2e/README.md.
- **Upgrade qualification suites** prove that what a deployment holds survives a switch of
  the siwx-oidc build, and run before every promotion (none in CI). `e2e/upgrade-from.sh
  <old-image> [<new>]` runs a mock upgrade from an image to this tree's build, Redis kept: the
  R1/R2 stages of `e2e_race_teardown` and the live suite below, with the Synapse mock as the
  homeserver (it forwards `POST /_matrix/client/v3/refresh` and `DELETE …/devices/{id}` to
  siwx-oidc, as a deployment's edge does). `siwx-oidc-auth/tests/live_upgrade.rs` mints
  sessions in every shape a deployment holds before the switch and checks them after it,
  in stages (`QUALIFY_STAGE=mint|check|cleanup`, state in a 0700 `QUALIFY_STATE_DIR`),
  against a real deployment or the mock; `siwx-oidc-auth/examples/soak.rs` holds a population
  of sessions across the switch. `siwx-oidc-auth/examples/rotation_canary.rs` is the check to
  run before and after a signing-key rotation: see "Rotation canary" in e2e/README.md. `e2e/element/upgrade-survival.sh` (T2) does the same for a
  person in Element Web: on the siwx-oidc-matrix-server lab pinned by image digest it signs in
  through Element in a persistent browser profile before the switch, replaces only siwx-oidc,
  and checks the session, the crypto, the history, the Sessions manager, a second tab, a
  passkey and a token refresh after it. With `T2_SWAP=element-web` (T2-EW) it replaces only
  Element Web instead and checks the session, the device and the browser EventIndex (not
  reset, edits and redactions honoured); `T2_DIRECTION=rollback` runs candidate -> baseline.
  Each creates and deactivates throwaway accounts; see e2e/README.md.
- **Browser suites:** `e2e/browser/` (self-contained, runs in CI) and `e2e/element/` (needs
  Element Web, a real Synapse and the proxy from siwx-oidc-matrix-server). Tests in
  `e2e/element/` that exercise a vendored Element Web patch carry the Playwright tag
  `@ew-p<N>` (registry entry N), runtime/config deltas `@ew-delta-<name>`; a promotion selects
  them with `--grep` (e2e/element/README.md).
- **aqua-auth's own tests** run in that repository, not here.
- **Running the server locally** needs `SIWXOIDC_BASE_URL` with a hostname
  (`http://localhost:8000`): the default `http://127.0.0.1:8000` makes WebAuthn refuse the IP
  literal as RP ID and startup panics. See [docs/configuration.md](docs/configuration.md).
- CI (`.github/workflows/ci.yml`) runs on pushes to `main` and `fork-stable` and on every pull
  request, forks included; it reads no secrets. Job `build` runs clippy on all targets and
  `cargo test --workspace` against two Redis services with `SIWX_TEST_REQUIRE_REDIS=1`; job
  `image` builds the container image without pushing it, which runs the license gates
  (`scripts/third-party-notices.sh`, `js/ui/third-party-licenses.js`, the Alpine license
  check); job `rust-e2e-mock` runs the promotable mock-stack suites (plus a generic-mode
  server for `e2e_backchannel_logout`); job `browser-e2e` runs
  `e2e/browser`; job `directory-module-tests` runs `synapse-modules/run-tests.sh`. Actions are
  pinned by commit SHA.

**Route documentation is enforced.** `tests/openapi_covers_every_route.rs`
(`every_route_is_described_in_the_openapi_document`) parses the router in `axum_lib.rs` and
fails when a route is missing from [docs/api/openapi.yaml](docs/api/openapi.yaml). Add the
route to the document in the same change. `NOT_AN_API` exemptions are guarded by
`the_static_asset_exemptions_are_all_still_routes`.

**The Synapse mock is a hand-kept mirror.** When `synapse_client.rs` adds or moves an
endpoint, update `e2e/synapse_mock.py` in the same change (drift check in
[e2e/README.md](e2e/README.md)). A drifted mock turns suites red or, worse, green.

**A test must be able to fail.** A bound such as `n <= 1` is satisfied by zero, and a test
that prints "skipping" and returns ok is green forever. Assert the positive case, and make
skips loud and switchable into failures (`SIWX_TEST_REQUIRE_REDIS`, `E2E_STRICT_SKIPS`).
Known gap: `e2e_msc3861` and `e2e_messaging` skip their Matrix-side assertions with a plain
`eprintln!` when whoami is unavailable, with no `E2E_STRICT_SKIPS` gate.

## Invariants: do not "simplify" these

Each rule names what it protects and where it is pinned. The full rationale is in the linked
doc; read it before changing the code the rule covers.

### Identity and the `io.inblock.did` field ([docs/identity-model.md](docs/identity-model.md))

- **Three tiers, three owners.** Alias (`displayname`, user-owned), MXID (derived, immutable),
  DID (provider-owned, `io.inblock.did`). Never put a DID into `displayname`, never key
  anything on the alias. Pin: `h11_first_signin_seeds_displayname_with_the_alias_never_the_did`,
  `an_alias_never_contains_a_did`.
- **The DID keeps its exact case.** Never lowercase or normalise it; a `did:key` payload's case
  carries meaning. Only `mxid::canonicalize` folds, and only `did:pkh`. Pin:
  `payload_carries_exactly_the_four_claims_and_preserves_did_case`,
  `pkh_case_folding_is_canonical_lowercase`, `key_case_is_preserved_not_folded`.
- **Never rebuild a DID from a localpart.** MXID→DID is not invertible. Resolve DIDs from an
  OIDC `sub` or the profile field and compare byte for byte.
- **The field value is one object, `{did, proof}`, written in one PUT.** Not two fields.
- **`proof` is absent, never `null` or `""`, when the signing key is ephemeral.** Pin:
  `h5_ephemeral_key_publishes_a_did_with_no_proof_key`, `h5_ephemeral_key_mints_no_assertion`,
  and on the consumer side `an_empty_string_proof_is_proof_absent_never_a_proof`.
- **The field name is a three-sided contract**: `src/did_assertion.rs`,
  `siwx-oidc-auth/src/did_assertion.rs` and the homeserver denylist in siwx-oidc-matrix-server.
  Renaming it is a migration with a dual-read period, not an edit. Pin:
  `publish_uses_the_shared_field_constant`, `did_profile_field_is_the_wire_contract`.
- **Nothing private goes into the field.** It is world-readable and federates.
- **A published DID, verified or not, is a discovery hint, never an authorization source.**
  Authorize from an OIDC `sub` this provider issued or a fresh signature by the DID key.
- **Denylist, never allowlist**, on the homeserver: `msc4133_key_allowlist` would restrict every
  custom profile field. See [docs/matrix-integration.md](docs/matrix-integration.md).

### Signing keys and DID assertions

- **Every private-key use goes through `ProviderSigner`** (`siwx_oidc::signing`): ID tokens,
  signed userinfo, the DID assertion, logout tokens. openidconnect's `PrivateSigningKey::sign`
  is synchronous, so its tokens are built against a `CaptureKey` and signed by `sign_jwt`, which
  checks that the captured input is the token's `header.payload` and puts the real signature in
  place of the placeholder. Never `block_in_place` (it panics on the current-thread test
  runtime). Pin: `sign_jwt_signs_exactly_the_captured_header_and_payload_and_verifies_with_the_jwks`,
  `the_capture_path_gives_the_in_process_key_byte_identical_tokens`.
- **`signing_backend = socket`: siwx-oidc holds no private key.** It refuses `signing_key_pem` from
  any layer, never generates a key, derives the `kid` itself from the signer's public key at start
  and exits when the signer names another, exits when the signer's `public` answer names another
  issuer than `base_url` or a lifetime limit below `id_token_ttl_secs` (or the logout token's), or
  `id_token_ttl_secs` is 0, and verifies every signature against that key before using it. Unset
  keeps the behaviour from before backends. Pin:
  `socket_refuses_a_pem_from_every_layer`, `an_unset_backend_keeps_the_behaviour_from_before_backends`,
  `connect_derives_the_kid_itself_and_refuses_a_signer_that_names_another`,
  `connect_keeps_the_signers_issuer_and_limit_and_refuses_what_it_would_not_sign`,
  `every_sign_answer_is_verified_and_a_bad_one_is_an_error_never_a_signature`,
  `the_socket_backend_refuses_to_start_without_a_signer_or_with_a_pem`,
  `the_socket_backend_refuses_a_signer_for_another_issuer_or_a_lifetime_it_will_not_sign`.
- **A signature that cannot be had fails closed**: a retryable 503 at `/token` and at signed
  userinfo, no DID field write (never `{did}` over a good proof), a logout kept queued without
  spending an attempt. A refusal of the message itself (`shape`, a protocol refusal) is a 500
  `server_error` without `Retry-After` (`SignError::is_retryable`), never the retryable 503. A
  token request whose ID token cannot be signed leaves nothing behind that nobody holds: the
  grant it issued is discarded with no logout queued (`discard_unanswered_grant`, a quiet
  `drop_grant`), the authorization code is put back for the rest of its life (`restore_code`),
  and a device-code poll deletes the Matrix device it created (never one that existed) and
  releases its claim, so the retry redeems the same code. Pin:
  `a_stopped_signer_is_a_retryable_503_at_the_token_endpoint_and_at_signed_userinfo`,
  `a_shape_refusal_is_a_500_without_retry_after_never_the_retryable_503`,
  `audit_pr83_a_code_exchange_retried_after_a_signer_outage_succeeds`,
  `audit_pr83_a_device_grant_retried_after_a_signer_outage_is_redeemed`,
  `a_failed_poll_never_deletes_a_device_it_did_not_create`,
  `an_unanswered_grant_is_discarded_with_its_tokens_and_queues_no_logout`,
  `with_the_signer_stopped_the_did_field_is_not_written`,
  `through_the_socket_signer_a_logout_is_delivered_and_a_stopped_signer_spends_no_attempt`.
- **`siwx-signer` signs only the shapes siwx-oidc emits** (`signing::shape`), and logs neither
  key nor message bytes. A change to what a token carries (a new header member, a new `typ`, an
  `exp` on the DID assertion, a claim userinfo or an ID token did not carry) must change the shape
  check in the same change, or the `socket` backend answers a 500 for it. The purposes stay
  disjoint: userinfo carries no time and no `nonce`, `at_hash`, `c_hash`, `auth_time`, `sid` or
  `mxid`, an ID token and a logout token no `mxid`, an access token (`typ` `at+jwt`, with `aud`,
  `client_id`, `scope` and `jti`) none of an ID token's session members, and an ID token no
  `client_id`, `scope` or `jti`, so no signature serves as an endless ID token, a DID proof or
  an access token for a resource server; a member named twice is refused. Pin: the `signing::shape` tests
  (`no_purpose_signs_what_another_purpose_emits`, `audit_pr83_a_member_named_twice_is_refused`),
  `audit_pr83_a_userinfo_signature_is_not_a_did_proof`, every test in
  `oidc::signer_backend_tests`, `a_shape_refusal_and_a_signature_log_the_purpose_and_length_never_the_message`.
- **`kid` is derived from the public key** (`signing::fingerprint_of_public`, through
  `EcdsaSigningKey::fingerprint_of`; `siwx-signer` and the socket backend use the same function).
  Both constructors go through `with_derived_kid`. Do not add a `kid` parameter or make `kid`
  optional. Pin:
  `h4_two_generated_keys_get_different_kids`,
  `h4_the_same_pem_yields_the_same_kid_across_constructions`,
  `published_jwk_always_carries_the_derived_kid`.
- **No `exp` in a DID assertion.** The binding is permanent. Pin: `payload_has_no_exp_claim`.
- **ES256 signatures are raw `r‖s`, 64 bytes, never DER.** Every backend signs with
  `EcdsaSigningKey::sign_es256` (in this process, or in `siwx-signer`), and the socket backend
  refuses any other length. Pin: `signature_is_64_raw_bytes_never_der`,
  `sign_jwt_signs_exactly_the_captured_header_and_payload_and_verifies_with_the_jwks`,
  `every_sign_answer_is_verified_and_a_bad_one_is_an_error_never_a_signature` (a DER answer).
- **Claim and header order is struct declaration order**; those bytes are signed. Pin:
  `minted_jws_has_exactly_three_parts_and_the_exact_header`.
- **An ephemeral key mints no assertion at all.** `mint_did_assertion` returns `None`.
- **Retired keys are public-only.** A private PEM in `…_RETIRED_SIGNING_KEYS_PEM` is a startup
  error, and a malformed one is never skipped. Pin: `a_private_key_is_refused_with_the_openssl_fix`,
  `malformed_retired_keys_are_a_hard_error_never_a_skip`,
  `a_retired_key_keeps_the_exact_kid_it_had_while_live`.

### The shipped verifier (`siwx-oidc-auth`)

- **The mxid binding is inside `fetch_and_verify_did`, with no opt-out.** Do not add an unbound
  variant; without it one user's proof verifies in another user's profile. Pin:
  `h6_valid_assertion_replayed_for_another_user_is_rejected`,
  `h6_a_proof_that_omits_the_mxid_claim_binds_nothing_and_is_rejected`.
- **`alg` is checked before any network I/O**; `none` and `HS*` are rejected by name. Pin:
  `h7_alg_none_is_rejected_before_any_key_is_fetched`, `h7_hmac_alg_is_rejected_before_any_key_is_fetched`.
- **An unknown `kid` is a hard error**, never a try-every-key fallback; it repeats no kid (the
  proof's or the key set's: both are the server's text) and says how many keys the set offers.
  Pin: `h7_unknown_kid_error_repeats_no_kid`.
- **Verify over the received bytes**, not a re-serialisation; `iss` must equal the discovery
  `issuer`; the verified `sub` beats the plain `did` member, and a disagreement is the flag
  `VerifiedDid::plain_did_disagrees()`, never a line on stderr and never the plain value (the
  CLI says only that the two disagree). Pin: `iss_mismatch_is_rejected`,
  `fetch_plain_did_disagreement_returns_the_verified_sub`,
  `cli_verify_did::a_disagreeing_plain_did_is_told_to_the_user_without_its_value`.
- **The directory client never turns an answer it could not check into a state**
  ([docs/directory.md](docs/directory.md)). A fetch failure of the issuer's discovery or key set,
  with no usable set held, fails the whole search with a retryable error and is stored nowhere;
  only a proof that was read and fails is `invalid` (a failed refetch for an unknown `kid` with a
  set held is that proof's `invalid` alone). `DidState::Verified` can only be made inside `directory.rs` and the result
  types derive `Serialize` only, like `VerifiedDid`. The verified cache is keyed by `(mxid, proof)`
  and lives at most 10 minutes. A person on another homeserver is never `Verified`: a well-formed DID in
  their profile is `DidState::Unconfirmed` (a `ClaimedDid`, the wire form `{"state":"unconfirmed","value":…}`),
  kept at most 5 minutes in a cache of its own, read under a 3 s bound each and 6 s in all (a read ends by
  the earlier of its own bound and the total and keeps its miss; the local profiles are read first, and
  searches that want one person share one read; a read never replaces an entry stored after it began), and
  never failing a search; a `server_name` that is not the homeserver's is `DirectoryError::ServerNameMismatch`
  (the asker, or the `whoami` of the user's token, must be on it), never an answer in which local people
  look foreign; a `whoami` that fails is `DirectoryError::Whoami(cause)` (a 404 there is the homeserver URL, not a missing module) and a failed `GET /resolve` of the asker is `DirectoryError::Resolve(cause)` (a 401 there is never a refused service token) and a failed fetch of the issuer's discovery document or key set, with none held, is `DirectoryError::IssuerKeys(cause)` (a 401 there is never a refused service token either; a proof the held set cannot judge stays `invalid` for its row); the read of a local person's profile in a user search, which is sent without a credential, that fails is `DirectoryError::Profile(cause)` (a 401 there is never the user's token refused; the directory call's own error stays plain, and a missing profile or field is the row's state, not an error); the claimed value and the search term are never logged. Tokens stay in memory: no file API and no output macro in the module
  outside its tests. The key set is fetched by one request pair at a time and a waiter shares the
  fetch's outcome; a proof with a `kid` the cached set lacks refetches it, at most once per 30 s; a
  failed renewal of the service session is shared by its waiters and answered for 5 s; an error
  status is classified by its status however long its body; the public verifier follows no
  redirect for discovery and the key set (its `jwks_uri` was judged as named; the profile read of
  `fetch_and_verify_did` follows up to 3); a failed unknown-`kid` refetch never fails a search (that
  proof is `invalid` in that answer, the 30 s limit holds, only "no key set at all" fails). Pin: `a_failure_to_get_the_keys_fails_the_search_and_is_stored_nowhere`,
  `the_result_types_cannot_be_deserialized`, `a_cached_verification_is_for_that_mxid_and_that_proof_only`,
  `a_verified_result_is_kept_for_ten_minutes_and_not_a_second_longer`,
  `the_module_touches_no_file_and_prints_nothing`,
  `concurrent_searches_make_one_discovery_and_key_set_fetch`,
  `a_proof_with_an_unknown_kid_refetches_the_key_set_once_per_thirty_seconds`,
  `waiters_share_one_failed_renewal_instead_of_signing_in_one_after_another`,
  `an_error_status_is_classified_by_its_status_however_large_its_body`,
  `the_public_verifier_follows_no_redirect_for_the_key_set`,
  `a_failed_unknown_kid_refetch_never_fails_a_search`,
  `fetch_and_verify_did_follows_up_to_three_redirects_for_the_profile_read`,
  `a_wrong_server_name_fails_the_module_search_closed`, `a_wrong_server_name_fails_the_user_search_closed`,
  `the_second_wave_of_slow_reads_is_remembered_like_the_first`,
  `local_people_are_read_before_any_foreign_server_is_asked`,
  `searches_at_the_same_time_make_one_read_of_the_same_person`,
  `a_read_never_puts_its_answer_over_one_stored_after_it_began`,
  `no_duration_of_the_tuning_can_make_a_search_panic`.

### Publication and the Synapse client ([docs/matrix-integration.md](docs/matrix-integration.md))

- **One call site.** Publication happens only in `oidc::provision_synapse_account`, the account
  half that `oidc::provision_synapse_device` calls before its device half and that a
  generic-class sign-in calls alone, so every sign-in path reaches it. It is best-effort and
  never fails sign-in. Pin:
  `the_account_half_provisions_the_account_and_creates_no_device`,
  `publication_is_wired_into_the_shared_signin_path`.
- **Re-asserted on every sign-in.** That is how a clobbered value self-heals; do not optimise
  it away. Pin: `clobbered_did_field_is_restored_at_next_signin_live` (live).
- **No server name, or a degraded identity, publishes nothing.** Pin:
  `no_server_name_skips_publication_without_disturbing_provisioning`,
  `a_degraded_identity_provisions_but_never_publishes_an_assertion`.
- **`classify_publish_status` matches exactly 500, never `is_server_error()`**, and a 500 is only
  a candidate row-less account that the profile probe must confirm. 502/503/504 stay errors.
  Pin: `publish_status_500_is_only_a_candidate_rowless_account`,
  `publish_status_other_5xx_is_a_genuine_error`, `d1_500_with_a_present_profile_row_is_a_genuine_error`.
- **Two credentials, two route families.** The MAS shared secret works only on
  `/_synapse/mas/*`; `/_synapse/admin/*` and the client-server API take a minted admin token.
  The mxid is a percent-encoded path segment on profile routes and a bare localpart in the
  body on `/_synapse/mas/*`; do not unify them. An `Err` from a read means "state unknown".
- **`localpart_status` has three verdicts** (`Available`, `InUse`, `Unusable`). `Unusable` is only
  `M_INVALID_USERNAME` or `M_EXCLUSIVE`; every other 4xx, an unreadable body, and a rejected MAS
  secret are errors, never verdicts. Do not widen that allowlist. Pin:
  `exactly_three_errcodes_produce_a_verdict_and_every_other_shape_produces_none`,
  `an_unusable_localpart_is_never_reported_as_taken`,
  `a_rejected_mas_secret_is_an_error_never_a_verdict_about_the_localpart`.
  Background: [docs/audits/2026-09-12-localpart-availability-conflation.md](docs/audits/2026-09-12-localpart-availability-conflation.md).
- **Row-absence is decided by `errcode`** (`M_UNKNOWN` = absent), not by a 404 alone. Pin:
  `profile_404_m_unknown_no_row_found_is_absent`,
  `profile_404_m_not_found_profile_was_not_found_is_present`.
- **`remint-did-assertions` signs a DID only when siwx-oidc's own rules bind it to that exact
  account, and never trusts the profile.** The `did` member and the `sub` of an old proof are
  claims; `DerivationAuthority` returns one only if it derives to the account's localpart and
  `resolve_identity` picks that localpart for it (a legacy account stays on its legacy
  localpart, a second account for the same DID gets nothing). `legacy_localpart` folds case and
  turns `:` into `-`, so the claim must also be DID text a sign-in writes: it parses through
  `resolve::check_did` (the sign-in's parsers) and is (a) equal to `mxid::canonicalize` of itself
  byte for byte, or (b) a `did:pkh:eip155` that equals its canonical form everywhere except the
  address, which is exactly `aqua_auth::eip55_checksum` of the lower-case address (what a wallet
  sign-in writes: the login page builds the DID from the checksummed address the wallet returns);
  else it is `skipped_non_canonical` and nothing is written (never a second parser, a second
  canonical form or a hand-rolled checksum). The text signed is the claim as stored, so a
  checksummed DID stays checksummed. An upper-case `0X` or `EIP155`, a colon turned into a dash,
  an all-upper-case address that is not its own checksum and a mixed-case address with a wrong
  checksum are all refused. A `did:key` whose case was changed and still reads as a key cannot be
  told from the original without the retired public keys. Two different claims that both pass
  are left alone. An account with NO field gets its claim from the account name (exactly
  `did-pkh-eip155-<reference>-0x<40 lower-case hex>`, written with the EIP-55 checksum) or, only
  when the name gave none, from its display name (as stored, when it starts with `did:`); the
  display name is user-editable, so it is only a claim that the same `confirm` must pass, and it
  is never read for an account that has the field.
  A binding is current only when the profile's `did`, the proof's `sub`, `mxid` and `iss`, and
  its `kid` and signature under the CURRENT key all match. **The tool's key must be the one the
  server publishes:** before any homeserver read it fetches `base_url` + `/jwk` (the URL the
  server derives for `jwks_uri`, no redirect followed) and exits 2 with a fixed message unless
  that set holds a key with the signer's `kid` and the same public key (every entry with that
  `kid` must be the key); so it runs after the new key is live, and `--apply` can never rewrite
  bindings into ones nobody can verify. It lists locked accounts too (`locked=true`; `guests=true`
  stays out, MAS delegation rejects it), processes them like any other and counts them in
  `locked_seen`. It refuses an ephemeral key before reading anything, never scans Redis, and
  prints counts only (no account, DID, token or proof, and no per-account error text: the text
  of an HTTP error names the account). The dispatch in `main` (`invoked_as_tool`) reads
  `args_os` and compares only the program name and the first argument, so a normal server start
  cannot panic on an argument that is not UTF-8. Pin:
  `a_tampered_profile_cannot_make_the_tool_sign_a_did_the_account_is_not_derived_from`,
  `only_the_canonical_account_of_a_did_is_signed`, `a_proof_with_the_wrong_mxid_is_reminted`,
  `a_did_with_a_colon_turned_into_a_dash_is_not_signed`, `an_upper_case_did_pkh_is_not_signed`,
  `a_checksummed_did_pkh_is_signed`, `a_checksummed_binding_that_verifies_is_skipped_as_current`,
  `a_mixed_case_did_pkh_with_a_wrong_checksum_is_not_signed`, `an_all_upper_case_address_is_not_signed`,
  `only_a_did_in_a_sign_in_form_is_signable`,
  `a_modern_canonical_did_pkh_is_still_signed`,
  `a_key_set_without_the_signers_kid_is_refused`,
  `a_key_set_with_the_signers_kid_but_another_public_key_is_refused`,
  `a_locked_account_with_a_stale_binding_is_reminted`,
  `the_all_users_list_includes_deactivated_and_locked_accounts_and_no_guests`,
  `the_second_apply_writes_nothing`, `an_ephemeral_key_is_refused_before_anything_is_read_or_written`,
  `the_report_names_no_account_did_proof_or_token`,
  `a_legacy_wallet_account_with_no_field_gets_its_checksummed_binding`,
  `a_legacy_did_key_account_with_its_did_as_display_name_gets_a_binding`,
  `a_display_name_that_does_not_derive_to_the_account_is_no_mapping`,
  `the_account_name_wins_over_a_display_name_that_names_another_did`,
  `a_display_name_is_ignored_for_an_account_that_has_the_field`,
  `an_account_name_that_is_not_exactly_a_legacy_wallet_localpart_claims_nothing`,
  `a_404_with_no_json_on_the_field_read_is_a_read_failure_and_creates_nothing`,
  `a_404_m_unrecognized_on_the_field_read_is_a_read_failure_and_creates_nothing`,
  `a_404_m_not_found_on_the_field_read_is_an_unset_field_and_gets_its_binding`,
  `the_strict_read_takes_only_synapses_own_404_as_an_unset_field` and
  `the_lenient_reads_still_take_every_404_as_an_unset_field` (in `synapse_client.rs`),
  `an_argument_that_is_not_utf8_chooses_the_server_and_does_not_panic`, and in
  `tests/remint_did_assertions_cli.rs`
  `the_tool_remints_stale_bindings_once_and_prints_counts_only`,
  `a_legacy_wallet_account_with_no_field_is_counted_as_created_from_its_name`,
  `a_key_the_server_does_not_publish_is_refused_before_anything_is_read`,
  `the_server_starts_with_an_argument_that_is_not_utf8`.
- **`synapse_client` stays out of `lib.rs`.** It depends on binary-only modules, and compiling it
  into both crates produced two types with one name.

### Localparts and aliases

- **The fail-safe direction is LEGACY, never modern.** `resolve_identity_or_legacy` falls back to
  the legacy localpart so an existing user is never severed from their account. Pin:
  `fail_safe_fallback_is_legacy_never_modern`,
  `a_proxy_404_never_severs_a_grandfathered_account_onto_the_modern_localpart`. A generic-class
  sign-in is the one exception: it refuses instead of guessing (see "Sign-in gates").
- **Read-only lookups use the fallible `resolve_identity`**, never the guessing variant.
- **Alias word lists are append-only.** An index is `digest mod len`; reordering renames future
  accounts. Pin: `vectors_are_pinned`.
- **The alias is written once** and never re-asserted, so a user's chosen name survives.
- **Displayname migration is byte-equal**: only a displayname equal to a string we seeded (the
  raw DID or the bare localpart) is rewritten. A cleared displayname is left alone. Pin:
  `provider_written_displayname_matches_only_our_own_seeds`,
  `alias_migration_leaves_a_cleared_displayname_alone`.

### Sign-in gates ([docs/passkeys.md](docs/passkeys.md))

- **New accounts are created only through the login flow (`/sign_in`).** Only the browser
  passkey login asks for confirmation, and the frontend enforces it; wallet and headless
  sign-ins create the account directly. Account re-auth and device approval reject an unknown
  identity via `reject_if_new_identity`.
- **Both gates fail closed and report two different facts**: the check ran and said no (400 /
  401) versus the check could not run (503). Pin:
  `reject_if_new_identity_fails_closed_on_synapse_error`,
  `a_rejected_mas_shared_secret_is_a_detection_failure_not_a_new_identity`,
  `reject_if_deactivated_fails_closed_on_synapse_error`.
- **`reject_if_deactivated` runs before `resolve_identity_or_legacy` in `sign_in`.** Feeding the
  gate that resolver's legacy guess lets a deactivated modern-only account sign in. Pin:
  `sign_in_refuses_a_deactivated_account_before_resolving_or_provisioning`,
  `a_partial_probe_fault_fails_sign_in_closed_before_any_legacy_guess` (they drive `sign_in`
  against a recording homeserver); rationale at the call site.
- **A device code whose request names its account (`login_hint`) is approved only by that
  account.** `check_expected_account` runs in both approval routes before the new-identity
  gate, resolves the proven identity (a passkey's as its link makes it) with the fallible
  `resolve_identity`, refuses another account and an identity with no account, and leaves the
  code pending; the device-code grant refuses a localpart that differs at redemption. The hint
  only narrows: it never scopes the passkey picker (see "Passkeys") and never decides by DID
  method. A hint with an uppercase letter in the localpart is refused at
  `/device_authorization` (every localpart here is lowercase, so it could never be approved).
  Pin: `a_hinted_code_is_approved_only_by_the_account_it_names`,
  `a_code_without_a_hint_is_approved_by_any_account_as_before`,
  `a_login_hint_must_name_an_account_on_this_homeserver`,
  `a_login_hint_with_an_uppercase_localpart_is_refused`, the redemption check
  `a_hinted_device_code_is_not_redeemed_for_another_account`, and on the wire
  `a_hinted_device_grant_is_refused_to_another_account`.
- **Standalone deployments degrade, never 500.** No Synapse client means the gates are no-ops.
- **A generic-class sign-in never guesses a localpart.** It resolves with the fallible
  `resolve_identity` and answers 503 on a fault, because its localpart can become a mail address
  that cannot be taken back; a Matrix-class sign-in keeps the legacy fail-safe. It provisions the
  account and publishes the DID (`provision_synapse_account`), and never upserts a device or arms
  a cross-signing reset. The code records the class that was served (`CodeEntry.client_class`).
  Pin: `generic_client_fails_closed`, `generic_sign_in_creates_no_device_and_arms_no_reset`,
  `a_generic_sign_in_still_publishes_the_did_field`,
  `matrix_sign_in_still_provisions_a_device_and_arms_the_reset`,
  `matrix_sign_in_still_degrades_to_the_legacy_guess_on_the_same_fault`.
- **A generic client's request must grant `openid`, and `/authorize` and `/sign_in` both ask
  `client_policy::grant_for`.** The grant is the requested scopes the client may have, then its
  `always_granted_scopes`; an always-granted scope never stands in for a missing `openid`. A
  request without it is refused before a session exists (an `invalid_scope` redirect) and again
  at `/sign_in` before anything is provisioned (a 400), and no code is stored. A Matrix-class
  client's scope is not checked. Pin: `authorize_refuses_a_generic_request_that_grants_no_openid`,
  `authorize_accepts_a_generic_request_that_grants_openid`,
  `authorize_leaves_a_matrix_client_request_without_openid_alone`,
  `a_generic_sign_in_without_openid_is_refused`,
  `an_always_granted_scope_does_not_make_up_for_a_missing_openid`.

### Tokens, sessions and devices ([docs/matrix-integration.md](docs/matrix-integration.md))

- **Each endpoint accepts only its token kind.** `TokenMetadata.kind` is access or refresh;
  a minted admin token is an access token. The refresh endpoints (`grant_type=refresh_token`,
  `/_matrix/client/v3/refresh`) take refresh tokens; introspection, `/userinfo` and the
  bearer-authenticated Matrix routes take access tokens; `/oauth2/revoke` takes either. A wrong
  kind is answered exactly like an unknown token and is never deleted by the refusal. Entries
  written before the kind existed are classified in one place, `db::legacy_token_kind`, by
  lifetime; `set_token` refuses an entry without a kind. Pin (mock stack):
  `the_refresh_grant_accepts_only_a_refresh_token`,
  `the_matrix_refresh_endpoint_accepts_only_a_refresh_token`,
  `neither_refresh_endpoint_accepts_an_admin_token`, `a_refresh_token_is_not_a_bearer_credential`;
  unit: `every_legacy_entry_shape_is_classified`,
  `a_long_lived_admin_scoped_legacy_entry_has_no_kind`, `set_token_refuses_an_entry_without_a_kind`,
  `a_refresh_token_is_inactive`, `a_refresh_token_as_the_bearer_tears_nothing_down`.
- **The authorization request, PKCE challenge included, is bound at `/authorize`, and `sign_in`
  reads no authorization parameter from its query.** Only `response_type=code` with an `S256`
  challenge is accepted; the validated request (client, redirect URI, state, response mode,
  challenge, scope, nonce) is stored in the session as one value, and `sign_in` issues the code
  for exactly that request; a session the previous build stored, with the scope and the nonce
  beside the request, is read into it. The query never decides the code: the login page
  appends the parameters to its `/sign_in` link (`URLSearchParams`-encoded), and the handler
  reads them (`RawQuery`) only when the login session is gone (no cookie, or a session Redis no
  longer holds: `CustomError::LoginSessionExpired`), in `oidc::expired_sign_in`, to send the
  user back with `access_denied` and the link's `state` to a redirect URI the named client
  registered (`redirect_uri_is_registered`), else to show the 400 timed-out page, which
  reflects no input; it issues and writes nothing. A session without a bound request (older build) is
  refused; `/token` refuses a code without a challenge. `authorize` percent-encodes every value
  on the login page URL, because the page's CAIP-122 message binds the redirect URI it reads
  there. Pin (mock stack): `authorize_accepts_only_the_code_response_type`,
  `the_code_is_bound_to_the_challenge_sent_to_authorize`, `sign_in_ignores_a_state_in_its_query`,
  `sign_in_ignores_a_client_in_its_query`,
  `the_login_page_round_trip_keeps_the_exact_redirect_uri_and_state`,
  `unregistered_redirect_uri_at_sign_in_is_rejected`,
  `an_expired_sign_in_goes_back_to_the_client_with_an_error`,
  `discovery_advertises_only_the_code_response_type`; unit:
  `an_expired_sign_in_redirects_only_to_a_registered_redirect_uri`,
  `a_sign_in_without_its_login_session_is_login_session_expired`,
  `a_ceremony_without_the_login_cookie_answers_login_session_expired`,
  `sign_in_issues_the_code_for_the_bound_request`,
  `authorize_hands_the_login_page_the_exact_values`, `a_session_without_a_bound_request_is_refused`,
  `authorize_binds_the_request_to_the_session`,
  `a_previous_build_session_reads_its_scope_and_nonce_into_the_request`,
  `a_session_the_previous_build_bound_issues_its_code_with_its_scope_and_nonce`.
- **Redirect URIs match the registration exactly**, query included (RFC 9700 §4.1.3), through
  the one helper `oidc::redirect_uri_is_registered` used by `authorize` and `sign_in`. Pin:
  `redirect_uri_matching_is_exact`, `redirect_uris_match_the_registration_exactly` (mock stack).
- **Codes are single use and deleted on exchange.** `try_consume_code` reads and deletes the
  entry in one atomic step; a code is redeemable only at `/token`, and `/userinfo` never reads
  codes. Pin: `a_consumed_code_leaves_no_entry`,
  `concurrent_consumers_of_one_code_have_exactly_one_winner`, `userinfo_accepts_only_an_access_token`,
  `an_authorization_code_is_never_a_bearer_token` (mock stack).
- **A refused code exchange never spends the code.** `token_authorization_code` reads the entry
  with `peek_code` (the keys `try_consume_code` takes, left in place), runs every check against
  it (the client it names, its secret, the PKCE verifier, `exchange_issuance`), and consumes the
  code only after all of them passed; `try_consume_code` stays the one step that decides which of
  concurrent requests redeems it. Consuming first would let anyone who learns a code, without
  the client's secret or verifier, deny that client its sign-in. Pin:
  `a_refused_code_exchange_leaves_the_code_for_its_client`,
  `peeking_a_code_leaves_it_for_its_consumer`.
- **Discovery advertises only what is implemented.** `subject_types_supported` is `["public"]`
  because the `sub` is the user's DID, identical for every client; advertising `pairwise` would
  promise a per-client identifier. `scopes_supported` lists `offline_access` because generic mode
  honours it (next bullet), and `io.inblock.mail` only when `mail_domain` is set, as
  `claims_supported` lists `io.inblock.mailbox` (same condition) and `io.inblock.mxid` (only with a
  Matrix server name): discovery never names a claim userinfo would omit. Pin:
  `discovery_advertises_public_subjects_only`, `discovery_lists_only_what_is_served`,
  `discovery_advertises_offline_access`; the response types are pinned by
  `discovery_advertises_only_the_code_response_type`, and the client authentication methods
  (`client_secret_basic`, `client_secret_post`, `none`: what `POST /token` reads) by
  `discovery_advertises_every_client_authentication_method_the_token_endpoint_accepts`.
- **Generic mode issues a refresh token only for `offline_access`, and the scope it records is
  the one requested and granted** (I10). Generic mode is a deployment with no
  `mas_shared_secret`. The code exchange grants the requested scopes among `openid`, `profile`
  and `offline_access`, issues a refresh token only when `offline_access` was requested and the
  client's registration allows the `refresh_token` grant, and says the granted scope in the
  response when it differs from the request. The request's scope travels `/authorize` → session →
  `CodeEntry.scope`; a code written by the previous build has none and is exchanged as it always
  was for its 300 s. **Matrix mode is untouched for a Matrix-class client**: the Matrix scope for
  the device and a refresh token whatever was requested, because Synapse and the Matrix clients
  depend on exactly that (a generic-class client in Matrix mode gets the grant of the next
  bullet).
  Provisional: a registration without `grant_types` allows the refresh grant; a request that asks
  for nothing grantable is granted `openid`. Pin: `generic_mode_issues_a_refresh_token_only_for_offline_access`,
  `generic_mode_grants_offline_access_only_to_a_client_that_may_refresh`,
  `generic_mode_issues_the_scope_that_was_requested_and_supported`,
  `the_generic_grant_follows_the_request_and_the_registration`,
  `generic_mode_exchanges_a_code_with_no_recorded_scope_as_before`,
  `matrix_mode_issues_the_matrix_scope_and_a_refresh_token_whatever_was_requested`,
  `sign_in_issues_the_code_for_the_bound_request` (the scope reaches the code),
  `a_code_written_before_the_scope_travelled_has_none`.
- **The kind of a grant is the class of its client, derived and never stored.** With
  `mas_shared_secret` a Matrix-class client holds `matrix_device` grants and a generic-class
  client holds `oidc` grants, because the code exchange picks the kind from the pair (mode,
  class) and nothing else issues an `oidc` grant there. A reader learns the kind from the grant
  record behind the access token (`AccessGrant::metadata` sets `TokenMetadata.grant_kind`,
  `#[serde(skip)]`), so no token entry can claim a kind, and a legacy token with no grant record
  has none and counts as a Matrix credential. Decide on it with an exhaustive `match`, never
  `== Oidc`. Outside that mode `oidc` does not mean generic-class: generic mode issues it to
  every client, which is why the Matrix-side refusals below hold back unless auth is delegated.
  Pin: `the_access_metadata_reports_the_kind_of_the_grant_behind_the_token`,
  `the_grant_kind_is_never_stored_and_a_stored_entry_reads_without_one`,
  `a_generic_exchange_writes_an_oidc_grant_with_a_sid_no_device_index_and_the_granted_scope`,
  `matrix_code_exchange_keeps_the_matrix_scope`.
- **The code exchange decides by deployment mode and by client class, in one table with no
  fall-through** (`exchange_issuance`). With `mas_shared_secret`, a Matrix-class client gets a
  `matrix_device` grant and a generic-class client gets an `oidc` grant with no device: the
  scope is `client_policy::grant_for` of the scope the request bound (the call `/authorize` and
  `/sign_in` made), a refresh token only for a granted `offline_access` and only when the
  registration allows the `refresh_token` grant (the rule of the bullet above, written once in
  `GenericGrant::recording`), and the granted scope named in the response when it differs from
  the request. Without it a Matrix-class client gets generic mode's grant and a generic-class
  client is refused, as start-up refuses it (and refuses it without `synapse_endpoint` too, for
  the Synapse client needs both). A code is redeemed only by a client of the class it was issued
  to (`CodeEntry.client_class`; a code written before the class was recorded counts as Matrix):
  every other pairing is `invalid_grant`, so a class change between `sign_in` and the exchange
  never yields a Matrix session for a mail client or a deviceless grant for a Matrix one. The
  class decides the device, never the code: a stray `device_id` on a generic code is ignored.
  No ENS lookup runs for a generic-class client's claims (`resolve_claims`; at the exchange and
  at userinfo): it would send the user's address to a third party on every call. The device-code
  grant mints a Matrix session, so a generic-class client is refused it (`unauthorized_client`)
  at `/device_authorization` and again at the poll, before anything is recorded or claimed.
  Pin: `the_exchange_decides_by_mode_and_by_the_class_of_the_code_and_the_client`,
  `a_generic_exchange_writes_an_oidc_grant_with_a_sid_no_device_index_and_the_granted_scope`,
  `a_generic_grant_issues_a_refresh_token_only_for_a_granted_offline_access`,
  `a_generic_grants_refresh_token_rotates_at_the_token_endpoint`,
  `a_generic_token_never_carries_a_device`, `matrix_code_exchange_keeps_the_matrix_scope`,
  `code_exchange_outside_delegated_auth_follows_the_class_too`,
  `a_generic_code_redeemed_after_the_client_became_matrix_class_is_refused`,
  `a_matrix_code_redeemed_after_the_client_became_generic_is_refused`,
  `a_generic_code_whose_request_grants_no_openid_is_refused`,
  `generic_clients_trigger_no_ens_lookup`,
  `a_generic_clients_exchange_and_userinfo_trigger_no_ens_lookup`,
  `generic_client_cannot_start_a_device_grant`, `a_device_code_of_a_generic_client_is_never_redeemed`,
  `a_generic_client_without_a_synapse_endpoint_stops_start_up`.
- **A request that names a resource is bound to it, granted only its scopes, and answered with a
  JWT for it and nothing else** (RFC 8707, RFC 9068; [docs/design/2026-11-04-mcp-authorization-resources.md](docs/design/2026-11-04-mcp-authorization-resources.md)).
  The resource must be one of the configured `resources` (`resource::Registry`, validated at
  start, URIs matched byte for byte), else `invalid_target` on the redirect URI; the grant is
  `resource::Registry::grant` (the requested scopes the resource lists, in its order, then
  `offline_access` when requested and the registration allows the refresh grant; nothing of the
  resource's asked for is `invalid_scope`, and `openid` is neither required nor granted), checked
  at `/authorize` and recomputed at the exchange (`exchange_issuance_bound`, the row in front of
  the class table; the class rule still holds). The resource travels `/authorize` → session →
  `CodeEntry.resource` → `NewGrant.resource` → the grant hash, and a `resource` at `/token` must
  equal the code's. The sign-in takes the resource branch: account and DID field, no device, the
  fallible resolver. The access token is `access_token::mint` over the grant's `did`,
  `client_id`, `scope` and the store's instants, `aud` the resource; no ID token is issued; every
  refresh and replay mints a new JWT for the grant's resource; the grant's opaque token is never
  handed out, and introspection, `/userinfo` and `/oauth2/revoke` do not take the JWT. A signature
  that cannot be had unwinds the exchange like an ID token's. A resource's `apps` is checked at
  `/authorize`, at the exchange and at every renewal (before the rotation, which also refuses a
  resource no longer configured); `account: "existing"` makes `/sign_in` write nothing at the
  homeserver and adds `matrix_account` (never `mxid`) to the token; a `sentence` needs the cookie of
  `GET /sign_in/request` at `/sign_in`. Do not add a second grant rule, a
  normalisation of the URI on one side, or a path that hands out the opaque token of a resource
  grant. Pin: `resource::tests::*`, `access_token::tests::*`,
  `an_access_token_carries_exactly_what_rfc_9068_asks_and_no_session_member`,
  `oidc::resource_binding_tests::*`, and on the mock stack `tests/e2e_resource_binding.rs`.
- **The headless client asks for what it relies on, in every flow.** `siwx-oidc-auth` requests
  `offline_access` (it refreshes, and a generic-mode server issues a refresh token only for it)
  and `urn:matrix:client:api:*` (its access token is used against the Matrix client-server API)
  in the code flow, with or without a proposed device, and in the device flow. A server ignores a
  scope it has no use for, so the request is harmless against any deployment, including 3547bd2.
  It must not be trimmed back to `openid profile`: an agent built that way gets no refresh token
  from a generic-mode server. Pin: `every_flow_asks_for_offline_access_and_the_matrix_api`,
  `build_scope_none_asks_for_what_the_client_relies_on`, `build_scope_some_requests_stable_device`,
  and on the wire `the_code_flow_sends_the_scope_it_relies_on`,
  `the_device_flow_sends_the_scope_it_relies_on`.
- **A caller that is not a Matrix client names its own scope, and it is sent verbatim.**
  `authenticate_with_scope` and `authenticate_with_scope_using` (the second takes the caller's
  `reqwest::Client`) send exactly the scope they are given: nothing is added, `RELIED_ON_SCOPES`
  included, and nothing is checked, so a generic-class client (a mail client) never asks for the
  Matrix API, which `authenticate` always does. All four code-flow entry points run one private
  `code_flow`. The client handed to `authenticate_with_scope_using` must not follow redirects,
  because the flow reads the `Location` header of the `/authorize` and `/sign_in` redirects
  itself; a 2xx where the 303 is due is an error that names `Policy::none()`. Pin:
  `the_scope_entry_points_send_the_scope_exactly_as_given`,
  `the_caller_chosen_client_sends_the_flow`,
  `a_client_that_follows_redirects_gets_an_error_naming_the_redirect_policy`,
  `a_sign_in_that_answers_with_a_page_names_the_redirect_policy_too`,
  `an_error_status_at_authorize_is_not_blamed_on_the_redirect_policy`.
- **The headless client's errors name a status and an OAuth `error` code, never a body, and a client
  id the server does not know is typed.** `/authorize`, `/sign_in`, `/token`, the refresh and the
  device flow read an error answer under the 256 KiB cap (`Refusal`) and keep the status and, when
  the body is JSON with an `error` that is a short token, that code. `/authorize` answers 401 for an
  unregistered client id (`oidc::authorize`) and the client returns `AuthError::UnknownClient`; a
  consumer matches that type (`is_unknown_client`), not the text. That 401 carries no
  `WWW-Authenticate` header (pinned in the interop test); a 401 with one is a proxy's wall and is
  `AuthError::Unauthorized`, never re-registered on. A refusal's `error_description`, a reqwest
  error's URL, a `Location` header and the server-written values of the DID verifier (discovery
  `issuer`, `jwks_uri`, JWK `use`/`key_ops`/`alg`/`kty`/`crv`/`kid`, the proof's header
  `alg`/`typ`/`crit`/`kid` and claims `iss`/`sub`/`mxid`, the profile's plain `did`) are in no
  error text, `Display` or `Debug`; the device flow prints its approval address and codes with
  control characters dropped, the one place the library shows server text, because the person
  has to read it; `expires_in` is read tolerantly
  (`TOKEN_LIFETIME_*`) so a token answer is never lost to it. Pin:
  `a_token_error_is_reported_by_its_status_and_code_and_never_its_body`,
  `a_sign_in_page_is_reported_by_its_status_and_never_its_body`,
  `a_refresh_error_is_reported_by_its_status_and_code_and_never_its_body`,
  `an_unregistered_client_at_authorize_is_a_typed_error`,
  `a_401_with_a_challenge_at_authorize_is_not_an_unknown_client`,
  `a_transport_error_names_the_endpoint_and_never_the_request_url`,
  `a_refusals_description_is_in_no_error_text`,
  `any_expires_in_keeps_the_new_pair_with_a_bounded_lifetime`, and against this server's own handler
  `an_unregistered_client_id_is_the_typed_unknown_client_error`.
- **An empty `device_id` is JSON `null` on the wire, never `""`.** Synapse rejects `""`. Pin:
  `empty_device_id_renders_as_json_null`, `deviceless_token_body_carries_device_id_null`.
- **The grant is the unit** (I2). Every access and refresh token belongs to exactly one grant
  (`grant/{digest(handle)}`, `src/db/grant.rs`); issuance creates it, rotation and revocation act
  on it, and the access check reads the grant behind the `at/…` entry, so deleting a grant makes
  all its tokens inert at once. Indices hold grant ids, never token keys. A grant with no refresh
  token (a `service` grant, a generic-mode grant without `offline_access`) lives as long as its
  access token. Pin: `issue_grant_writes_the_grant_its_access_entry_and_both_indices`,
  `an_access_token_resolves_to_its_grant_until_the_grant_is_gone`,
  `revoking_a_device_deletes_its_grants_only_and_plants_the_tombstone`,
  `revoking_a_user_deletes_every_grant_of_the_user`,
  `revoking_by_token_deletes_the_grant_of_an_accepted_token_only`,
  `revoking_a_deviceless_refresh_token_revokes_its_grant_an_access_token_only_itself`.
- **One rotation script, one live chain** (I3). Both refresh endpoints rotate only through
  `RedisClient::rotate_refresh_token`, one Lua script that reads `now` from Redis `TIME` and
  writes the new access entry itself, so no interleaving can fork the chain or mint a token for a
  grant being revoked. Do not add a second refresh path or move a check out of the script. Pin:
  `concurrent_refreshes_at_the_token_endpoint_converge_on_one_pair`,
  `concurrent_refreshes_at_the_matrix_endpoint_converge_on_one_pair` (mock stack),
  `concurrent_rotations_of_one_token_converge_on_one_pair`,
  `the_current_refresh_token_rotates_into_a_new_pair`.
- **A grant's absolute expiry is fixed at the authentication, only moves earlier, and runs on
  Redis `TIME`** (I6). With a cap configured (`grant_absolute_lifetime_secs`, the per-client map;
  unset by default, D1 provisional) a grant gets `absolute_exp` = `auth_time` + its client's cap
  when it is issued or lifted: the client's per-client value when one is set (longer or shorter),
  else the global default (provisional, maintainers to confirm). The rotation script recomputes
  min(`absolute_exp`, `auth_time` + the cap now configured), refuses and deletes the grant past
  it like an inactive one, and writes it back; so a lowered cap applies at the next rotation and
  nothing extends it. No access token's `exp` (nor the TTL of its entry or of the grant) passes
  it, and the access check refuses a token whose grant is past it, judging a grant written
  without `absolute_exp` against `auth_time` + its client's cap. `auth_time` is the sign-in or
  the device approval, stamped from Redis `TIME` (a lifted legacy grant: the legacy entry's
  `iat`, never later than now); never compute a deadline from an instance clock, and never let
  a rotation, a replay or a raised cap move `absolute_exp` later. With no cap, lifetimes are
  exactly as before. Pin: `h5_no_sequence_outlives_the_absolute_expiry` (property test, seeded,
  `H5_SEED` replays a failure), `an_access_token_never_outlives_its_grants_absolute_expiry`,
  `a_grant_written_without_a_cap_is_capped_from_its_auth_time`,
  `a_lowered_cap_applies_at_the_next_rotation_and_a_raised_one_never_extends`,
  `a_lifted_grant_counts_its_cap_from_the_legacy_issue_time`,
  `a_per_client_cap_overrides_the_global_default`,
  `a_device_grant_counts_its_lifetime_from_the_approval`,
  `an_absolute_grant_lifetime_shorter_than_a_device_code_is_refused`. The access check also judges
  a token's own `exp` on Redis `TIME`, and introspection and both refresh endpoints answer
  `expires_in` from the store's instant (`check_access_token_at`, `RotatedPair::expires_in`),
  never `Utc::now()`. Pin: `the_access_check_judges_exp_on_redis_time`,
  `expires_in_counts_from_the_stores_redis_time`.
- **Epochs refuse every older grant of a scope with one write; the user epoch replaced the user
  tombstone** (I9). `epoch:global`, `epoch:client/{client_id}` and `epoch:user/{username}` hold
  Unix milliseconds from Redis `TIME`, have no TTL and only move later (`RedisClient::set_epoch`).
  A grant whose `auth_ms` (the authentication in milliseconds, beside `auth_time`) is at or before
  the largest epoch that applies is refused by the rotation script (which deletes it), by the
  access check (introspection answers inactive at once; Synapse's two-minute cache is the known
  limit) and by the lift script; a legacy access token is judged by its `iat`. A grant
  authenticated in the epoch's own millisecond is refused; a grant written without `auth_ms`
  counts from the start of its `auth_time` second. `logout/all`, deactivation and erasure set the
  user epoch in the script that deletes the user's grants, so a sign-in after them refreshes at
  once. Never plant the user tombstone again, and keep the scripts READING it until one release
  after Phase 3: one a previous build planted must still refuse for its 900 s. The device
  tombstone stays: it closes the race between a device sweep and the lift of a legacy refresh
  token. It is not the deleted-id marker (`deleted:device/…`, 365 d, flag 2): the tombstone
  refuses grants of a device authenticated before its sign-out and lets a later sign-in on the
  same id through; the marker refuses that later sign-in. Neither replaces the other, and with
  flag 2 off no marker exists (`tombstone_900s_key_unchanged`). Global and client epochs have no HTTP endpoint, to add no remote surface: an operator
  sets them ([docs/matrix-integration.md](docs/matrix-integration.md#epochs)), and the start-up
  sync of static clients sets a generic-class client's (next bullet). An unset epoch
  is none, never 0. Teardown's resolver (`resolve_refresh_token`) treats a refused refresh token as
  unknown, so revoking it tears nothing down. The comparisons made in Rust (a legacy access
  token, teardown) follow the scripts' rule to the millisecond. Pin:
  `e1_one_user_epoch_refuses_every_older_grant_of_the_user`,
  `e1_after_logout_all_a_new_sign_in_refreshes_at_once`,
  `the_epoch_comparison_is_at_or_before_to_the_millisecond`,
  `the_legacy_access_check_refuses_at_or_before_the_epoch_to_the_millisecond`,
  `the_teardown_resolver_refuses_at_or_before_the_epoch_to_the_millisecond`,
  `e1_a_client_epoch_refuses_that_clients_older_grants_only`,
  `e1_a_global_epoch_refuses_every_older_grant`, `a_legacy_token_older_than_an_epoch_is_refused`,
  `set_epoch_takes_redis_time_and_never_moves_earlier`,
  `the_scripts_name_the_epoch_keys_the_library_writes`,
  `a_tombstoned_device_or_user_refuses_rotation_and_replay`,
  `revoking_a_refresh_token_an_epoch_refuses_leaves_a_newer_grant_of_the_device`; mock stack:
  `e1_after_logout_all_older_grants_are_refused_and_a_new_sign_in_refreshes_at_once`,
  `e1_a_client_epoch_refuses_that_clients_older_grants_only`,
  `e1_a_global_epoch_refuses_every_older_grant`,
  `e1_a_user_tombstone_written_by_the_previous_build_still_refuses_refresh`.
- **A generic-class client's grants end with the configuration that justified them.** The
  start-up sync of `default_clients` (`DBClient::sync_static_clients`; the background prune
  runs it with an empty map) sets `epoch:client/{id}` before it overwrites or deletes a stored
  entry whose change `client_policy::grant_end` says ends grants: a generic client that is
  removed, that changes class in either direction, whose SET of `allowed_scopes` changes
  (order and repeats do not count, no list is the empty list, a widening counts), or whose
  registration stops allowing the refresh grant (`client_policy::registration_may_refresh`,
  the one place that decides it, also asked before a refresh token is issued; allowing it
  again ends nothing). Without it a
  generic grant outlives its client: a public client's refresh token keeps rotating at `/token`
  once the registration is gone (`authenticate_refresh_client` tolerates that), and after a class
  flip or a narrowed policy an old `oidc` grant keeps its scope, refreshes and is served at
  userinfo. Not part of the rule: `always_granted_scopes` (kept inside `allowed_scopes`), the
  secret, the redirect URIs, and any change to a Matrix-class client, whose removal leaves its
  Matrix sessions refreshing, as before. An entry that is missing or that this build cannot read
  sets no epoch: its class is unknown, and ending Matrix sessions is the worse error. The epoch
  comes BEFORE the write or the delete: a failure between the two leaves the old entry in place
  and the next start repeats it, while the other order could lose the change for good (the next
  start would see old equal to new). A restart with the configuration it left behind sets none,
  and a client id configured again keeps its epoch, so what was issued before stays refused and
  a sign-in after it works (a grant authenticated in the epoch's own millisecond is refused, so
  a test gives the new grant the next one). Each epoch is one `warn!` with `client_id`, `reason`
  (`removed`, `class_changed`, `scopes_changed`, `refresh_withdrawn`) and `epoch_ms`. Observe
  the epoch at `/token`,
  at userinfo and in the library: `compat::refresh` refuses an `oidc` grant before it reads any
  epoch. Never set the global or the user epoch from the sync. A test syncs through a
  `test_support` client, which tracks static clients in a set of its own, so it never ends the
  grants of a running stack's clients. Pin:
  `grants_end_when_a_generic_client_is_removed_reclassified_or_rescoped` (the rule, a table),
  `grants_end_when_a_generic_client_loses_the_permission_to_refresh` (the refresh rule, a
  table), `a_registration_may_refresh_unless_it_lists_grant_types_without_the_refresh_grant`,
  `a_grant_end_names_its_reason_for_the_log`,
  `a_restart_with_an_unchanged_configuration_sets_no_epoch`,
  `removing_a_generic_static_client_ends_its_grants`,
  `removing_a_matrix_class_static_client_sets_no_epoch`,
  `a_class_change_ends_the_grants_in_either_direction`,
  `a_change_of_the_allowed_scopes_ends_the_grants_and_nothing_else_does`,
  `a_missing_or_unreadable_stored_entry_sets_no_epoch`,
  `a_failed_epoch_write_leaves_the_old_entry_so_the_next_start_repeats_it`,
  `the_sync_logs_each_epoch_it_sets_with_the_client_and_the_reason`; at the endpoints:
  `a_restart_with_an_unchanged_configuration_keeps_a_generic_grant_working`,
  `an_older_generic_grant_is_refused_after_its_client_is_removed`,
  `an_older_grant_is_refused_after_a_class_change_in_either_direction`,
  `an_older_generic_grant_is_refused_after_the_allowed_scopes_change`,
  `an_older_generic_grant_is_refused_after_the_refresh_grant_is_withdrawn`,
  `a_restart_that_keeps_the_refresh_permission_keeps_a_generic_grant_working`,
  `removing_a_matrix_class_static_client_leaves_its_sessions_refreshing`.
- **No credential a client holds is stored in the clear** (I1): tokens, authorization codes,
  device and user codes, session identifiers (the login `session` cookie, the WebAuthn,
  account re-auth and device-approval ceremony ids, the `siwx_user` picker hint and the
  `acct_session` account session), the device-approval and account re-auth
  CAIP-122 nonces, client secrets and registration access tokens. Each appears in a key or value only as its SHA-256
  (`db::tokens::digest`); access tokens are keyed `at/{digest}`, refresh tokens are kept as
  digests in their grant, and the successor pair of a rotation is sealed under the previous
  refresh token (`db::seal`); no key or value holds a token, its body, or a refresh token's
  handle or secret. A client entry keeps the digests of its secret and registration access token
  (`ClientEntry::secret_matches` / `access_token_matches` compare digests in constant time, on
  every path: code exchange, refresh grant, `/client/{id}`), and `default_clients` are written
  digested. Each digest-keyed prefix, and the client entry's member names, differ from what an
  earlier build wrote, so a stored digest presented as a credential matches nothing; do not
  "unify" them. Entries an earlier build wrote are read for their remaining lifetime and used
  once: `token/{raw}` (lifted), `codes/`, `sessions/`, `device_codes/`, `user_codes/`,
  `caip122_nonce/`, `webauthn:challenge/`, `webauthn:link_challenge/`, and a plaintext client entry,
  upgraded atomically on first read without losing a field, its class and scope policy included
  (marked `TODO(remove one release after Phase 2b)`; plaintext clients live 30 days); and the own
  sessions `user:session/` (30 days) and `account_session/` (600 s), read, ended by the account
  page's sign-out and swept by prefix when the user's sessions are revoked (marked `TODO(remove`
  at `KV_USER_SESSION_PREFIX` and `KV_LEGACY_ACCOUNT_SESSION_PREFIX`). Accepted deploy
  residue: the previous build's consumed device-approval nonce keeps its user code for up to
  300 s after an upgrade, and the previous build's login sessions (with their signed-in flags)
  keep their raw keys until they expire (300 s), also after a sign-in on the new build, which
  writes no session; a spent session cannot sign in again. Not covered: the account page's
  CSRF token, kept in the value of the digest-keyed account session, which authorizes nothing
  without the session cookie; passkey credential ids
  (`webauthn:credential/{id}`, `webauthn:link/{id}`), which are public identifiers the server
  hands out in `allowCredentials`, not bearer credentials; a grant's `sid` (stored in the grant
  and as the key `idx:grants:sid/{sid}`), which every RP that holds the ID token receives and
  which ends a session only together with an ID token this provider signed; the back-channel
  outbox entries (`outbox:backchannel_logout`: a client id, the DID, the `sid` and the grant
  id, no credential; logout tokens are signed at delivery and never stored); and the login
  CAIP-122 nonce, a
  challenge kept in the value of the digest-keyed session, which authenticates nothing without
  the session id and a signature. Pin (mock stack, each scans the whole stack Redis):
  `no_token_the_client_holds_is_stored_in_the_clear`,
  `no_code_or_session_the_client_holds_is_stored_in_the_clear`,
  `no_client_secret_or_registration_token_is_stored_in_the_clear`, and for a generic-class
  client's own credentials (login session id, code, PKCE verifier, ID token, both token pairs,
  the static client's secret; the search is proved on planted strings)
  `no_credential_a_generic_client_holds_is_stored_in_the_clear`,
  `legacy_tokens_keep_working_after_the_upgrade`, `in_flight_codes_and_sessions_survive_the_upgrade`;
  unit: `a_stored_digest_presented_as_a_code_is_not_a_code`,
  `a_stored_digest_presented_as_a_credential_matches_nothing`,
  `every_client_authentication_compares_digests_of_what_is_presented`,
  `concurrent_first_reads_of_a_plaintext_client_all_authenticate_and_leave_one_digested_entry`,
  `an_upgrade_never_overwrites_an_entry_that_changed_since_it_was_read`,
  `an_upgraded_plaintext_entry_keeps_its_class_and_scope_policy`,
  `an_upgraded_plaintext_client_keeps_its_class_and_scope_policy`,
  `default_clients_are_stored_only_as_digests_and_authenticate`,
  `device_and_user_codes_are_stored_only_as_digests`, `ceremony_state_is_digest_keyed_and_taken_once`,
  `caip122_nonces_are_stored_by_digest_and_used_once`, `a_wrong_token_cannot_open_the_successor`,
  `the_sealed_value_names_neither_token_and_is_fresh_each_time`,
  `malformed_refresh_tokens_are_unknown_never_a_panic`.
- **Reuse is recognised and logged, never silently accepted** (I5). A refresh token whose
  handle names a live grant but that is neither `current_rt` nor the unused `previous_rt` is
  answered exactly like an unknown token and emits one `warn!` with the stable message
  `refresh token reuse detected` and the fields `security_event="refresh_token_reuse"`,
  `grant_fp`, `generation`, `client_id`, `grant_kind`, `branch`, `grant_revoked`
  (fingerprints only). The rest is the switch `reuse_revokes_grant`, read once at startup
  (`RedisClient::with_reuse_enforcement`). **Off** (the default, phase A): nothing is revoked
  (`grant_revoked=false`); storage per grant stays constant however long the chain. **On**
  (phase B): the rotation script that detected the reuse also deletes the grant, in the same
  atomic step, through `drop_grant` (an `oidc` grant queues its back-channel logout, the `sid`
  index entry goes) and drops its index entries; the event says `grant_revoked=true`; the answer
  stays the unknown-token answer; the Synapse device is never deleted and no device tombstone or
  deleted-id marker is planted (as with revoke under flag 1 off; flag 1 makes revoke delete the
  device, reuse does not follow it). The current holder of the grant is refused from then on, its access
  token at once and its refresh token at its next refresh: that is the point of enforcement. A
  replay of the previous token while its successor is unused is a lost response (I4), never
  reuse, so it never revokes. The switch stays off until the maintainers decide (D2: at least 30
  days of phase-A telemetry from Element Web and Element X, every reuse event explained, no
  unexplained single-holder event, H6). Pin:
  `h3_a_thousand_rotations_recognise_every_superseded_token_in_constant_storage`,
  `rotating_the_successor_counts_as_its_use_and_older_tokens_are_reuse`,
  `the_reuse_event_carries_its_fields_and_fingerprints_only`,
  `a_replay_an_hour_later_returns_the_same_pair_and_after_use_is_reuse` (the event at `/token`),
  `the_matrix_endpoint_logs_one_reuse_event_for_a_superseded_refresh_token` (the event at
  `/_matrix/client/v3/refresh`),
  `a_replay_returns_the_same_pair_until_the_new_access_token_is_used` (mock stack, switch off);
  `with_enforcement_off_reuse_leaves_the_grant_intact`,
  `with_enforcement_on_reuse_deletes_the_grant_and_never_the_device`,
  `with_enforcement_on_a_lost_response_replay_returns_the_same_pair_and_deletes_nothing`,
  `with_reuse_enforcement_a_superseded_token_at_the_token_endpoint_ends_its_grant`,
  `with_reuse_enforcement_the_matrix_endpoint_ends_the_grant_and_never_the_device` (in process:
  the shared mock stack runs one server with the default, which the mock-stack pins need),
  `reuse_enforcement_is_off_by_default_and_read_under_both_prefixes`.
- **Tokens of a build before the grant record keep working; nobody signs in again** (design 5.8).
  A legacy access entry stays readable until it expires (`check_access_token`'s read fallback,
  removed one release later). A legacy refresh token is lifted into a grant by one script the
  first time either refresh endpoint sees it (`lift_legacy_refresh_token`), with its client
  authenticated as for any refresh and its confidentiality decided by `client_is_confidential`;
  the `legacy_rt/…` pointer sends every later presentation through the rotation script as the
  grant's previous token. Legacy grace pointers are not read. Pin:
  `legacy_tokens_keep_working_after_the_upgrade` (mock stack; a real upgrade with
  `E2E_R1_STAGE=mint`/`check`), `a_legacy_refresh_token_is_lifted_once_and_its_replays_follow_the_same_rule`,
  `concurrent_presentations_of_one_legacy_token_converge_on_one_pair`,
  `a_legacy_token_that_may_not_be_lifted_stays_untouched`,
  `a_legacy_refresh_token_is_lifted_for_its_own_client_with_its_confidentiality`,
  `the_matrix_endpoint_lifts_a_public_clients_legacy_token_but_not_a_confidential_ones`,
  `a_lifted_legacy_token_is_resolved_and_revoked_like_its_grants_previous_token`.
- **A replay of the immediately previous refresh token returns the same successor pair if, and
  only if, the successor is unused** (I4). Both refresh endpoints run the one rotation script
  (`RedisClient::rotate_refresh_token`), so concurrent refreshes of one token all get the same
  pair and leave one live chain. The successor counts as used once its access token is first
  accepted by introspection or `/userinfo`, or once its refresh token rotates; after that the
  replay is reuse, answered like an unknown token (`invalid_grant` at `/token`, `M_UNKNOWN_TOKEN`
  at `/_matrix/client/v3/refresh`). Presenting the access token of an `oidc` grant counts as its
  use even where the route then refuses it (introspection, the Matrix bearer routes): a later
  replay of the previous refresh token is reuse, and with `reuse_revokes_grant` on it revokes the
  grant; only the holder of the access token can cause this. No timer decides it: the decision
  reads grant state, never a clock. A replay whose successor was rotated away or whose grant was
  revoked is refused the same way. At `/token` the replay is also bound to the client (next
  invariant); the Matrix endpoint carries no client and cannot bind it to one. Pin (mock stack):
  `concurrent_refreshes_at_the_token_endpoint_converge_on_one_pair`,
  `concurrent_refreshes_at_the_matrix_endpoint_converge_on_one_pair`,
  `a_replay_returns_the_same_pair_until_the_new_access_token_is_used`,
  `a_replay_after_more_than_a_minute_still_returns_the_same_pair`; unit:
  `a_replay_an_hour_later_returns_the_same_pair_and_after_use_is_reuse`,
  `a_replay_whose_successor_has_been_rotated_or_revoked_is_refused`,
  `a_replay_is_bound_to_the_client_too`, `a_matrix_refresh_replay_needs_its_successor_live`,
  `concurrent_rotations_of_one_token_converge_on_one_pair`.
- **A refresh token is bound to the client it was issued to, through the helpers the code
  exchange uses too.** `oidc::authenticate_code_client` (strict) and
  `oidc::authenticate_refresh_client` (tolerates an expired registration) share
  `check_named_client`, `check_client_secret` and `client_is_confidential`, so the grants cannot
  drift: a request that names another client (`client_id` in the form or the Basic user name) is
  `invalid_grant`; a confidential client (registered `token_endpoint_auth_method` other than
  `none`, or none while `require_secret`) must present its secret, else `invalid_client`, a 401
  (RFC 6749 §5.2, with `WWW-Authenticate: Basic` after a Basic attempt). The replay of a lost
  response is bound to the grant's client like a rotation. Provisional, recorded in docs/matrix-integration.md: a public
  client may omit `client_id`; a token whose client registration is gone (30 days without a use, or removed)
  keeps refreshing unless the request names another client or presents a secret; the one exception
  is a generic-class static client, whose grants end when it is removed (the epoch bullets above).
  `POST /_matrix/client/v3/refresh` carries no client identity, so it refuses a confidential
  client's refresh token exactly like an unknown token, leaving it untouched for `/token`; the
  grant records at issuance whether its client is confidential, by the same rule
  (`client_is_confidential`, the only place that decides it). At `/token` the client is
  authenticated before the rotation script runs (RFC 6749 order), so a superseded token presented
  with a wrong secret is `invalid_client`, not the unknown-token answer. Read the
  `Authorization` header with `HeaderMap::typed_get`, never as two typed-header extractors, which
  reject each other's scheme and turn every request that has the header into a 400. A Basic user
  name and password are form-urldecoded before they are compared (RFC 6749 §2.3.1: a secret with
  a space, `+` or `%` arrives escaped); a Bearer token is taken as sent. Pin: unit
  `a_refresh_token_is_refused_to_a_client_it_was_not_issued_to`,
  `a_confidential_client_must_authenticate_to_refresh`,
  `a_public_client_refreshes_with_or_without_naming_itself`,
  `an_unset_authentication_method_follows_require_secret`,
  `a_token_outlives_its_clients_registration_but_not_its_binding`,
  `a_replay_is_bound_to_the_client_too`, `a_basic_header_names_the_client_like_the_form_does`,
  `basic_credentials_are_form_urldecoded_before_they_are_compared`,
  `a_plain_basic_secret_and_a_bearer_token_are_taken_as_sent`,
  `the_code_exchange_and_the_refresh_grant_authenticate_clients_identically`,
  `a_grant_records_its_client_as_confidential_exactly_when_token_demands_a_secret`,
  `invalid_client_is_a_401_and_every_other_token_error_a_400`; mock stack:
  `a_refresh_token_is_refused_to_another_client`, `a_confidential_client_must_authenticate_to_refresh`,
  `a_public_client_refreshes_without_client_credentials`,
  `a_basic_authorization_header_authenticates_the_code_exchange`,
  `the_matrix_endpoint_refuses_a_confidential_clients_refresh_token` (unit and mock stack).
- **A static client never expires; a dynamic client lives 30 days from its last use.** Every
  start makes the static clients in Redis equal `default_clients` (`sync_static_clients`): each
  is written with no TTL and its id recorded in `clients:static`, and each recorded id the map no
  longer names is deleted. With no `default_clients` that prune runs in the background and is
  retried until it succeeds once, so start-up still needs no Redis. `set_client` decides the
  lifetime on the key as it is, in one script, so an update never gives a static client a TTL,
  and the first-read upgrade of a plaintext entry keeps the expiry the entry had. A dynamic
  client's lifetime is restored by `touch_client` after an authorization request, an accepted
  code or device-code exchange, an accepted refresh at either endpoint (a replay included) and a
  userinfo call. A code or device-code exchange, a refresh and userinfo touch the client the
  code, grant or token belongs to, never one the request names. `authorize` is the one
  exception: it has no grant yet, so it touches the client its request names, once the request
  passed every check (the redirect URI exactly as registered included), so that a sign-in begun
  in the client's last minutes can finish. Whoever knows a dynamic client's id and one of its
  registered redirect URIs can therefore keep that registration from lapsing; it gives them
  nothing else, since registration is open anyway. The touch extends only a key that has a TTL,
  never changes the answer, and a failure is a `warn!` naming the client. Pin:
  `static_clients_never_expire`,
  `touching_extends_a_dynamic_client_and_never_a_static_one`,
  `rewriting_a_client_keeps_a_static_client_without_expiry`,
  `an_upgraded_plaintext_static_client_keeps_no_ttl`,
  `updating_a_static_client_leaves_it_without_an_expiry`,
  `an_accepted_refresh_extends_a_dynamic_client`, `a_refused_refresh_extends_no_client`,
  `a_successful_refresh_extends_a_dynamic_client` (the Matrix endpoint),
  `a_code_exchange_extends_a_dynamic_client`, `a_device_code_exchange_extends_a_dynamic_client`,
  `an_authorization_request_extends_the_client_it_names_only_once_accepted`,
  `a_successful_userinfo_call_extends_a_dynamic_client`,
  `a_failed_lifetime_extension_is_logged_at_warn_with_the_client_id`,
  `a_prune_that_fails_is_retried_until_it_succeeds`; mock stack:
  `a_static_client_has_no_ttl_and_still_authorizes`,
  `a_dynamic_client_near_the_end_of_its_lifetime_is_extended_by_its_next_use`.
- **A token-store fault is a retryable 503 `M_UNKNOWN` at the Matrix routes, never
  `M_UNKNOWN_TOKEN`**, which a Matrix client takes for "signed out" (it clears its crypto store):
  `POST /_matrix/client/v3/refresh` and the device-deletion routes (`username_from_bearer`
  returns the store error instead of folding it into "unknown"). Pin:
  `a_store_fault_at_the_matrix_refresh_endpoint_is_a_retryable_503`,
  `a_store_fault_on_a_bearer_route_is_a_retryable_503`.
- **A server-side fault at `POST /token` is a 503 `temporarily_unavailable` with `Retry-After`
  and no `errcode`, never a 4xx.** Element Web (matrix-js-sdk) ends the session on any 4xx from
  the token endpoint and on any error body with an `errcode`, 5xx included; it retries every
  other failure. `TokenEndpointError` renders `ServiceUnavailable` and `Other` (a store error,
  a dependency) this way, and the body names no internal error. The one 500 is a signer's
  refusal of the token (`signing_backend = socket`): `server_error` without `Retry-After`, no
  `errcode`, because a retry fails the same way. A refresh whose rotation
  committed before the fault gets the same pair on the retry (I4). Pin:
  `a_store_fault_at_the_token_endpoint_is_a_retryable_503_without_an_errcode`,
  and for a refusal that is not a fault, `a_device_code_approved_before_an_epoch_is_invalid_grant`
  (`IssueRevoked` is `invalid_grant` in both the code and the device-code grant).
- **A device code keeps the lifetime it was issued with** (RFC 8628 §3.2). Every write after
  issuance (a poll, an approval, a denial) goes through `update_device_code`, one script: no
  write extends a pending code, none writes back a code that expired since it was read (a plain
  `SET` would leave it with no expiry), and it answers whether it wrote. A decided code keeps at
  least `DEVICE_CODE_DECIDED_GRACE_SECS` (two poll intervals), so the device collects an
  approval made in the code's last seconds; a decided code can no longer be approved, so the
  grace opens nothing. An approval is reported only once it is stored, and a poll whose code
  expired since it was read answers `expired_token`. The user code is written once. Pin:
  `polling_a_device_code_never_extends_its_lifetime`,
  `a_device_code_update_keeps_its_expiry_and_never_revives_an_expired_code`.
- **In delegated-auth mode the Matrix side acts on Matrix credentials only; an `oidc` grant (a
  generic-class client's) is not one.** Introspection answers `{"active": false}` for its access
  token (the endpoint exists only in that mode); the bearer routes (`logout`, `logout/all`,
  `DELETE /devices/{id}`, `POST /delete_devices`) answer 401 `M_UNKNOWN_TOKEN` and tear nothing
  down; `POST /_matrix/client/v3/refresh` answers its refresh token like an unknown token before
  any script runs and leaves the grant current for `POST /token` (a legacy refresh token the lift
  would turn into an `oidc` grant is refused the same way). One function decides, an exhaustive
  `match` over the grant kind (`grant::is_matrix_credential`: `matrix_device`, `service` and a token
  with no grant record are Matrix credentials), so a new `GrantKind` must be placed there, and any
  other decision on a kind or class is an exhaustive `match` too, never a `== Generic` deny-list.
  The bearer routes ask it through `CompatState::acts_on`, which holds the refusal back unless
  `delegated_auth` is set (`CompatState::new`, from `oidc::delegated_auth_enabled`): generic mode,
  where every client holds `oidc` grants, keeps the behaviour its tests pin. `/oauth2/revoke`
  (`Grants::Any`), `/token`, `/userinfo` and `/end_session` still serve `oidc` grants, and a store
  fault on these paths stays the retryable 503 (introspection: 500). Pin:
  `an_oidc_grant_cannot_drive_the_matrix_bearer_routes`,
  `a_matrix_session_still_drives_the_bearer_routes_in_a_delegated_deployment`,
  `without_delegated_auth_the_matrix_routes_still_serve_an_oidc_grant`,
  `revocation_still_ends_an_oidc_grant_in_a_delegated_deployment`,
  `the_matrix_refresh_endpoint_leaves_an_oidc_grants_refresh_token_alone`,
  `a_store_fault_where_an_oidc_grant_is_refused_is_a_retryable_503`,
  `the_routes_refuse_other_relying_parties_exactly_when_auth_is_delegated`,
  `only_the_access_token_of_an_oidc_grant_is_inactive`,
  `the_handler_answers_inactive_for_an_oidc_grant_and_active_for_the_rest`,
  `a_generic_clients_tokens_are_refused_by_the_matrix_side_and_rotate_at_the_token_endpoint`.
- **Never infer token validity from Synapse**: it caches introspection for two minutes. Our
  introspection answer is the authority.
- **No device-id recycling.** Sign-in upserts a fresh `SIWX_…` id and never deletes. Pin:
  `h2_sequential_signins_mint_distinct_device_ids` (mock stack).
- **A device is named only when a sign-in creates it**, after the OAuth client
  (`client_name`, else `client_id`), never a fixed brand. Synapse's `upsert_device`
  overwrites an existing device's name whenever one is sent, so the upsert never carries
  a name, and only a device it created (201) is then named via
  `update_device_display_name`. Pin:
  `upsert_names_only_a_device_this_sign_in_creates`,
  `a_client_supplied_device_that_exists_keeps_its_name`,
  `sign_in_names_a_new_device_after_the_registered_client`.
- **Every grant issued with an ID token has its own random `sid`, and every ID token carries
  it** (I8). The `sid` is 22 random base62 characters (`tokens::new_session_id`), never derived
  from the grant handle, a token or the device id; `idx:grants:sid/{sid}` names the grant for
  exactly the grant's lifetime (issue and rotation set both TTLs; every script that deletes a
  grant goes through the one Lua helper `drop_grant`, which drops the index entry and is where
  back-channel logout enqueues). A `service` grant has none, and a grant issued before `sid`
  existed (or lifted from a legacy token) never gets one: a refresh response has no ID token,
  so no RP could learn it. Pin: `every_grant_with_an_id_token_has_its_own_random_sid`,
  `the_sid_index_lives_and_dies_with_its_grant`,
  `the_scripts_name_the_sid_index_the_library_reads`,
  `every_id_token_carries_the_sid_of_its_grant`.
- **RP-initiated logout (`/end_session`) checks everything before it ends anything, ends
  exactly the grant the hint's `sid` names, and never deletes a Matrix device.** The
  `id_token_hint` must be an ID token this provider signed (live or retired key, by `kid`,
  over the received bytes, `alg` ES256 only, `iss` this provider; expiry not checked); a
  `client_id` must be its audience; the grant must belong to the hint's `aud` and `sub`; a
  `post_logout_redirect_uri` is honoured only when registered for that client, matched exactly
  through the one helper `oidc::post_logout_redirect_uri_is_registered`, with `state` appended.
  Any refusal is a 400 that ends nothing and never redirects (no open redirect); a store fault
  is a 503. Pin: `end_session_deletes_exactly_the_grant_its_hint_names_and_never_a_device`,
  `end_session_redirects_only_to_an_exactly_registered_uri_with_state`,
  `end_session_refuses_a_foreign_or_tampered_hint` (mock stack);
  `an_id_token_hint_verifies_with_the_live_or_a_retired_key_expired_or_not`,
  `a_tampered_foreign_unsigned_or_misissued_hint_is_refused`,
  `post_logout_redirect_uri_matching_is_exact`,
  `end_session_ends_the_named_oidc_grant_and_redirects_with_state`,
  `end_grant_by_sid_deletes_exactly_the_named_grant_of_its_client_and_did`,
  `a_store_fault_while_ending_the_grant_or_reading_the_client_is_a_503`,
  `registration_stores_and_echoes_post_logout_redirect_uris_and_refuses_a_fragment`,
  `discovery_advertises_the_end_session_endpoint`.
- **Every active deletion of an `oidc` grant sends its RP a back-channel logout token, through a
  durable outbox, and never blocks the request that deleted it** (OpenID Connect Back-Channel
  Logout 1.0). `drop_grant` queues the entry (client, `sub`, `sid`, grant id) in
  `outbox:backchannel_logout` in the same script as the deletion: RFC 7009 revocation of the
  refresh token, `/end_session`, a rotation refused for an epoch or for inactivity or absolute
  expiry (the script deletes the grant then), revocation of all of a user's grants
  (`logout/all`, deactivation, erasure), and a reuse event while `reuse_revokes_grant` is on. A grant whose key simply expires runs no script and
  sends nothing (nothing observes it, and the RP's refresh token expired with it); an epoch that
  only refuses an access token deletes nothing and sends nothing until a rotation deletes the
  grant. A `matrix_device` or `service` grant never sends one (Synapse is not an RP here), so
  discovery advertises `backchannel_logout_supported` / `_session_supported` in generic mode
  only. The worker (`backchannel::Worker`, one per instance) claims entries under a lease
  (atomic, so instances never deliver one twice at once), signs a fresh token per attempt (ES256
  with the live key and its `kid`, raw r||s, header `typ` `logout+jwt`; claims `iss`, `aud` =
  client id, `iat`, `exp` = `iat` + 120 s, a random `jti`, `sub` = the DID, `sid` when the grant
  has one, `events`; never a `nonce`) and POSTs `logout_token=…`; 200 and 204 are success,
  anything else is retried with exponential backoff, five attempts in all, then dropped with a
  `warn!` naming the client and the grant fingerprint, never the URI or the token. A token that
  cannot be signed (the `socket` signer down) is not an attempt: nothing is sent, the entry stays
  leased unchanged and is claimed again when the lease ends. A client that
  requires a `sid` gets no token for a grant without one. D4 (provisional): with
  `backchannel_logout_required_for_refresh`, generic-mode registration refuses a client that may
  refresh without a `backchannel_logout_uri`. Pin:
  `every_active_deletion_of_an_oidc_grant_queues_one_logout_entry`,
  `the_outbox_leases_retries_and_completes_an_entry`,
  `drop_grant_names_the_outbox_the_worker_reads`,
  `with_enforcement_on_reuse_deletes_the_grant_and_never_the_device` (reuse),
  `the_logout_token_has_the_spec_header_claims_and_a_raw_signature`,
  `the_worker_delivers_retries_a_failing_rp_then_drops_it_with_a_warning`,
  `the_d4_switch_requires_a_backchannel_uri_from_a_client_that_may_refresh`,
  `discovery_advertises_backchannel_logout_only_in_generic_mode`; generic-mode server and stub RP:
  `revoking_a_refresh_token_sends_the_rp_a_verifiable_logout_token`,
  `end_session_sends_a_logout_token_for_the_grant_it_ends`,
  `a_failing_rp_is_retried_a_bounded_number_of_times_then_dropped`,
  `discovery_advertises_back_channel_logout_with_sessions`.
- **A `backchannel_logout_uri` passes the SSRF guard at registration and at every delivery**
  (`backchannel::UriGuard`; registration stays open, D3). No fragment; `https`; every address the
  host resolves to outside the refused classes of `backchannel::refused_class` (unspecified,
  loopback, RFC 1918 and RFC 4193 private, CGNAT, link-local including the cloud metadata
  address, multicast, reserved; IPv4 inside IPv6, mapped, compatible or NAT64, judged as IPv4).
  Delivery connects only to the addresses it checked (the HTTP client is pinned to them, so a
  second DNS answer cannot slip in), through no proxy, following no redirect, with timeouts of a
  few seconds, and ignores the response body. A refused URI is a 400 `invalid_client_metadata`
  at registration and client update, and at delivery the entry is dropped without a connection.
  Only a host on the operator's `backchannel_logout_allowed_hosts` skips the address check (and
  may use `http`); the fragment rule still applies. Pin:
  `the_address_classifier_refuses_every_internal_class`,
  `the_uri_guard_checks_scheme_fragment_and_every_resolved_address`,
  `delivery_connects_only_to_a_checked_or_listed_host_and_follows_no_redirect`,
  `delivery_connects_only_to_the_checked_address_never_a_second_resolution`,
  `delivery_uses_no_proxy_even_when_the_environment_names_one` (a child process of the test
  binary carries the proxy variables),
  `registration_stores_backchannel_logout_metadata_and_refuses_an_unsafe_uri`;
  generic-mode server and stub RP:
  `a_uri_on_a_refused_address_is_refused_at_registration_and_never_delivered_to`.
- **siwx-oidc's own sessions are digest-keyed and end with the user's sessions.** The
  `siwx_user` picker hint (`siwx_user/{digest}`, 30 days) and the `acct_session` account session
  (`acct_session/{digest}`, 600 s) are stored under the digest of the cookie value, and each is
  indexed under the digest of the canonical DID (`idx:own_sessions/{digest}`, a sorted set scored
  by expiry) in the same script that writes it. `logout/all`, deactivation and erasure end every
  own session of the DID through that index (`revoke_own_sessions`; a `did:pkh` address in any
  case is the same user); the account page's **Sign out** (`POST /account/sign_out`) ends only
  this browser's two sessions and clears both cookies. `/end_session` leaves the hint alone: it
  ends an RP's grant, and the hint authorizes nothing. The lookup reads the digest key and then
  the legacy key with two `GET`s, never one `MGET`, so a store fault is an error and not a miss.
  Enumeration safety is unchanged (see "Passkeys"). Pin:
  `own_sessions_are_keyed_by_the_digest_of_the_token`, `a_legacy_own_session_is_read_and_ended`,
  `revoking_own_sessions_ends_every_session_of_the_did_and_no_other`; mock stack:
  `no_own_session_the_client_holds_is_stored_in_the_clear`,
  `logout_all_ends_every_own_session_of_the_user`,
  `deactivation_ends_every_own_session_of_the_user`, `erasure_ends_every_own_session_of_the_user`,
  `account_sign_out_ends_this_browsers_account_session_and_picker_hint`.
- **A sign-out never reports success while revoking nothing.** `logout` and `logout/all` answer a
  token-store fault (reading the bearer, revoking the tokens, ending the own sessions) with the
  retryable 503 (`M_UNKNOWN`) of the refresh and device-deletion routes. A failed `logout`
  deletes nothing as a last resort: a deleted access token would turn the client's retry into a
  no-op while the device's refresh token lived on. For the same reason `logout/all` ends the
  own sessions FIRST, then the Synapse devices (best-effort), and revokes the grants, and with
  them the bearer, LAST: a fault ending the own sessions revokes no grant, so the retry with the
  same bearer runs the whole sign-out again. Residual: a fault in the grant sweep after it wrote
  the user epoch (a Redis script does not roll back) is a 503 whose retry is the 200 no-op; the
  own sessions are already ended and the epoch refuses every grant of the user, but grants the
  sweep did not reach stay stored until their TTL, and an OIDC one sends its back-channel logout
  token only when its RP next refreshes. RFC 7009 revocation keeps its best-effort fallback and
  its 200. The account page's sign-out answers a fault with 503 too (`oidc::store_unavailable`).
  Pin: `a_store_fault_during_logout_is_a_retryable_503_and_the_retry_tears_down`,
  `a_store_fault_during_logout_all_is_a_retryable_503`,
  `a_logout_all_retry_after_an_own_session_fault_ends_the_own_sessions_and_the_grants`.
- **`/oauth2/revoke` deletes a device only under flag 1.** With
  `SIWXOIDC_REVOKE_DELETES_DEVICE` off (the default) only explicit sign-out (`logout`, MSC4191
  `device_delete`) deletes a device; revoke is `TeardownPolicy::TokensOnly`. With it on, a
  revoke of a Matrix-credential grant ends the session including its device (MAS parity; other
  grant kinds stay tokens-only), and every teardown is strict: Synapse delete, then the
  deleted-id marker, then revoke; a transient Synapse failure is a 503 that revokes nothing,
  a 404 counts as deleted, a 403 revokes and logs at error. A caller that gives up on the 503
  (another device's session manager, the account page) leaves the device deleted and its grant
  live; the owner's client then refreshes fine and Synapse answers `M_UNKNOWN_TOKEN`. Flag 1
  requires `SIWXOIDC_REFUSE_DELETED_DEVICE_IDS` (flag 2): a client that proposes its device id
  again would get the deleted id recreated, the recycling Synapse cannot do cleanly, so the
  server refuses to start with flag 1 on and flag 2 off. `logout/all` never deactivates the
  account. Pin: `teardown_policy_only_deletes_device_on_explicit_signout`,
  `h1_revoke_does_not_delete_device_but_logout_does` (both flag states),
  `config_flag1_without_flag2_refuses_to_start`,
  `h4b_replay_forced_recovery_escapes_each_revoke_no_wedge`,
  `logout_all_invalidates_all_sessions_without_deactivating`.
- **A deleted device id is never recreated (flag 2).** With
  `SIWXOIDC_REFUSE_DELETED_DEVICE_IDS` on, every siwx-oidc delete path plants
  `deleted:device/{localpart lowercased}/{device_id}` (the delete time, TTL
  `SIWXOIDC_DELETED_DEVICE_MARKER_TTL_SECS`, 365 d) after Synapse deleted the device and before
  the revoke; a marker that cannot be written is the retryable 503 with nothing revoked. A
  Matrix-class sign-in that proposes a marked id is refused: `sign_in` redirects with
  `error=invalid_scope` and the bound `state`, the device-code poll answers 400
  `invalid_scope` and then `access_denied`. The other `sign_in` refusals become redirects too
  (`access_denied`, `temporarily_unavailable`). A client that pins a stable device id must
  handle the refusal with a fresh id and a fresh store before flag 2 goes on (agents:
  `AuthError::is_device_refused`). Off: nothing is planted, a deleted id is recreated as before.
  Pin: `marker_planted_on_every_delete_path_flag2_on`, `marker_not_planted_flag2_off`,
  `sign_in_refuses_deleted_device_id_redirect_invalid_scope_with_state`,
  `device_code_poll_refused_400_invalid_scope_and_code_denied`, `ss4_all_flags_off_is_inert`.
- **The device reaper deletes only what no client can use (flag 3).** With
  `SIWXOIDC_DEVICE_REAPER_ENABLED` on, one instance per interval (lease `device_reaper:lease`)
  deletes a device only when its account is not spared, Synapse's `last_seen_ts` is not NULL
  and older than the refresh lifetime (90 d) plus a margin, and the device has no live grant
  (one `EXISTS`, never `SMEMBERS`, `SCAN` or `KEYS`). It starts as a dry run. A client that
  loops on refused requests keeps refreshing its grant, and each refresh renews the 90 d: such
  a grant (Element: unbounded while the app loops) has no device row, so the reaper never sees
  it. Pin: the planted-case table in `src/device_reaper/tests.rs`,
  `ss4_reaper_planted_cases_on_mock_stack`.
- **Revocation keys on the username** (the localpart: a grant's `username`, a legacy entry's
  `TokenMetadata.username`), not the raw DID.

### Passkeys ([docs/passkeys.md](docs/passkeys.md))

- **Enumeration safety.** The picker is scoped only by the opaque `siwx_user` token; a forged,
  guessed or expired token is a Redis miss and yields usernameless login with zero credential
  ids. Never accept a client-supplied DID or identifier as the scope. Accepted and documented:
  anyone who mints a hinted device code learns, from `GET /device/verify`, whether that account
  has a passkey (and whether it exists, which `GET /resolve?mxid=` already says); the hint
  itself never scopes a picker. Pin:
  `forged_user_cookie_yields_usernameless_empty_allow_credentials`,
  `a_did_shaped_forged_user_cookie_yields_usernameless_empty_allow_credentials`,
  `user_session_create_lookup_roundtrip_and_forged_miss`.
- **`webauthn:by_did` is advisory**; `get_passkeys_for_did` self-heals by scanning. Pin:
  `get_passkeys_for_did_scan_fallback_equals_index`.
- **Only `VerifyError::UnknownCredential` becomes a 401** with the `unknown_credential`
  discriminator, and only that triggers `signalUnknownCredential`. Pin:
  `unknown_credential_maps_to_401_discriminator`, `other_verify_error_stays_internal_error`.
- **`/webauthn/register/finish` is create-only.** `register_finish` stores the passkey with an
  atomic set-if-absent (`set_nx_raw_guarded`) before the `by_did` index and the mirror; never a
  plain SET there, and never an index or mirror write before it. An id that already has a
  stored passkey or `webauthn:link/*` state is refused with a fixed 400 and nothing changes; the
  check only reads the link namespace. With the credential store enabled, the mirror inserts or
  replaces, so `credential_store::shared_store_holds` runs first and an id the store holds is
  refused the same way; a failed lookup fails the registration, never skips the check. Pin:
  `registering_an_existing_credential_id_is_refused_and_the_stored_blob_is_unchanged`,
  `registering_an_id_with_existing_link_state_is_refused`,
  `a_credential_id_held_only_by_the_shared_store_is_refused` (runs itself in a child process
  with the flag on), `an_already_registered_credential_id_renders_400_with_a_fixed_body`.
- **No server-side method prediction.** The login page does not grey out a method from a server hint.
  One exception: the `/device` page for a code that names its account (`login_hint`) hides the
  passkey button when that account has no passkey (`passkey_offered`), the product owner's
  decision, with the expected account given by the requester. It only hides a button; the
  approval is checked against the account either way, and when the server cannot tell the button
  stays.
- **The device page's passkey scan is bounded, concurrent callers included.** `GET
  /device/verify` is unauthenticated and the account is the requester's input, so `device_lookup`
  computes the answer once per code (`device_passkey_offer/{user code digest}`, never a field of
  the device code entry, which an approval rewrites) and reads the DID's passkeys through
  `credential_store::did_has_credential_bounded`: at most one `KEYS webauthn:link/*` and
  `KEYS webauthn:credential/*` scan per DID per ten minutes when the scan completes (a failing one
  at most once per 30 s; none while the aqua-auth store fails), however many requests arrive at once.
  The caller claims the scan BEFORE running it, with one atomic `SET webauthn:no_passkey/{sha256(did)}
  scanning NX EX` (read after the `by_did` index); never read first and write the marker after the
  scan, which lets every concurrent caller scan. A caller that loses the claim answers from the
  marker: `1` is no passkey, `scanning` is `PasskeyCheck::Unknown`, which `device_lookup` answers
  as "the button stays, nothing kept for the code". The winner replaces the marker with `1` when
  the scan finds none and deletes it when the scan finds a passkey (the back-filled index answers
  next). A scan that fails or skipped a failed read answers `Unknown` and keeps its claim until it
  expires (30 s), as does a claim abandoned by a dropped request, so a failing scan repeats at most
  once per 30 s per DID. Other callers of `get_passkeys_for_did` are unchanged. Pin:
  `concurrent_checks_of_one_did_run_exactly_one_scan`,
  `a_scan_in_progress_is_cannot_tell_and_scans_nothing`,
  `a_look_up_during_another_requests_scan_keeps_the_button_and_stores_nothing`,
  `a_did_with_no_passkey_is_scanned_once_per_window`, `a_did_with_a_passkey_plants_no_marker`,
  `the_passkey_answer_for_a_code_is_computed_once`,
  `a_passkey_answer_the_server_cannot_give_is_not_kept`.
- **A link overrides the derived DID**, for every reader (`credential_identity`); the credential
  store mirror never writes `webauthn:link/*`. Pin: `a_link_still_overrides_the_derived_did`,
  `mirroring_never_writes_the_link_namespace`.

### `/resolve`, userinfo and admin tokens

- **`/resolve` answers exactly four fields** (`did`, `mxid`, `exists`, `attested`). Adding one
  breaks the "nothing a caller could not compute" argument for leaving it unauthenticated.
  Pin: `a_successful_lookup_returns_all_four_keys_with_null_where_unknown` (mock stack).
- **`exists` means an ACTIVE account.** A deactivated or erased account answers `exists: false`,
  decided by `query_user`, because Synapse keeps those `users` rows and `is_localpart_available`
  reports them as taken for good. Nothing else is read from such an account: `did` is `null` on
  the `?mxid=` path and `attested` is `false`. That deactivation bit is the one deliberate
  exception to "nothing a caller could not compute": the public profile route still serves a
  plain deactivation's profile, so a caller reading both can tell it from "never existed". A
  failed `query_user`, or a localpart reported taken that has no user, is a 502, never an
  answer. Pin: `a_deactivated_account_resolves_as_not_existing_by_mxid`,
  `a_failed_activity_check_is_a_502_never_a_guess`,
  `deactivated_and_erased_accounts_resolve_as_not_existing` (mock stack).
- **`/resolve` never guesses.** A probe failure is a 502 with whatever was resolved; no Synapse
  or server name is a 503; a repeated parameter is a 400 in the error envelope. Pin:
  `an_unreachable_homeserver_is_a_502_never_a_guessed_mxid`,
  `a_standalone_deployment_degrades_with_503_never_500`,
  `a_repeated_query_parameter_is_rejected_with_the_documented_error_envelope`.
  Rate limiting belongs in the reverse proxy, not in-process.
- **`/resolve` refuses a `did` no sign-in could accept, with a 400 before any probe**
  (`resolve::check_did`: the sign-in parsers minus the signature, run on `canonicalize(did)`).
  Never stricter than sign-in and never narrowed to `supported_did_methods`; a false reject is
  the worse failure. Pin: `a_value_that_is_not_a_did_is_rejected_before_any_probe`,
  `a_value_that_is_not_a_did_is_rejected_without_asking_the_homeserver`,
  `valid_dids_still_resolve_in_every_spelling_the_lookup_honours` (live).
- **`io.inblock.mxid` in userinfo is omitted, never `null`**, is read from `TokenMetadata`
  (never re-derived), and appears in the JSON and signed-JWT variants alike. Pin:
  `without_a_matrix_server_name_the_claim_is_omitted_not_null`,
  `the_claim_name_on_the_wire_is_io_inblock_mxid`, `the_signed_jwt_variant_carries_the_claim_too`,
  `a_token_without_a_recorded_localpart_omits_the_claim_rather_than_deriving_one`.
- **`io.inblock.mailbox` in userinfo is omitted, never `null`, and every condition is checked
  where it is issued** (`client_policy::mailbox_claim`, the one place that decides and, through
  `mailbox_for`, builds it): the token belongs to an `oidc` grant and its client is generic-class
  now, the grant's scope has `io.inblock.mail` and the client may still have it, the recorded
  localpart is the opaque one derived from the token's DID, and `mail_domain` is set. Any other
  grant kind, a legacy token with no grant, and a grant kind added later get no claim. It is
  built from the recorded localpart and never re-derived. Pin: `mailbox_claim_opaque_only`,
  `the_mailbox_claim_needs_every_condition`, `the_mailbox_claim_decision_needs_every_condition`,
  `the_signed_jwt_variant_carries_the_mailbox_claim`.
- **The mailbox claim carries only a 16-character lowercase base36 localpart**
  (`client_policy::is_opaque_localpart`, checked next to the derivation check in `mailbox_for`).
  A mail server accepts a mailbox name of any case and length, so this provider is the only gate
  on the address. The shape is stated apart from `mxid::localpart_for`, so that changing one
  without the other removes the claim instead of changing the address. Pin:
  `only_sixteen_lowercase_base36_characters_are_an_opaque_localpart`,
  `every_localpart_the_derivation_produces_passes_the_mailbox_gate`, and one test per malformed
  form: `an_upper_case_localpart_gets_no_mailbox_claim`,
  `a_15_character_localpart_gets_no_mailbox_claim`,
  `a_17_character_localpart_gets_no_mailbox_claim`, `the_legacy_localpart_gets_no_mailbox_claim`,
  `a_localpart_with_non_base36_characters_gets_no_mailbox_claim`.
- **Userinfo never carries `email`.** A mail server that finds no mailbox claim may fall back to
  the standard `email` claim, so an `email` in any userinfo response would let that token open a
  mailbox. The only address claim is `io.inblock.mailbox`. Pin:
  `userinfo_never_carries_an_email_claim` (both client classes, the JSON and the signed response,
  every combination of the scopes a client can request).
- **Userinfo answers a token it cannot use with 401 and `WWW-Authenticate: Bearer
  error="invalid_token"`** (`CustomError::InvalidToken`): an unknown or expired token, a refresh
  token, an authorization code, a token an epoch refuses, or the token of a client that is gone.
  A 400 reads to a resource server as a fault in its own request, and a mail server may retry it
  as a temporary failure. A request with no token at all stays a 400, and no other error gains a
  Bearer challenge. Pin: `an_unknown_token_is_an_invalid_token`,
  `an_expired_token_is_an_invalid_token`, `a_refresh_token_is_an_invalid_token`,
  `a_token_whose_client_is_gone_is_an_invalid_token`,
  `a_request_without_a_token_is_still_a_bad_request`,
  `an_invalid_token_is_a_401_with_the_rfc_6750_challenge`,
  `no_other_error_carries_a_bearer_challenge`.
- **`io.inblock.resolve_endpoint` in discovery is read by an Element Web patch**; it is advertised
  only when `/resolve` can answer; account management likewise, and the device grant only in
  delegated-auth mode, where `/device_authorization` is also the only place it is served. Pin:
  `provider_metadata_advertises_resolve_only_when_it_can_answer`,
  `account_management_is_advertised_only_when_the_actions_can_run`,
  `device_authorization_is_refused_outside_delegated_auth_mode`.
- **Admin tokens: both scopes, `device_id` null, TTL clamped in code to 30–900 s.** Never put a
  long-lived admin credential in configuration. Pin: `admin_scope_carries_both_required_scopes`,
  `ttl_clamp_caps_a_long_lived_request`, `ttl_clamp_raises_an_unusably_short_request`.
- **`account::SUPPORTED_ACTIONS` is the one list** behind discovery and dispatch. Pin:
  `supported_actions_cover_acceptance_criteria`, `canonical_action_collapses_session_aliases`.
- **Actions outside the Matrix spec use the `io.inblock.` namespace, never `org.matrix.`**
  (which belongs to matrix.org). The pre-rename `org.matrix.account_erase` /
  `org.matrix.account_reactivate` stay accepted aliases for one upgrade cycle and are never
  advertised. Pin: `non_spec_actions_are_advertised_only_under_the_io_inblock_namespace`,
  `legacy_erase_and_reactivate_names_are_accepted_as_aliases`.

### Structure

- **Config names: `SIWXOIDC_` over the legacy `SIWEOIDC_`, `siwx-oidc.toml` over the legacy
  `siwe-oidc.toml`**, both still read. Load config only through `config::figment()`; never drop
  a legacy name without a deprecation period. Pin: `config::tests`, e.g.
  `new_env_prefix_beats_legacy_when_both_are_set`, `full_precedence_ladder`.
- **Registries are plain functions** (`all_did_methods`, `all_cipher_suites`), no `inventory`
  crate (not WASM-safe). New DID methods and namespaces are opt-in through config.
- **aqua-auth has no logging** and no knowledge of ceremonies.
- **SIGTERM and SIGINT shut the server down gracefully**, answering requests already in flight.
  In the image it is PID 1, which ignores a signal it has no handler for, so without
  `shutdown_signal` `docker stop` waits 10 s and SIGKILLs. The `Listening on` line is logged
  after the bind and after the handlers are installed, and names the address actually bound:
  the tests start the server on port 0 and wait for that line, because a port picked in the
  test and passed on can be handed to another listener before the server binds it. Do not log
  it before the bind. Pin:
  `sigterm_finishes_and_exits_zero_with_an_idle_connection_open`,
  `sigint_finishes_and_exits_zero_with_an_idle_connection_open`,
  `a_request_in_flight_when_sigterm_arrives_is_still_answered`,
  `a_server_that_cannot_bind_says_which_address`.
- **A Redis command may take up to 5 s** (`REDIS_RESPONSE_TIMEOUT`, set by the pool's own
  `ConnectionManager`). bb8-redis's manager keeps the redis crate's 500 ms default, under which
  one stall of half a second fails every command in flight on the instance, and a rotation
  script that commits is reported to its caller as a failure. Do not go back to
  `bb8_redis::RedisConnectionManager`, and never set no timeout: a connection that died without
  closing would hang its requests. Pin: `a_redis_answer_slower_than_half_a_second_is_awaited`.
- **Credential store: dual-write, not cut-over.** The legacy `webauthn:credential/*` namespace
  stays authoritative; mirror writes are best-effort; the backfill is additive and idempotent.
  Pin: `backfill_is_additive_link_aware_counter_preserving_and_idempotent` (needs its own
  empty Redis, `MIGRATION_TEST_REDIS_URL`; CI provides one).

## Logging conventions

The subscriber is set up in `axum_lib::main` with `EnvFilter`; the default filter is
`siwx_oidc=info,tower_http=info,guest_audit=info,warn`, overridden by `RUST_LOG`. `…_LOG_FORMAT=json` gives
structured output.

| Level | Use for |
|---|---|
| `error!` | Unrecoverable failures that halt a request or corrupt state (signing key load, Redis pool exhausted, a failed first-sign-in `provision_user`) |
| `warn!` | Recoverable or unexpected-but-handled conditions (best-effort Synapse failures, invalid client input, auth failures, an ephemeral signing key) |
| `info!` | Significant state changes and request lifecycle (sign-in, ceremony start/finish, startup) |
| `debug!` | Internal detail (Redis key operations, token metadata, ENS attempts) |

- Never log secrets, tokens, cookies or key material. Log a public-key fingerprint or `kid`.
- **Logs carry fingerprints of credentials, never the values.** A log site that would name an
  access or refresh token, authorization code, device code, user code, session id, cookie,
  client secret, registration access token or passkey credential id, directly or inside a Redis
  key, names `redact::fingerprint(..)` of it (`redact_key(..)` for a `namespace/identifier` key,
  `redact_url(..)` for a URL that carries a password). The fingerprint is the first eight hex
  characters of the SHA-256, so an operator can compute it for a value they hold; it is kept
  short because a user code has about 34 bits of entropy. Request logging records method and
  path, never the query, and that holds for the span too: tower-http's default span prints the
  whole URI in front of every debug line. A struct that holds a credential prints its fingerprint
  under `Debug` (`SuccessorPair`, `IssuedGrant`, `DeviceCodeEntry`). Pin:
  `the_redis_code_and_token_paths_log_fingerprints_never_values`,
  `a_struct_that_holds_a_credential_prints_its_fingerprint_under_debug`,
  `no_log_site_names_a_credential_without_its_fingerprint` (a scan of every log macro in `src/`,
  which covers the sites no test reaches),
  `the_device_flow_logs_fingerprints_never_its_codes`,
  `a_device_poll_that_loses_the_claim_logs_the_code_only_as_a_fingerprint`,
  `the_ceremony_starts_log_session_ids_only_as_fingerprints`,
  `request_logging_names_the_path_and_never_the_query`,
  `the_boot_check_never_prints_the_redis_password`. A new log site that names a credential
  variable fails the scan; add the variable name to `CREDENTIAL_NAMES` in `tests/log_hygiene.rs`
  when you introduce a new kind of credential.
- **A start-up error about a secret setting names the setting and the path, never the value**
  (`secret_file`, `mas_shared_secret_file`, `redis_password_file`,
  `AQUA_WEBAUTHN_REDIS_PASSWORD_FILE`). A value that figment, `Url` or serde_json would quote
  in its own error (a `redis_url` that does not parse, a `mas_shared_secret` or a `_file`
  setting read as a number, a `default_clients` entry with a number where a string belongs)
  is refused by a `deserialize_with` in `config.rs` or mapped to its position
  (`client_policy::entry_error`) so that it does not. A URL is printed only through
  `redact_url`, and an unknown command-line argument of `migrate-credentials` only as its
  option name. An empty `mas_shared_secret` is a start error and
  `verify_shared_secret` never matches an empty one. Pin: `tests/secret_files_startup.rs` and
  `tests/audit_pr82_findings.rs` (no 16-character window of a generated secret in any
  refusal), `the_config_is_not_debug`.
- Use structured fields (`info!(did = %did, "sign_in success")`), not string interpolation.
- Log errors at the boundary (`CustomError::into_response`). Modules that bypass `CustomError`
  (`introspect`, `compat`, `resolve`) log their own errors.

## Conventions

- **Commits:** Conventional Commits (`fix(resolve): …`, `docs(audit): …`, `test(ci): …`).
- **Comments and docs state what is true and why.** History belongs in commit messages and
  `docs/audits/`. A comment that says "do not simplify" must say what breaks.
- **Keep the docs in step with the code** in the same change: `docs/api/openapi.yaml` for routes,
  [docs/configuration.md](docs/configuration.md) for config fields, and the matching page in
  [docs/](docs/README.md) for behaviour.
- **Wire and config compatibility:** `sub` is the full DID; the wallet cookie is `siwx` with
  `{did, message, signature}`; PKCS#8 PEM is the canonical key format; the frontend uses
  injected EIP-1193 wallets only (no WalletConnect, no project id). Its wallet step
  (`js/ui/src/wallet.ts`) is least privilege: Ethereum mainnet only, the `eth_accounts`
  permission, `personal_sign`, and a switch to mainnet; pinned by `js/ui/test/wallet.test.mjs`
  (`npm test` in `js/ui`, run by CI job `browser-e2e`). A new wallet request there needs a
  reason that sign-in cannot do without it.
- **Status wording:** describe Matrix support precisely (see [docs/matrix-integration.md](docs/matrix-integration.md)):
  "auth service in Synapse's `matrix_authentication_service` integration", not "replaces MAS" or
  "MSC3861 mode". `/_synapse/mas/*` is an internal Synapse API designed for MAS.

## Public-repo hygiene

This repository is public. Never commit infrastructure access details (host names or IPs of
maintainer machines, SSH users and ports, stack paths), personal data (real users' MXIDs,
wallet addresses, IP addresses; use `example.org` and generated test identities), secrets or
key material, or maintainer session plans and handovers. Maintainer operations material lives
outside this repository, in a private operations repository and the gitignored
`CLAUDE.local.md` (`/internal/` stays gitignored as a guard). Report vulnerabilities as described
in [SECURITY.md](SECURITY.md).

## External repos

| Repo | Role |
|---|---|
| [inblockio/aqua-auth](https://github.com/inblockio/aqua-auth) (crate `aqua-auth`) | Layer 1: `DIDMethod`/`CipherSuite`, CAIP-122 verification, WebAuthn assertion verification, credential store. Pinned by tag in both `Cargo.toml` files; bump both together. |
| [inblockio/siwx-oidc-matrix-server](https://github.com/inblockio/siwx-oidc-matrix-server) | Synapse + Element Web deployment, the Synapse patch registry (`patches/synapse/README.md`) and the `io.inblock.did` denylist. |
| [spruceid/siwe-oidc](https://github.com/spruceid/siwe-oidc) | The Ethereum-only predecessor this project was forked from. Lineage: [docs/architecture.md](docs/architecture.md#lineage). |

## Skills

`skills/*.md` are task guides for agents, usable by humans too. Claude Code picks up the ones
symlinked from `.claude/commands/` as `/skill-name`.

| Skill | Purpose |
|---|---|
| `add-did-method` | Add a DID method to aqua-auth (layer 1) |
| `add-cipher-suite` | Add a `did:pkh` cipher suite to aqua-auth (layer 1) |
| `add-auth-ceremony` | Add a server-side auth ceremony (layer 2) |
| `authenticate-siwe-matrix` | End-to-end flow: Element Web → siwx-oidc → Synapse |
| `debug-oidc` | Debug an OIDC sign-in |
| `deploy-check` | Post-deployment checklist with Synapse |
| `docker-build` | Build and verify the Docker image |
| `cross-signing-bootstrap-and-debug` | Cross-signing bootstrap and reset (MSC3967, MSC4312, MSC4191) |
| `element-x-qr-code-specialist` | Element X QR login (RFC 8628, MSC4108) |
