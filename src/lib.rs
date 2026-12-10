pub mod db;

/// Pure, dependency-light Matrix localpart derivation from a DID (opaque
/// base36 hash + the legacy grandfathering shape). No Synapse, no axum, no
/// tokio — safe to declare here (unlike `synapse_client`, see the note
/// below) and to link against from `tests/*.rs` integration tests, which is
/// the whole reason it lives in the library crate rather than only in the
/// binary's `src/localpart.rs`.
pub mod mxid;

/// Policy for generic-class clients: the scopes they are granted, the static entries
/// start-up refuses, and which accounts get a mailbox address. Pure functions, in the
/// library crate so the binary and the tests read one set of rules.
pub mod client_policy;

/// Resource indicators (RFC 8707): the configured resource servers (`resources`) and what
/// a request bound to one is granted. Pure, in the library crate so start-up, the token
/// endpoint and the tests read one set of rules.
pub mod resource;

/// RFC 9068 JWT access tokens: what a token issued for a resource carries and how it is
/// signed through `ProviderSigner`. In the library crate beside `signing`.
pub mod access_token;

/// What a log line may say about a credential: a fingerprint, never the value.
/// In the library crate so `tests/log_hygiene.rs` can pin it.
pub mod redact;

/// Secrets read from files mounted read-only (`mas_shared_secret_file`,
/// `redis_password_file`): the one set of rules for the value and for the errors, which
/// never hold content. In the library crate so `tests/*.rs` can pin it.
pub mod secret_file;

/// Tier 1 of the identity model: the human-readable alias a new account is
/// seeded with, derived deterministically from the DID. Pure (`sha2` only),
/// and in the library crate for the same reason as `mxid` — `tests/*.rs` link
/// this crate, and a hand-copied derivation is a derivation that drifts.
pub mod alias;

/// The link-aware rule for which identity a stored passkey authenticates. Shared
/// by the login path and the credential-store backfill.
pub mod credential_identity;

/// Additive backfill of the passkey credentials into aqua-auth's credential
/// store.
pub mod credential_migration;

/// The optional aqua-auth credential store: dual-write and read-through, off by
/// default, selected by `AQUA_WEBAUTHN_REDIS_URL`.
pub mod credential_store;

/// The guest room template audited at mint (design 01 §4.3): pure, so every rule is
/// tested without a Synapse.
pub mod guest_room_audit;

/// The pure rules of a guest invitation: request limits, ids, secrets, host match.
pub mod guest_invite;

/// Guest admission (work package S3a, design 01 §4 B3, 04 GP-SEC-16..22): name, e-mail
/// and consent validators, `did:key` admission, the stateless peek nonce and the
/// redeem proof of possession. Pure, so every rule is tested without Redis or HTTP.
pub mod guest_admission;

/// The provider's signing interface (`ProviderSigner`) and its backends: the
/// in-process key (`EcdsaSigningKey`) and the `siwx-signer` socket. In the
/// library crate so the `siwx-signer` binary signs with the same key type and
/// derives the same `kid`.
pub mod signing;

// `synapse_client` is DELIBERATELY not re-exposed here.
//
// It used to be `pub mod synapse_client;`, which compiled the same file into
// both this library crate and the binary crate, producing two distinct types
// with one name — the footgun documented at the top of `src/compat.rs`. Nothing
// outside `src/` ever consumed the library copy.
//
// It also became impossible as of the 1.159 admin-token port: the client now
// mints its own admin-scoped credential and therefore depends on
// `crate::admin_token` and `crate::introspect`, which exist only in the binary
// crate. The binary's `mod synapse_client;` is the single definition.

/// Canonical state IDs and pure transition guards mirroring `spec/tla/Types.tla`.
pub mod state;

/// Redis for the Redis-backed tests: whether each one runs, skips loudly, or
/// fails (`SIWX_TEST_REDIS_URL`, `SIWX_TEST_REQUIRE_REDIS`). Test-only, but not
/// `#[cfg(test)]`; the module doc says why.
#[doc(hidden)]
pub mod test_support;
