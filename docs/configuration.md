# Configuration

Every setting of the siwx-oidc server, how to supply it, and how to run the server behind a
reverse proxy. Settings are read from `src/config.rs` (`Config` and its `Default`), which is
the source of truth for the defaults below. Matrix-side configuration (Synapse's
`matrix_authentication_service` block, the profile-field denylist) is in
[matrix-integration.md](matrix-integration.md).

## Names and precedence

Settings come from a TOML file and from environment variables, loaded with
[Figment](https://docs.rs/figment).

- **Environment prefix `SIWXOIDC_`**, e.g. `SIWXOIDC_BASE_URL`. The legacy prefix `SIWEOIDC_`
  (from the upstream siwe-oidc) is still accepted, with no removal scheduled. When both set the
  same key, `SIWXOIDC_` wins, and a startup warning names the legacy variables in use.
- **Config file `siwx-oidc.toml`** in the working directory, or else in the nearest parent
  directory that has one (Figment searches upwards). The legacy `siwe-oidc.toml` is still read,
  found the same way.
- **Precedence, lowest to highest:** defaults < `siwe-oidc.toml` < `siwx-oidc.toml` <
  `SIWEOIDC_*` < `SIWXOIDC_*`.
- **Keys go under a `[default]` table** in the file: the file's top-level tables are Figment
  profiles, and a bare top-level key is rejected at startup. Environment variables are merged
  into Figment's `global` profile, which outranks `default`, so an environment variable always
  beats the file.
- **Nested keys** use `__` in variable names: `SIWXOIDC_DEFAULT_CLIENTS__MYAPP='{"secret":…}'`
  sets the client `myapp`. Figment lowercases variable-derived keys.
- **Lists and maps** in variables use Figment's syntax: `SIWXOIDC_SUPPORTED_DID_METHODS='["pkh","key","peer"]'`,
  `SIWXOIDC_DEFAULT_CLIENTS='{myapp="{\"secret\":\"…\",…}"}'`.
- The headless client's `SIWX_KEY_FILE` is a separate, unprefixed variable (see
  [agents.md](agents.md)).

```toml
# siwx-oidc.toml
[default]
base_url = "https://id.example.org"
redis_url = "redis://redis:6379"
supported_did_methods = ["pkh", "key"]
```

## Reference

Env names are shown with the `SIWXOIDC_` prefix; each also works as `SIWEOIDC_…`.

### Server

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `address` | `SIWXOIDC_ADDRESS` | `127.0.0.1` (image: `0.0.0.0`) | IP address to bind. |
| `port` | `SIWXOIDC_PORT` | `8000` | Port to bind. `0` lets the system pick a free port; the `Listening on` log line names the one bound. |
| `base_url` | `SIWXOIDC_BASE_URL` | `http://127.0.0.1:8000` | Issuer URL, advertised in discovery and used in every endpoint URL. Also the default WebAuthn RP ID (its host) and origin. **Must have a hostname**, see below. |
| `redis_url` | `SIWXOIDC_REDIS_URL` | `redis://localhost` | Redis holding sessions, codes, tokens, clients and passkeys. A password goes in the URL's user information (the part before `@`) or in `redis_password_file`, never both. A value that is not a URL stops the start; the error never quotes it, because it may hold the password. |
| `redis_password_file` | `SIWXOIDC_REDIS_PASSWORD_FILE` | none | Path of a file holding the Redis password. Read once at start and put into `redis_url` as its password (percent-encoded, so any character is allowed); see [Secrets in files](#secrets-in-files). Start-up refuses it when `redis_url` already carries a password (in its user information or its `pass` parameter), when `redis_url` is a unix-socket URL of any spelling (`unix`, `redis+unix`, `valkey+unix`, with or without a host: the Redis client reads a unix-socket password only from the URL's own `pass` parameter, so a password from a file would be dropped), when `redis_url` has no host, and when the file is not acceptable (rules below). An empty value is unset. |
| `log_format` | `SIWXOIDC_LOG_FORMAT` | `pretty` | `pretty` or `json`. See [Logging](#logging). |

**The default `base_url` does not start.** WebAuthn refuses an IP literal as RP ID, so with
pure defaults the server panics while building WebAuthn. Set `SIWXOIDC_BASE_URL` to a URL with
a hostname (`http://localhost:8000` for local work) or set `SIWXOIDC_RP_ID`.

### Secrets in files

A secret can be mounted into the container as a read-only file instead of being set in an
environment variable or a compose file, so that it appears in neither the container's
configuration nor `docker inspect`. Two settings take a path:

- `mas_shared_secret_file` for the MAS shared secret (instead of `mas_shared_secret`);
- `redis_password_file` for the Redis password (instead of a password in `redis_url`).

```yaml
services:
  siwx-oidc:
    environment:
      SIWXOIDC_REDIS_URL: redis://redis:6379
      SIWXOIDC_REDIS_PASSWORD_FILE: /run/secrets/redis_password
      SIWXOIDC_MAS_SHARED_SECRET_FILE: /run/secrets/mas_shared_secret
    volumes:
      - type: bind
        source: ./secrets/redis_password
        target: /run/secrets/redis_password
        read_only: true
      - type: bind
        source: ./secrets/mas_shared_secret
        target: /run/secrets/mas_shared_secret
        read_only: true
```

The rules, the same for both (and for the credential store's own
`AQUA_WEBAUTHN_REDIS_PASSWORD_FILE`, below):

- **The path is absolute and names a regular file** (a symbolic link to one is followed). A
  relative path, a named pipe, a device and a directory are refused before anything is read,
  so a wrong path can neither block the start nor read an endless stream. A path that is not
  absolute is not shown in the error: it is most likely the secret itself, given to the file
  setting by mistake.
- **The value is the file's content with at most one trailing line ending removed** (`\n` or
  `\r\n`). What is left must not be empty, must not start or end with whitespace, must not
  hold a control character (so the secret is one line) and must not start with a byte order
  mark; the start is refused otherwise. Synapse strips all surrounding whitespace from the
  file that holds its copy of the MAS secret, so a file shared by both services with an extra
  newline or a space would otherwise give two different secrets. Write the file with
  `printf %s` or an editor that adds one newline, not with anything that pads it.
- **The file is read once, at start.** A changed secret takes a restart. A single-file bind
  mount keeps pointing at the old inode when the file is replaced, so recreate the container
  rather than restarting it.
- **A file and the inline setting together are a start error**, for the MAS secret (an empty
  inline value counts as set) and for the Redis password (a password already in `redis_url`).
  So is a file that cannot be read, that is not UTF-8 or that is larger than 8192 bytes; for
  the Redis password also a `redis_url` that is a unix-socket URL (of any spelling, with or
  without a host) or has no host. An empty path is unset, so a compose `${VAR:-}` default
  switches the option off.
- **An empty `mas_shared_secret` is a start error, not "unset".** The compose pattern
  `SIWXOIDC_MAS_SHARED_SECRET: ${MAS_SHARED_SECRET:-}` hands the server an empty string when
  the variable is missing. Taken as a secret it would switch Matrix mode on with a shared
  secret that a request with an empty `client_secret` matches, so the server refuses to
  start (and the shared-secret comparison never matches an empty secret). To leave Matrix
  mode off, remove the variable.
- **A refusal exits non-zero and names the setting and the path, never any content.** No other
  start-up or connection message holds either value: a `redis_url` that does not parse is
  reported without being quoted, a `mas_shared_secret` or a `_file` setting that the
  environment parser read as a number is reported without its value (use the file, or quote
  it in the TOML file), and a `default_clients` entry that does not parse is reported by its
  position only. The log says only that a file was read, and which path.
- **The Redis password goes into the URL with every character encoded**, so it may hold `@`,
  `/`, `:`, `#`, `?` or `%`. The user name, host, port and database of `redis_url` stay as
  they are.
- The user the image runs as (UID/GID 10001) must be able to read the file. Mode `0440` owned by
  that user, or by a group it is in, is enough.

The credential store has its own Redis URL, `AQUA_WEBAUTHN_REDIS_URL`, and its own file option,
`AQUA_WEBAUTHN_REDIS_PASSWORD_FILE` (see [Variables outside the config
struct](#variables-outside-the-config-struct)), under exactly these rules. Not covered here:
the signing key.

### Signing keys

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `signing_backend` | `SIWXOIDC_SIGNING_BACKEND` | unset: `pem` when `signing_key_pem` is set, else `ephemeral` | Where the private key is held: `pem` (this process, from `signing_key_pem`), `ephemeral` (generated at every start) or `socket` (a separate `siwx-signer` process, see [signer.md](signer.md)). |
| `signing_key_pem` | `SIWXOIDC_SIGNING_KEY_PEM` | none: a key is generated at startup | P-256 private key, PKCS#8 PEM. Signs ID tokens, signed userinfo, DID assertions and back-channel logout tokens (ES256). Refused with `signing_backend` `ephemeral` or `socket`. |
| `signer_socket` | `SIWXOIDC_SIGNER_SOCKET` | none | Path of the `siwx-signer` Unix socket. Required by `signing_backend = socket`, refused by every other backend. |
| `signer_timeout_ms` | `SIWXOIDC_SIGNER_TIMEOUT_MS` | `2000` | Bound on one signer round trip (`socket` only). Must be at least 1. |
| `retired_signing_keys_pem` | `SIWXOIDC_RETIRED_SIGNING_KEYS_PEM` | none | One or more **public** P-256 keys (SPKI, `-----BEGIN PUBLIC KEY-----`), concatenated. Published in the JWKS so assertions signed before a rotation stay verifiable. Never used to sign. |
| `id_token_ttl_secs` | `SIWXOIDC_ID_TOKEN_TTL_SECS` | `300` | ID token lifetime in seconds. |

Generate a key:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-key.pem
```

Without a configured key the server generates one at every start and logs a warning with its
`kid`. Tokens then stop verifying after a restart, and **no DID assertion is minted**: profiles
get `{"did": …}` with no `proof` (see [identity-model.md](identity-model.md)). Configure a key
for any deployment that publishes DIDs.

The JWKS `kid` is derived from the public key (first 16 hex characters of SHA-256 over the
uncompressed point), so the same PEM always yields the same `kid` and a changed key shows up as
an unknown `kid` rather than a bad signature.

#### Signing backends

Every start logs one line naming the backend and the live `kid`, never key material:
`signing backend=<pem|ephemeral|socket> kid=<kid>`.

| `signing_backend` | Needs | Refuses at start |
|---|---|---|
| unset | nothing | `signer_socket` |
| `pem` | `signing_key_pem` | `signer_socket` |
| `ephemeral` | nothing | `signing_key_pem`, `signer_socket` |
| `socket` | `signer_socket` | `signing_key_pem` from any layer (either env prefix, either config file) |

Unset keeps the behaviour from before backends: an existing deployment that sets nothing new
starts exactly as it did. With `socket`, siwx-oidc holds no private key and never generates one:
at start it asks the signer for its public key and exits non-zero if that fails, if the
signer names a `kid` other than the one its public key derives to, signs for an issuer other
than `base_url`, or would refuse the `id_token_ttl_secs` in use (0, or above the signer's
lifetime limit). Every signature the signer returns is verified against that key before it is
used. When a signature cannot be had (the signer down, slow or misbehaving), the token endpoint
answers its retryable 503 (the code or approved device code stays redeemable, and nothing it
issued stays behind), signed userinfo answers 503, the DID profile field is not written (the
next sign-in re-asserts it), and a back-channel logout stays queued without spending a delivery
attempt. A signer that refuses the token itself is a 500 without `Retry-After`. A client may
register no `userinfo_signed_response_alg` other than `ES256` under `socket`.
`retired_signing_keys_pem` works with every backend. Setup and the protocol:
[signer.md](signer.md).

#### Key rotation

DID assertions are stored in Synapse profiles and carry no expiry, so the JWKS is their only
verification anchor. Rotating the signing key without publishing the old public key makes every
proof already written unverifiable for users who do not sign in again.

1. Generate the new key as above.
2. Extract the old key's public half: `openssl pkey -in old-key.pem -pubout -out old-key.pub.pem`.
3. Set `SIWXOIDC_SIGNING_KEY_PEM` to the new key and `SIWXOIDC_RETIRED_SIGNING_KEYS_PEM` to the
   old public key (append earlier retired keys; comments between blocks are allowed).
4. Restart. The JWKS now lists both `kid`s; only the new key signs. Each user's proof is
   re-minted under the new key at their next sign-in, or at once by
   [`remint-did-assertions`](#re-signing-the-bindings-after-a-rotation), which you run once the
   new key is live in `/jwk`.

A **private** key in the retired list is a startup error, not a warning, and so is a malformed
block. Keeping a rotated-out, possibly compromised private key in the environment is exactly
what rotation is meant to end. Retiring a key does not neutralise a compromise: proofs minted
with a stolen key still verify against its retired entry. If a key is known to have been
abused, leave it out of the list and let its proofs fail; the next sign-in re-asserts.

#### Re-signing the bindings after a rotation

A binding whose key is no longer in the JWKS does not verify, and a consumer then reports that
person as having no verified DID until they sign in again. `remint-did-assertions` signs those
bindings again under the current key, so run it after every rotation, and above all after
dropping a key that was exposed (the one case where the old public key must not be published).
It is the `siwx-oidc` binary under a second name; the image links it, so run it where the
server runs, with the server's own configuration:

```bash
remint-did-assertions               # dry run: counts only, nothing is written
remint-did-assertions --apply       # sign the stale bindings again
```

**Run it after the new key is live in `/jwk`.** The tool's "current key" is whatever its own
configuration loads, so before anything else it fetches the key set the server publishes (the
`/jwk` URL under `base_url`, the one discovery names as `jwks_uri`) and refuses to go on unless
that set holds a key with the signer's `kid` and the same public key. Otherwise `--apply` would
rewrite every valid binding into one nobody can verify: the case of a stale environment, or of a
run during a rotation before the restart that publishes the new key. The refusal comes before
any read of the homeserver, in a dry run too, with exit code 2 and a fixed message that shows
no `kid` or key. So `base_url` must be reachable from where the tool runs (a key set that
cannot be read is refused as well, with its own fixed message), and a redirect is not followed.

It pages through the local accounts of the homeserver, locked accounts included (they are
processed like any other and only counted), and, for each, reads the profile field
`io.inblock.did`. It signs a DID again only when siwx-oidc's own rules bind that DID to exactly
this account: the DID the profile (or the old proof) names must derive to the account's
localpart under the rule a sign-in uses (a legacy `did-pkh-…` account stays on its legacy
localpart). The profile is a claim, never the authority, so a tampered profile or a forged old
proof cannot make it sign a DID the account is not derived from. It signs only DID text in a
form a sign-in writes: a claim must parse the way a sign-in parses it and be either (a) its own
canonical form (`mxid::canonicalize`) byte for byte, or (b) a `did:pkh` in the `eip155`
namespace whose text equals its canonical form everywhere except the address, and whose address
is exactly the EIP-55 checksum encoding of that (lower-case) address. Rule (b) is the text a
wallet sign-in writes: the login page builds the DID from the address the wallet returns, and a
wallet returns the checksummed spelling. The text signed is the claim as stored, so a
checksummed DID stays checksummed. A legacy localpart folds case and turns `:` into `-`, so a
claim such as `did:pkh:eip155:1-0x…`, `did:pkh:EIP155:1:0x…` or `did:pkh:eip155:1:0X…` would
derive to a legacy account without being text any sign-in wrote; it is counted under
`skipped_non_canonical` and nothing is written. So is an all-upper-case address that is not its
own checksum, and a mixed-case address whose checksum is wrong. What the rule cannot rule out: a
`did:key` or `did:peer` whose case was changed and that still reads as a valid key, because case
is key material there and only the retired public keys could tell it from the original. It then
writes the value the way a sign-in does. A binding that already verifies under the current key,
for that DID, that account and this issuer, is left alone, so a rerun after `--apply` writes
nothing. It refuses to run with an ephemeral signing key, before it reads or writes anything.

An account with no `io.inblock.did` field at all gets a binding too, when its DID can be
recovered from the account itself. There is no profile claim to check then, so the claim comes
from the account: first its name, when the localpart is exactly
`did-pkh-eip155-<reference>-0x<40 lower-case hex digits>` (a legacy wallet account: the
localpart is the DID, so the claim is exact, written with the EIP-55 checksum a wallet sign-in
writes); else its display name, as stored byte for byte, when it starts with `did:` (the alias
older sign-ins wrote). The claim goes through the same confirmation as a profile claim, and
there is no other trust path. The display name is never read for an account that has the field,
and is read for an account without one only when its name made no claim. The display name is
text the person can edit: for a hash-shaped account the derivation pins the DID exactly, and
for a legacy `did:key` account it pins it only up to letter case, so the worst case is a binding
to a case variant of the DID that nobody holds (a share to it opens for nobody, and it never
reaches another person).

An account counts as having no field only when Synapse says so: a `404` whose JSON body has
`errcode` `M_NOT_FOUND`. Any other `404` on the field read (a proxy's page with no JSON, an
`M_UNRECOGNIZED` from a homeserver that does not know the route, another `errcode`) tells the tool
nothing about the field, so that account is counted as a `read_profile` error and nothing is
written for it.

The output is counts only (`total`, `skipped_current`, `skipped_no_mapping`,
`skipped_not_canonical`, `skipped_ambiguous`, `skipped_deactivated`, `skipped_no_profile_row`,
`locked_seen`, `would_write` or `written`, `created_from_account_name`,
`created_from_display_name`, `rate_limited_waits`, errors by class): it names no
account, DID, token or proof. The two `created_from_*` counters are the bindings written (or,
in a dry run, that would be) for an account that had no field, by where the claim came from;
they are part of `written` / `would_write`, not in addition to them. `skipped_no_mapping` includes service accounts and accounts with no published DID whose name and
display name give no DID that derives to them, which renew at their next sign-in. `skipped_not_canonical` counts an account that is not the one
siwx-oidc keeps for its DID (a legacy account exists for it) and an account whose only claim
is not DID text in one of the forms above. `locked_seen` is informational: the locked accounts
among those processed, which the tool asks Synapse to list (`locked=true`) because its user
list otherwise leaves them out; they are signed like any other and also counted under the
outcome they came to. `--limit N` stops after N writes, for a staged first run;
`--delay-ms N` (default 250) sets the pause after each write. The exit code is 0 for a clean
run, 1 when any account failed or the run stopped early, 2 when it could not start.

Synapse's `rc_profile` bounds how fast the tool can read. The profile read is anonymous, so
Synapse limits it per client IP: by default a burst of 500 reads, then one per second. A run over
N accounts beyond the burst therefore takes about N - 500 seconds, and the same holds for a dry
run followed by `--apply`. When Synapse answers 429 the tool does not fail the account: it waits
for the `retry_after_ms` in the body or the `Retry-After` header (at most 60 seconds per wait; 1
second when the answer gives neither) and reads the same account again. An account is given up
on, as a `read_profile` error, only after 30 reads in a row were all answered 429. A 429 that is
followed by an answer is no error and does not count toward the ten failures in a row that stop
a run. `rate_limited_waits` counts the waits, so a slow run shows why it was slow. Raising
`rc_profile` on the homeserver for the run shortens it; the profile write is not rate limited by
Synapse (checked on 1.163: its handler for the profile `PUT` of a custom field calls no rate
limiter), so the write has no such wait.

### Sign-in methods

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `supported_did_methods` | `SIWXOIDC_SUPPORTED_DID_METHODS` | `["pkh", "key"]` | DID methods accepted at sign-in. Must be registered in aqua-auth (`pkh`, `key`, `peer`), or startup fails. Passkeys and headless agents produce `did:key`, so keep `"key"` for them. |
| `supported_pkh_namespaces` | `SIWXOIDC_SUPPORTED_PKH_NAMESPACES` | `["eip155", "ed25519", "p256"]` | `did:pkh` namespaces accepted. Must be registered in aqua-auth. |
| `rp_id` | `SIWXOIDC_RP_ID` | host of `base_url` | WebAuthn Relying Party ID. Browsers offer only passkeys registered for exactly this domain. An empty value (`SIWXOIDC_RP_ID=`) is unset, as for `SIWXOIDC_RP_ORIGIN` and `SIWXOIDC_LEGACY_RP_ID`. |
| `rp_origin` | `SIWXOIDC_RP_ORIGIN` | `base_url` | Expected WebAuthn origin (scheme, host, port). Set it with `rp_id` when the public origin differs from `base_url`. |
| `legacy_rp_id` | `SIWXOIDC_LEGACY_RP_ID` | unset | Opt-in for two relying parties. Set it together with a different `rp_id`: then `rp_id` / `rp_origin` name the unified RP (default for login, `/account` re-authentication, and `/device` approval, with assertions routed by rpIdHash), and `legacy_rp_id` the legacy RP (linking, and wallet-linked/legacy passkey fallback on login, `/account`, and `/device` via "Sign in with a passkey linked to a wallet"). Without `legacy_rp_id` there is one RP, `rp_id` (else the host of `base_url`), exactly as before; an existing `SIWXOIDC_RP_ID` therefore keeps working unchanged. Example: `rp_id = inblock.io` with `base_url` host `dev.siwx.inblock.io` needs `legacy_rp_id = dev.siwx.inblock.io` to get the unified RP `inblock.io`. |

### Clients

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `default_clients` | `SIWXOIDC_DEFAULT_CLIENTS` | none | Map of client id to a JSON client entry, written to Redis at every start with no expiry. An id removed from the map is deleted at the next start; for a generic-class client that also ends its sessions, as does a change of its class or `allowed_scopes` ([details](#changes-that-end-a-generic-clients-sessions)). |
| `require_secret` | `SIWXOIDC_REQUIRE_SECRET` | `true` | Whether `POST /token` demands a client secret, at the code exchange and at the refresh grant alike, from a client whose metadata names no `token_endpoint_auth_method`. A client registered with `"none"` never needs one. |
| `mail_domain` | `SIWXOIDC_MAIL_DOMAIN` | none | Domain of the mailbox address (`<localpart>@<mail_domain>`) of an account that signs in to a generic client. A lowercase DNS name (at most 63 characters per label and 253 in all) that is not an IP address; required when a static client allows `io.inblock.mail`. With it set, `/userinfo` carries the `io.inblock.mailbox` claim where the rules in [identity-model.md](identity-model.md#the-ioinblockmailbox-userinfo-claim) allow it, and discovery lists the `io.inblock.mail` scope and that claim; without it, neither is listed. |

A client entry is `{"secret": "…", "metadata": {…}}`, where `metadata` is RFC 7591 client
metadata (at least `redirect_uris`); an optional `"access_token"` is the registration access
token that manages the client at `/client/{id}`. Instead of `"secret"` an entry may carry
`"secret_digest"`, the SHA-256 of the secret as 64 lowercase hex characters, so the secret
itself is never in the configuration ([below](#a-static-client-by-digest)). Clients can also register themselves through
`POST /register` (dynamic client registration), which is what Matrix clients do.
A dynamically registered client is kept for 30 days after its last use (an authorization
request, a code, device-code or refresh exchange, or a userinfo call); after that it must
register again. An authorization request counts only once it passed every check, the redirect
URI exactly as registered included, so whoever knows a client's id and one of its registered
redirect URIs can keep that registration from lapsing; it gives them nothing else.

Redis holds only the SHA-256 digests of the secret and of the registration access token, never
the values, for configured and registered clients alike. A registered client's secret is random;
a configured one is whatever you chose, and an unsalted digest of a weak secret can be guessed
offline by someone who can read Redis. Such a reader on the same host can usually read this
configuration too, where the secret is in the clear, so choose a long random secret and protect
the configuration as you would the secret.

A `default_clients` entry may also set `"class": "generic"` with `"allowed_scopes": ["openid", …]`,
for a client that is not a Matrix client. `POST /register` always creates the `matrix` class, and
an entry without a class is `matrix`. A generic entry may add `"always_granted_scopes"`, scopes
the client receives even when it does not request them, for a client that cannot ask for them; it
defaults to empty. Start-up refuses an entry that:

- is generic in a deployment without `mas_shared_secret` or without `synapse_endpoint`: a
  generic client's account and localpart come from Synapse, and the Synapse client exists only
  when both are set (without it a sign-in provisions no account and resolves no localpart);
- is generic without `openid` in `allowed_scopes`, with a scope that starts with `urn:matrix:` or
  `urn:synapse:`, with a registration access token, or allowing `io.inblock.mail` without
  `mail_domain`;
- is Matrix-class and sets `allowed_scopes` or `always_granted_scopes`;
- lists an `always_granted_scopes` entry that is not in `allowed_scopes`, or lists `openid`
  there (a client requests `openid`, it is never implied);
- names a scope that is not a single word of printable characters (RFC 6749 section 3.3).

`mail_domain` is checked as strictly, whether or not a client uses it. Each refusal is a fatal
error that names the client id (or the setting) and the rule, and it comes before anything is
written to Redis. A build that predates these members ignores them and reads a generic client
as a Matrix client, so every instance that shares one Redis must run a build that knows them.
Never roll back to such a build while a generic client is configured or stored: roll back only
after this build has started once without the generic client in `default_clients` (the sync
deletes the entry and ends its sessions) and the older build starts with a map that does not name
it, because otherwise the older build reads the entry as a Matrix client and the mail client's
next sign-in gets a Synapse device and the Matrix API scope.

A generic client is granted the scopes it requests that are in `allowed_scopes` (any other is
dropped), followed by its `always_granted_scopes`. A request that would grant it no `openid` is
refused: `/authorize` redirects back with `error=invalid_scope`, and an always-granted scope
never makes up for the missing `openid`. A generic sign-in provisions no Synapse device and
answers 503 when the homeserver cannot confirm the account; see
[Provisioning at sign-in](matrix-integration.md#provisioning-at-sign-in). The token endpoint
then issues the client an `oidc` grant with no device and exactly that scope, and a refresh token
only when `offline_access` is part of it and the client's registration allows the
`refresh_token` grant (list `offline_access` in `allowed_scopes` for a client that must refresh);
it never gets the device-code grant, and no ENS lookup runs for its claims.

```toml
[default]
mail_domain = "matrix.example.org"

[default.default_clients]
my-app = '{"secret":"change-me","metadata":{"redirect_uris":["https://app.example.org/callback"]}}'
webmail = '{"secret":"change-me","metadata":{"redirect_uris":["https://mail.example.org/callback"]},"class":"generic","allowed_scopes":["openid","profile","io.inblock.mail"],"always_granted_scopes":["io.inblock.mail"]}'
```

#### A static client by digest

Redis keeps only the digest of a client's secret, so a `default_clients` entry can give the
digest in place of the secret, and the configuration never holds anything that
authenticates the client. The entry holds `"secret_digest"` (64 lowercase hex characters, in place of the dots above) or
`"secret"`, not both (start-up refuses both and neither). The client keeps the secret itself, for example in a file it reads.

```toml
[default.default_clients]
webmail = '{"secret_digest":…,"metadata":{"redirect_uris":["https://mail.example.org/callback"]}}'
```

The digest is the SHA-256 of the exact bytes the client sends as its secret. Write the secret
to a file with no newline at the end, so that the file, the secret the client sends and the
hash all describe the same bytes, and hash that file as it is. Neither command puts the secret
on a command line, where `ps` and the shell history would show it:

```sh
umask 077
openssl rand -base64 36 | tr -d '\n' > client-secret   # 48 characters, no newline
sha256sum < client-secret | cut -d' ' -f1              # the digest for secret_digest
```

A file written with `printf %s` or the pipeline above has no trailing newline. One written with
an editor or `echo` has one, and a client that sends the file's content with the newline removed
sends other bytes than `sha256sum` hashed, so that digest would never match; the same holds for
the `\r` of a CRLF file. Write the file as above rather than stripping characters from it for
the hash, and test the client against the server once.

Start-up refuses a `secret_digest` that is not exactly 64 lowercase hex characters, and names the
client without quoting the value: a raw secret pasted into this field, or an upper-case digest,
would otherwise start without error and never match. It cannot refuse every raw secret: **a
secret that is itself 64 lowercase hex characters** (`openssl rand -hex 32` makes exactly that)
has the form of a digest, so pasted into `secret_digest` it passes the check and never matches.
Use a secret of another shape or length, such as the base64 text above. A digest is unsalted, so
it protects a long random secret (use 32 or more random characters) and not a guessable one.

Every start makes the static clients in Redis equal that instance's `default_clients`: it writes
each entry, with no expiry, and deletes each client an earlier start wrote that the map no longer
names. Every instance that shares one Redis must therefore carry the same `default_clients` map,
because the last start wins: an instance with a different map overwrites or deletes the clients
of the others. A static client whose entry carries an `access_token` can still be changed
through its registration endpoint, but that change lasts only until the next start writes the
entry again, and it never gives the client an expiry.

With no `default_clients` there is nothing to write, so the server starts without Redis and
deletes the clients an earlier configuration left behind in the background. If Redis cannot be
reached it retries, after 1 s and then at doubling intervals up to 60 s, until one attempt
succeeds; until then those clients stay registered.

Removing a client, whether by dropping its id from `default_clients` or by `DELETE` on a
dynamically registered one, stops new authorizations and code exchanges for it. For a Matrix-class
client it does not end the sessions that already exist: a refresh token of a removed client still
refreshes (a request that presents a secret is refused, because the client can no longer be
checked), and each refresh issues a new refresh token, so a session keeps refreshing until it is
revoked (token revocation, sign-out or account deactivation), its refresh token goes unused for 90
days, or its absolute lifetime ends when one is set. A generic-class client's sessions do end; see
the next section.

### Resource servers (RFC 8707)

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `resources` | `SIWXOIDC_RESOURCES__<name>` | none | Map of a name of your choosing to a JSON resource entry `{"uri": …, "scopes": […]}`, optionally with `apps`, `account` and `sentence`: a resource server (an MCP server) this provider issues access tokens for. |

A resource is a server that accepts this provider's access tokens and verifies them itself,
such as an MCP server under the MCP authorization specification (2026-07-28). Its `uri` is its
canonical URI (RFC 8707 section 2), exactly as the server names itself in its protected-resource
metadata and as clients send it in the `resource` parameter: absolute, `http` or `https`,
lowercase scheme and host, no default port, no user information, no query, no fragment and no
trailing slash (`https://mcp.example.org/mcp` and `https://mcp.example.org/mcp/` would be two
resources). Its `scopes` are the scope words the server understands, each one word of printable
characters (RFC 6749 section 3.3). Start-up refuses an entry that is not of that form, lists no
scope or one twice, names a `uri` another entry names, or lists a scope that belongs to this
provider or the homeserver (`openid`, `profile`, `offline_access`, `urn:matrix:*`, `urn:synapse:*`);
each refusal names the entry and the rule, never the value.

Three optional members make a resource stricter. An entry without them behaves as described
below, for every registered client.

| Member | Value | Effect |
|---|---|---|
| `apps` | a list of client ids, each one in `default_clients` | Only these clients may ask for the resource. Every other one is refused: at `/authorize` and `/sign_in` with `unauthorized_client`, at the code exchange with `invalid_target`, at a renewal with `unauthorized_client`. |
| `account` | `"existing"` (the only value) | A key without a chat account is refused at `/sign_in` with `no_account`, and no account is made. Nothing is written at the homeserver, and the token names the account in `matrix_account` (`@localpart:server`). A homeserver that cannot answer is `temporarily_unavailable`, never `no_account`. |
| `sentence` | 1 to 300 characters, no control characters | What the person says yes to on the sign-in page; `{app}` is replaced by the client's registered name, else the host of its return address, else its id (`GET /sign_in/request`). `/sign_in` issues a code only for a session the page was told it, else `temporarily_unavailable`. |

Start-up also refuses:

- `apps` that is empty, holds an empty or repeated id, or names an id that is not in `default_clients`;
- another value of `account`;
- `account: "existing"` without `apps` or without `sentence`;
- `account: "existing"` without `synapse_endpoint`, `mas_shared_secret` or `matrix_server_name`;
- a `sentence` without `apps` (any client that registers itself would choose the name in `{app}`);
- an empty `sentence`, one over 300 characters or one with a control character.

`account` and `sentence` belong to a resource from its first day. To add them to a resource in
use, or to change what the sentence allows, give it a new `uri`, because permissions given
before go on.

A build before this one refuses to start with these members in the file. For a way back, take the
resource out of the settings first (its renewals stop at once), then start the older program. The
client entries can stay.

A request that names a configured resource in `resource`, at `/authorize` and again at `/token`,
is bound to it for its whole flow, whatever the client's class:

- `openid` is not required, and no ID token is issued: the token is for the resource server, not
  for this provider.
- The grant is the requested scopes the resource lists, in the resource's order, then
  `offline_access` when it was requested and the client's registration allows the refresh grant
  (that is the one way such a client gets a refresh token). Nothing else is granted: `openid`,
  `profile` and every Matrix scope are dropped, and the token response names the granted scope
  when it differs from the request. A request that asks for none of the resource's scopes is
  refused at `/authorize` with `invalid_scope`; one that names a resource not configured, with
  `invalid_target`.
- The sign-in provisions the account and publishes the DID, but upserts no Synapse device and
  arms no cross-signing reset, and it never guesses a localpart (503 when the homeserver cannot
  confirm the account), like a generic-class sign-in.
- The access token is an RFC 9068 JWT: header `{"alg":"ES256","typ":"at+jwt","kid":…}` under the
  published signing key, claims `iss` (this provider), `sub` (the DID, exact case), `aud` (the
  resource URI, byte for byte), `client_id`, `scope`, `iat`, `exp` (300 s after `iat`) and a
  random `jti`. The resource server verifies it against `/jwk`; a token issued for one resource
  is refused by every other, because `aud` names exactly one. Every refresh answers a new JWT for
  the same resource. The JWT is not a credential of this provider's: introspection and
  `/userinfo` refuse it, and a `/oauth2/revoke` of it revokes nothing (revoke the refresh token).
  Revoking the grant (sign-out, device deletion, account deactivation, the refresh token) stops
  the next refresh at once, but a JWT already issued stays valid at the resource server until its
  `exp`, at most 300 s: there is no introspection for it.
- A `resource` at `/token` must be the one the code's request named (absent, that one is issued
  for); another, one for a code that named none, or one removed from the configuration since the
  sign-in is `invalid_target`. The grant records its resource, so a rotation keeps it.
- Every renewal is judged by the settings as they are then, before the refresh token is rotated:
  a resource that is no longer configured is `invalid_target`, a client its `apps` no longer names
  is `unauthorized_client`. The refresh token stays as it is and works again when the entry is back.
- `/sign_in` judges by the settings of the moment too: a resource taken out of them since
  `/authorize` goes back to the client as `invalid_target`, and no code is issued.
- The refresh token of such a grant is renewed at `/token` only;
  `/_matrix/client/v3/refresh` answers it as an unknown token.
- Errors that go back to the client for such a request are in the fragment for
  `response_mode=fragment`, else in the query.

The first key in `/jwk` is the one that signs; the keys after it are retired and only confirm
what was signed before. So a resource server accepts access tokens from the first key only,
reads `/jwk` again when a token names a key id it does not know, and stops using a key set it
could not refresh for 15 minutes.

Discovery lists every configured resource's scopes in `scopes_supported`. Changing or removing an
entry does not end the grants already issued for it, but a removed resource's refresh tokens are
refused (`invalid_target`) for as long as it is out of the settings; a JWT already issued stays
valid until its `exp`. The signer
(`signing_backend = socket`) signs access tokens under their own purpose, `access_token`, and
counts them in its `access_tokens` column.

```toml
[default.resources]
mcp = '{"uri":"https://mcp.example.org/mcp","scopes":["aqua:read","aqua:write"]}'
```

An MCP client then sends `resource=https://mcp.example.org/mcp` and `scope=aqua:read aqua:write
offline_access`, and the MCP server, which publishes this provider as its authorization server,
validates `aud` against its own URI.

A resource for one named client and existing accounts only (`my-app` is a key of
`default_clients`):

```toml
[default.resources]
notes = '{"uri":"https://notes.example.org/mcp","scopes":["notes:read"],"apps":["my-app"],"account":"existing","sentence":"Let {app} read your notes?"}'
```

### Changes that end a generic client's sessions

A generic client's session carries a scope this provider decided from the client's entry, so it
must not outlive that entry. The start-up sync therefore ends every session of a generic client,
for good, when the entry it finds in Redis and the configured one differ in one of these ways, or
when nothing is configured for the id any more (it was dropped from the map, or the server started
with no `default_clients` at all):

- the client is removed;
- its class changes, from `generic` to `matrix` or the other way round;
- its `allowed_scopes` change as a set: a scope added or removed counts, the order and a scope
  listed twice do not;
- its registration stops allowing the refresh grant: it listed no `grant_types` or listed
  `refresh_token`, and now lists `grant_types` without `refresh_token`. A refresh token is issued
  only while the registration allows it, so the sessions that hold one must not keep rotating
  under a registration that forbids it. Allowing the refresh grant again ends nothing.

It writes the client's epoch (`epoch:client/{client_id}`, see
[Epochs](matrix-integration.md#epochs)) before it overwrites or deletes the entry, and logs each
one as a warning that names the client and the reason (`removed`, `class_changed`,
`scopes_changed`, `refresh_withdrawn`). From then on every session of the client that was
authenticated before that moment is refused at the token endpoint's refresh grant and at
`/userinfo`; the user signs in again, and a sign-in after it works at once. Nothing else ends a
session: not a restart with the configuration unchanged, not a new secret or redirect URI, not a
change to `always_granted_scopes` alone, and not a change to a Matrix-class client (above). A
stored entry that is missing, or that this build cannot read, sets no epoch.

An instance started with another map, or without the generic client, therefore ends every
session of that client for good, and so does a rollback that carries an older map. The epoch has
no expiry and stays when the id is configured again: sessions from before it stay refused,
sessions from after it work. Deleting the `epoch:client/{client_id}` key lifts it for sessions
that no request has refused yet.

### Grant lifetime

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `grant_absolute_lifetime_secs` | `SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS` | none: no cap | Absolute lifetime of every grant, in seconds, counted from the authentication (the sign-in or the device approval). Past it the refresh token and every access token of the grant are refused, however recently it was refreshed. At least 1800. |
| `grant_absolute_lifetime_secs_by_client` | `SIWXOIDC_GRANT_ABSOLUTE_LIFETIME_SECS_BY_CLIENT__<client id>` | none | Map of client id to seconds, the same cap for one client. A per-client value overrides the global one for that client, longer or shorter, so a client (say Element) can get a longer cap than a short global default. At least 1800. |

With neither set, lifetimes are as before: an access token lives 300 s and a grant ends 90 days
after its last refresh. With a cap, a grant also ends at its authentication plus the cap, and no
access token lives past that moment. The deadline is written into the grant when it is issued
and only ever moves earlier: lowering a cap reaches an existing grant at its next refresh (its
access tokens then live at most 300 s more), raising or removing one never extends a grant. A
grant issued while no cap applied counts from its authentication once one is configured. All
of it runs on the Redis clock, so instances with skewed clocks agree. A value below 1800 s (a
device code's lifetime) is refused at startup: it could refuse a grant before its first token.

These defaults, and the rule that a per-client value overrides the global one rather than only
shortening it, are provisional (decision D1 in the token lifecycle design). Weigh the cost for
Matrix clients before setting a short cap: when a grant ends, Element signs out, and signing in
again usually creates a new device, which must be verified again and restore its key backup.
Agents that hold their own key (`siwx-oidc-auth`) re-authenticate without a person, so a short
cap costs them nothing.

The environment form lowercases the client id (`…_BY_CLIENT__MY-APP` names `my-app`); use the
file for a client id with capitals. Registered client ids are random, so the per-client map is
for configured clients (`default_clients`) and other ids you know; a client cannot yet ask for a
shorter cap in its own registration.

```toml
[default]
grant_absolute_lifetime_secs = 2592000   # 30 days

[default.grant_absolute_lifetime_secs_by_client]
my-app = 86400                           # 1 day
```

### Back-channel logout

A client may register a `backchannel_logout_uri` (OpenID Connect Back-Channel Logout 1.0). In
generic mode (no `mas_shared_secret`), every active deletion of one of its grants (revocation of
the refresh token, `/end_session`, a refresh refused for an epoch or expiry, revocation of all
of a user's grants) POSTs a signed logout token there, from a Redis outbox, with five attempts
and 2 s doubling backoff. A grant that simply expires sends nothing. Matrix mode sends none.

Because registration is open, the URI is checked at registration and at every delivery: it must
use `https` and every address its host resolves to must be public (not loopback, private,
CGNAT, link-local such as the cloud metadata address, multicast, unspecified or reserved).
Delivery connects only to the addresses it checked and follows no redirect.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `backchannel_logout_allowed_hosts` | `SIWXOIDC_BACKCHANNEL_LOGOUT_ALLOWED_HOSTS` | `[]` | Hosts exempt from the address check: a listed host may resolve to a private or loopback address and may use `http`. Matched against the URI's host, case-insensitively, on any port. For relying parties on a private network and for test stubs; every listed host is trusted with logout tokens for its clients. |
| `backchannel_logout_required_for_refresh` | `SIWXOIDC_BACKCHANNEL_LOGOUT_REQUIRED_FOR_REFRESH` | `false` | Refuse the dynamic registration (`400 invalid_client_metadata`) of a client that may receive refresh tokens (its `grant_types` lists `refresh_token` or is absent) unless it registers a `backchannel_logout_uri`. Generic mode only; ignored in Matrix mode. Provisional. |

```toml
[default]
backchannel_logout_allowed_hosts = ["rp.internal.example.org"]
backchannel_logout_required_for_refresh = true
```

### Refresh token reuse

A refresh token that was already rotated away (an older token of the chain, or the previous one
after its successor was used) is reuse: someone besides the client holds the chain, or the client
lost track of it. Reuse is always refused exactly like an unknown token and logged as one
`warn!` security event (`refresh token reuse detected`, `security_event="refresh_token_reuse"`,
with `grant_revoked` saying whether the grant was revoked). A retry with the previous token
while its successor is still unused is a lost response, answered with the same pair, and is
never reuse.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `reuse_revokes_grant` | `SIWXOIDC_REUSE_REVOKES_GRANT` | `false` | Off: reuse is refused and logged, nothing is revoked. On: reuse also revokes the grant, in the same atomic step that detected it, as revoking its refresh token would: its access tokens are inactive at once, the holder of its current refresh token is refused at its next refresh, a generic RP gets a back-channel logout token, and the Synapse device is not deleted (an Element user is signed out and usually signs in again as a new device). Read once at startup. |

Leave it off. Turning it on is decision D2 for the maintainers, with these exit criteria: at
least 30 days of reuse telemetry with the switch off from Element Web and Element X, every reuse
event explained, and no unexplained event for a session with a single holder (hypothesis H6 of
the token lifecycle design). A client that presents an older token on its own, for example a
second process refreshing beside the app without a shared lock, would otherwise be signed out.

### Session end and device deletion

Three switches make the end of a Matrix session remove its Synapse device for every client, as
MAS does. All three are off by default, and with all three off the server behaves as before
them: no marker is written, teardown is best-effort and answers as before, no reaper runs. Each
is read once at startup. The behaviour is described in
[matrix-integration.md](matrix-integration.md#session-teardown).

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `revoke_deletes_device` | `SIWXOIDC_REVOKE_DELETES_DEVICE` | `false` | Flag 1. On: `POST /oauth2/revoke` of a Matrix-credential grant ends the session including its device (other grants stay tokens-only); every teardown is strict (Synapse delete, then the deleted-id marker, then the revoke; a transient Synapse failure is a retryable 503 that revokes nothing); a guest claim tears the pre-claim devices down. Requires flag 2: the server refuses to start with flag 1 on and flag 2 off. |
| `refuse_deleted_device_ids` | `SIWXOIDC_REFUSE_DELETED_DEVICE_IDS` | `false` | Flag 2. On: every device delete plants a deleted-id marker, and a Matrix-class sign-in that proposes a marked device id is refused (`/sign_in` redirects with `error=invalid_scope`, the device-code poll answers 400 `invalid_scope`) instead of recreating it. The other `/sign_in` refusals become redirects too (`access_denied`, `temporarily_unavailable`). |
| `deleted_device_marker_ttl_secs` | `SIWXOIDC_DELETED_DEVICE_MARKER_TTL_SECS` | `31536000` (365 days) | Lifetime of a deleted-id marker (flag 2). |
| `device_reaper_enabled` | `SIWXOIDC_DEVICE_REAPER_ENABLED` | `false` | Flag 3. On: the device reaper runs (below). |
| `device_reaper_spare_users` | `SIWXOIDC_DEVICE_REAPER_SPARE_USERS` | `[]` | Accounts the reaper never touches, as a localpart or a full Matrix id (`agent`, `@agent:example.org`), any case. List agent and bot accounts here. |
| `device_reaper_dry_run` | `SIWXOIDC_DEVICE_REAPER_DRY_RUN` | `true` | A pass deletes nothing and only reports. Set `false` to delete. |
| `device_reaper_interval_secs` | `SIWXOIDC_DEVICE_REAPER_INTERVAL_SECS` | `86400` (1 day) | Seconds between two passes; one instance per interval holds the lease. `0` is read as 1. |
| `device_reaper_margin_secs` | `SIWXOIDC_DEVICE_REAPER_MARGIN_SECS` | `604800` (7 days) | Added to the refresh-token lifetime (90 days) to give the idle threshold. |
| `device_reaper_min_idle_secs` | `SIWXOIDC_DEVICE_REAPER_MIN_IDLE_SECS` | unset | Replaces the idle threshold by this many seconds. For tests only; never set it in production. |
| `device_reaper_report_path` | `SIWXOIDC_DEVICE_REAPER_REPORT_PATH` | unset | File each pass writes its full list to: one JSON line per device (account, device, verdict) plus a summary line, mode 0600, replaced each pass. It holds Matrix ids in clear: keep it on the host. Unset: no file; the log carries counts only. |

**The device reaper** pages Synapse's user list, lists each account's devices, and deletes a
device only when all of these hold: the account is not spared; Synapse's `last_seen_ts` is set
(a device never seen is spared) and older than the refresh-token lifetime plus the margin (or
the minimum idle time, when set); and the device has no live grant at this provider. A delete
takes the teardown order (Synapse delete, then the marker under flag 2). A failed delete is
counted and the pass goes on. A client that loops on refused requests keeps refreshing its
grant, and each refresh renews the 90 days, so such a grant lives on (Element: unbounded while
the app loops); it has no device left, so the reaper never sees it.

**Rollout order.**

1. **Flag 2 first, and only after every client that pins a stable device id handles the
   refusal.** Element Web and Element X propose the same id at each sign-in of an install; an
   agent or bot that keeps its device id must, on `invalid_scope` (`siwx-oidc-auth`:
   `AuthError::is_device_refused`), sign in again with a fresh device id and a fresh crypto
   store. A client that does not would fail to sign in after its device was deleted.
2. **Flag 1 together with or after flag 2**, never alone: the server refuses to start with flag
   1 on and flag 2 off, because a client that proposes its device id again would get the deleted
   id recreated, which Synapse cannot do cleanly.
3. **The reaper as a dry run first.** List agent and bot accounts in
   `SIWXOIDC_DEVICE_REAPER_SPARE_USERS`, set `SIWXOIDC_DEVICE_REAPER_REPORT_PATH`, turn
   `SIWXOIDC_DEVICE_REAPER_ENABLED` on with `SIWXOIDC_DEVICE_REAPER_DRY_RUN` left at `true`,
   and check the report of a pass before setting `SIWXOIDC_DEVICE_REAPER_DRY_RUN=false`. With
   flag 2 on, a reaped device's id is refused at a later sign-in like any deleted id.

### Legal documents

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `op_tos_uri` | `SIWXOIDC_OP_TOS_URI` | none | Your terms of service, advertised as `op_tos_uri` in discovery. |
| `op_policy_uri` | `SIWXOIDC_OP_POLICY_URI` | none | Your privacy policy, advertised as `op_policy_uri` in discovery. |

Each value must be an absolute `http` or `https` URL; anything else stops the server at startup
with an error naming the key. Unset or empty, the field is left out of discovery. There is no
default, because the documents are the operator's own. The footers of the login page, the
device-approval page and the account page link the same two values (the login page reads them
from discovery) and show no legal links when neither is set. The server also serves the files in
`static/legal/` at `/legal/terms-of-use.html` and `/legal/privacy-policy.html`: they are the
maintainers' documents for their own deployment, not templates, and nothing links or advertises
them unless a key points at them.

### ENS names (Ethereum sign-ins)

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `eth_provider` | `SIWXOIDC_ETH_PROVIDER` | none | Ethereum JSON-RPC URL. When set, the ENS reverse record is looked up on-chain first (classic reverse records only). |
| `ens_api_url` | `SIWXOIDC_ENS_API_URL` | none | HTTP ENS API, called as `GET {ens_api_url}/{checksummed address}`; must return JSON with `ens_primary`. An empty value disables it. |

ENS lookups are **opt-in**. With the defaults no lookup happens, no address leaves the server,
and the `name` claim is omitted. When either key is set, siwx-oidc looks up the ENS primary name
of a `did:pkh:eip155` subject when an ID token is issued and on every userinfo request, and puts
it in the `name` claim. Setting `ens_api_url` sends every Ethereum user's address to that API:
`https://api.ensdata.net` is a public one, operated by a third party. To avoid the third party,
point `ens_api_url` at an ENS API you operate, or set only `eth_provider` (with both set, a name
not found on-chain falls back to the HTTP API). Passkey and `did:key` sign-ins never trigger a
lookup.

### Matrix

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `mas_shared_secret` | `SIWXOIDC_MAS_SHARED_SECRET` | none | Secret shared with Synapse (its `matrix_authentication_service.secret`). Set but empty (or only whitespace) is a start error, never "unset". Enables Matrix mode: `mat_`/`mcr_` token prefixes and Matrix scopes, `POST /oauth2/introspect`, `POST /oauth2/admin_token`, and the device-code grant. Without it those endpoints answer 404, the grant is refused, and discovery advertises neither introspection nor the device-code grant. |
| `mas_shared_secret_file` | `SIWXOIDC_MAS_SHARED_SECRET_FILE` | none | Path of a file holding the MAS shared secret, in place of `mas_shared_secret`: read once at start, and it enables Matrix mode exactly as the inline setting does. Setting it together with `mas_shared_secret` is a start error, as is an unreadable or empty file; see [Secrets in files](#secrets-in-files). An empty value is unset. |
| `synapse_endpoint` | `SIWXOIDC_SYNAPSE_ENDPOINT` | none | Synapse base URL as reachable from siwx-oidc (e.g. `http://synapse:8008`). With `mas_shared_secret` it enables the Synapse client: provisioning, devices, deactivation, DID publication, the sign-in gates. A generic-class `default_clients` entry needs both: start-up refuses it without either. |
| `matrix_server_name` | `SIWXOIDC_MATRIX_SERVER_NAME` | none | The homeserver's `server_name`. Needed to build MXIDs: DID publication, `GET /resolve`, the `io.inblock.mxid` userinfo claim, `/account` device actions and the passkey picker's account hint. Without it those degrade (skipped, omitted or 503), never 500. |
| `account_management_uri` | `SIWXOIDC_ACCOUNT_MANAGEMENT_URI` | `{base_url}/account` | MSC4191 account-management URL advertised in discovery; advertised only when a Synapse client and `matrix_server_name` are configured. |
| `account_return_origins` | `SIWXOIDC_ACCOUNT_RETURN_ORIGINS` | `[]` | Optional allowlist of exact `https://host[:port]` origins (e.g. `'["https://element.example.org"]'`) that `/account` terminal views may offer a "Return to …" link back to when opened without `window.opener` or with `rel="noreferrer"`. No paths, queries, fragments, wildcards, or trailing slashes are accepted; `http://localhost` / `http://127.0.0.1` are permitted only when `base_url` is localhost. |
| `admin_token_ttl_secs` | `SIWXOIDC_ADMIN_TOKEN_TTL_SECS` | `300` | Lifetime of a minted admin-scoped token. Clamped in code to 30–900 s. |
| `admin_token_localpart` | `SIWXOIDC_ADMIN_TOKEN_LOCALPART` | `siwx-admin` | Synapse user the admin token acts as. Created on first mint: this is a real Matrix account. |

**What gates DID publication.** The provider-signed `io.inblock.did` profile field needs no
setting of its own. It is published at sign-in when the Synapse client is enabled
(`synapse_endpoint` + `mas_shared_secret`) and `matrix_server_name` is set; without a server
name nothing is published, because the assertion binds an MXID. The `proof` inside it is
minted only with a configured `signing_key_pem`. Write protection of the field is Synapse
configuration, see [matrix-integration.md](matrix-integration.md).

### Guest mode

The guest server path (work package S1) is off by default. With `guest_enabled = false` every
other `guest_*` key is ignored. With it on, start-up checks the whole block (`validate_guest_config`)
and exits non-zero before binding a port when anything is wrong; the message lists every
problem and names each key. There is deliberately no key for a guest secret: a guest's identity is a
`did:key` the browser makes, and the server never holds or derives it. Lists use Figment's syntax,
for example `SIWXOIDC_GUEST_HOSTS='["alice","did:key:z6Mk…"]'`.

When guest mode is on, start-up refuses:

- a missing `mas_shared_secret`, `synapse_endpoint`, `matrix_server_name`, `guest_client_url` or `guest_client_id`;
- an empty `guest_client_redirect_uris` or `guest_hosts`;
- `supported_did_methods` without `key`;
- a `guest_client_topology` other than `same-site` or `cross-site`;
- a zero for `guest_session_max_secs` or any quota;
- any URL among `base_url`, `guest_client_url` and every `guest_client_redirect_uris` entry that is not `https`. When `base_url`'s host is `localhost`, `127.0.0.1` or `[::1]` (local development), `http` is allowed for all of them. `synapse_endpoint` is exempt from the `https` rule: it is an internal admin endpoint.


**The `/guest` routes.** With guest mode off, every path under `/guest` answers `503` with `{"error":"guest_unavailable"}`, and no other route changes. With it on, an unknown `/guest` path answers `404` with `{"error":"not_found"}`. Either way, every `/guest` response, errors included, carries `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, and none of the global CORS layer. With guest mode on:

- A `POST` must be `application/json` (`415`) and at most 4 KiB (`413`). `claim/finish` takes up to 16 KiB.
- The routes a guest's browser calls with its cookie, or with no credential, refuse a `POST` with `403` (`forbidden_origin`) unless at least one of `Origin` and `Sec-Fetch-Site` is present and each present one names this provider (`Origin` equal to the origin of `base_url`, `Sec-Fetch-Site: same-origin`). They answer no CORS. A `GET` is not checked, since a guest reaches the join page from a link.
- The routes authorised by a Bearer token (the host's invitations) answer `Access-Control-Allow-Origin: *` without credentials and have no origin check.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `guest_enabled` | `SIWXOIDC_GUEST_ENABLED` | `false` | Master switch for the guest path. |
| `guest_client_url` | `SIWXOIDC_GUEST_CLIENT_URL` | none | The fixed Meet start URL a guest invitation leads to. Required when on. |
| `guest_client_id` | `SIWXOIDC_GUEST_CLIENT_ID` | none | The OIDC `client_id` of the Meet client: the only client that may use the `urn:io.inblock:guest` scope at `/authorize`. Required when on. At every start it is written as a static public client (no expiry, no secret that anyone knows, `token_endpoint_auth_method = none`, authorization-code and refresh grants) with exactly `guest_client_redirect_uris`; a `default_clients` entry with the same id, or a failure to write it, stops start-up. |
| `guest_client_name` | `SIWXOIDC_GUEST_CLIENT_NAME` | none | Optional display name of the Meet client. It is written as the guest client's `client_name` at every start, and a new guest device is named by it in the device list (for example `Example Meet guest`). Without it, or when blank, the device is named after `guest_client_id`. A device that already exists keeps the name it was given. |
| `guest_client_redirect_uris` | `SIWXOIDC_GUEST_CLIENT_REDIRECT_URIS` | `[]` | Redirect URIs of the Meet client; the guest hand-off accepts exactly these (string-equal) and `/guest/continue` refuses any other. At least one when on. |
| `guest_hosts` | `SIWXOIDC_GUEST_HOSTS` | `[]` | Localparts or DIDs allowed to create invitations. At least one when on. |
| `guest_client_topology` | `SIWXOIDC_GUEST_CLIENT_TOPOLOGY` | `same-site` | `same-site` or `cross-site`: where the Meet client is deployed relative to this provider. With `same-site` (the default) `/authorize` answers a `Sec-Fetch-Site: cross-site` request carrying the guest marker with `access_denied`. |
| `guest_session_max_secs` | `SIWXOIDC_GUEST_SESSION_MAX_SECS` | `7200` | Longest lifetime of a guest session. |
| `guest_name_suffix` | `SIWXOIDC_GUEST_NAME_SUFFIX` | ` (Guest)` | Appended to the typed name to make the guest's display name ("First Second (Guest)"). It seeds the account and is written again, as the canonical name, in the second admin PUT of the hand-off. |
| `guest_email_policy` | `SIWXOIDC_GUEST_EMAIL_POLICY` | `off` | `off` (no address accepted), `optional` or `required`: whether a guest gives an e-mail address at redeem. The same for every invitation. |
| `guest_allow_open_links` | `SIWXOIDC_GUEST_ALLOW_OPEN_LINKS` | `false` | Allow invitations any holder of the link can use. |
| `guest_claim_enabled` | `SIWXOIDC_GUEST_CLAIM_ENABLED` | `false` | Allow a guest to claim a persistent account (`POST /guest/claim/start` and `/finish`, S7a). Needs `matrix_server_name` and a Synapse client (the gate reads the account and the room membership). The claimed account stays confined (the `io.inblock.guest` marker stays) until an operator promotes it. |
| `guest_max_guests` | `SIWXOIDC_GUEST_MAX_GUESTS` | `10` | Guests per invitation. |
| `guest_host_max_invites` | `SIWXOIDC_GUEST_HOST_MAX_INVITES` | `5` | Live invitations per host. |
| `guest_host_max_live_guests` | `SIWXOIDC_GUEST_HOST_MAX_LIVE_GUESTS` | `25` | Live guests per host. |
| `guest_host_invites_per_hour` | `SIWXOIDC_GUEST_HOST_INVITES_PER_HOUR` | `20` | Invitations a host may create per hour. |
| `guest_global_max_active` | `SIWXOIDC_GUEST_GLOBAL_MAX_ACTIVE` | `50` | Active guests across the deployment. |
| `guest_daily_mint_max` | `SIWXOIDC_GUEST_DAILY_MINT_MAX` | `500` | Guest identities minted per day across the deployment. |
| `guest_max_claimed` | `SIWXOIDC_GUEST_MAX_CLAIMED` | `200` | Claimed guest accounts across the deployment: the members of `guest:claimed`; only an erase of a claimed account frees a slot. |
| `guest_max_devices` | `SIWXOIDC_GUEST_MAX_DEVICES` | `8` | Devices per guest. A ninth device hand-off gets `temporarily_unavailable` on the redirect URI. |
| `guest_handoff_per_minute` | `SIWXOIDC_GUEST_HANDOFF_PER_MINUTE` | `3` | Device hand-offs per guest per minute (a sliding 60 s window per record). A fourth gets `temporarily_unavailable` on the redirect URI. |
| `guest_open_link_max_uses` | `SIWXOIDC_GUEST_OPEN_LINK_MAX_USES` | `10` | Uses of one open link. |
| `guest_open_link_max_ttl_secs` | `SIWXOIDC_GUEST_OPEN_LINK_MAX_TTL_SECS` | `86400` | Longest lifetime of an open link. |
| `guest_host_max_open_invites` | `SIWXOIDC_GUEST_HOST_MAX_OPEN_INVITES` | `1` | Live open links per host. |
| `guest_brake_reaping_count` | `SIWXOIDC_GUEST_BRAKE_REAPING_COUNT` | `50` | Guests reaped within `guest_brake_reaping_secs` that pause minting. |
| `guest_brake_reaping_secs` | `SIWXOIDC_GUEST_BRAKE_REAPING_SECS` | `900` | The window `guest_brake_reaping_count` is counted over. |
| `guest_reaper_interval_secs` | `SIWXOIDC_GUEST_REAPER_INTERVAL_SECS` | `15` | Seconds between two ticks of the guest reaper (a zero is read as `1`). The reaper starts with the server **whether or not `guest_enabled` is set**, so guests are still erased after guests are turned off; it needs `synapse_endpoint`, `mas_shared_secret` and `matrix_server_name` and is not started without them. |
| `guest_alert_reaping_secs` | `SIWXOIDC_GUEST_ALERT_REAPING_SECS` | `900` | Alert `reaping_stuck`: a guest record in `reaping` that has been due for longer than this. `0` turns the alert off. |
| `guest_alert_live_pct` | `SIWXOIDC_GUEST_ALERT_LIVE_PCT` | `80` | Alert `live_guests_high`: live guests (`guest:due` size) at this percentage of `guest_global_max_active`. `0` is off. |
| `guest_alert_daily_pct` | `SIWXOIDC_GUEST_ALERT_DAILY_PCT` | `80` | Alert `daily_mints_high`: guests minted today at this percentage of `guest_daily_mint_max`. `0` is off. |
| `guest_alert_refusals_per_min` | `SIWXOIDC_GUEST_ALERT_REFUSALS_PER_MIN` | `50` | Alert `refusal_burst`: more than this many refused guest requests in one minute, counted across instances in Redis (`guest:refusals/{minute}`). `0` is off. |
| `guest_orphan_report_secs` | `SIWXOIDC_GUEST_ORPHAN_REPORT_SECS` | `604800` | Seconds between two report-only orphan scans (Synapse accounts of `user_type` `io.inblock.guest` that have no guest record; the scan asks Synapse for typed accounts only, `not_user_type=`). `0` turns the scan off. With `guest_enabled = false` the scan runs only while a guest is still scheduled in `guest:due` (after guests were turned off); otherwise it takes no lease and makes no Synapse call. One instance per interval wins the Redis lease `guest:orphan_scan:lease`. |
| `meeting_delete_enabled` | `SIWXOIDC_MEETING_DELETE_ENABLED` | `false` | Whether a host may erase an ended meeting (`POST /guest/meetings/delete`; needs `guest_enabled`). It cannot be undone. Off refuses new requests with 503; a deletion that was accepted is finished all the same. |
| `meeting_delete_old_rooms_before` | `SIWXOIDC_MEETING_DELETE_OLD_ROOMS_BEFORE` | unset | Meetings made before the portal marked them in their create event can be erased only if they are older than this moment (RFC 3339 with a time, `2026-12-31T00:00:00Z`) and their creator is the only administrator. Unset: never. Unreadable: the service does not start. |

**Kill switch (S6).** There is no HTTP admin endpoint, no config key and no restart: the operator writes Redis. `guest:control` is a HASH with two fields, `guest:banned_hosts` a SET.

```
HSET guest:control disabled 1            # engage (1 or true); HDEL guest:control disabled to clear
HSET guest:control reap_before <epoch>   # every unclaimed guest minted at or before it is due now; HDEL to clear
SADD guest:banned_hosts <host>           # host = the invite's host identity (TokenMetadata.username); SREM to clear
```

`disabled` refuses `POST /guest/invites` (403 `disabled`, with every other host route), peek and redeem (503 `disabled`), the hand-off (`/authorize` marker branch and `/guest/continue`), answers `/guest/resume` as `no_session`, and refuses the guest refresh (400 `invalid_grant`). `reap_before` is enforced twice: the refresh guard refuses a matching guest at once, and each reaper tick moves the deadline of every matching live record to now (a `claimed` account is never touched), so the normal reap follows even with Synapse down. A banned host cannot mint (403 `host_banned`), its invites answer as `revoked` at peek and redeem, and each tick makes its live guests due now. A value that does not parse, or a `guest:control` of another type (an old plain-string key), is an error: the refresh guard answers 5xx and the hand-off is refused; the reaper logs it and keeps reaping what is due. Every change is logged once per instance as `guest_control_changed`.

**Audit events and alerts (S6).** Events use `target: "guest_audit"` with an `event` field (`guest_invite_created`, `guest_minted`, `guest_signin`, `guest_refused` with `route` and `reason`; routes `invites`, `peek`, `redeem` (including `invalid_link`), `authorize`, `refresh` and `continue` (the error code), each counted for `refusal_burst`, `guest_reap` with `reason`, `outcome`, `attempts`, `guest_control_changed`, `guest_orphan`, `guest_orphan_scan`); they carry no name, e-mail, secret or token. Alerts are `error` lines on the same target with an `alert` field (`reaping_stuck`, `live_guests_high`, `daily_mints_high`, `refusal_burst`), at most one per condition per tick, thresholds from the `guest_alert_*` keys. The orphan scan only reports (`guest_orphan` with the localpart); it never erases or writes.

**The reaper (S5b).** Every instance runs a reaper that wakes every `guest_reaper_interval_secs` and tears down the guests in `guest:due` whose deadline has passed (a deadline that ran out, or one moved to now by `POST /guest/end`, the host's end routes or the kill switch), at most 16 per tick. It runs with guests turned off. Several instances can share one Redis: each entry is claimed with `SET guest:reap:lease/<localpart> <owner> NX PX 120000`, so one teardown never runs twice at once, and a holder that died is resumed by another instance when the 120 s lease expires. A failed teardown (the log line names the step and the localpart, never a name or a DID) is retried with a backoff of 15 s doubling to 15 min (`guest:reap:retry/<localpart>` gates the entry, `guest:reap:fail/<localpart>` counts). A guest whose record a hand-off still holds (its 120 s lease) is not a failure: the entry waits 10 s and is tried again, the count is not raised, and the audit event is `guest_reap` with `outcome=deferred` (so `deferred` events are not reaps). On SIGTERM the reaper takes no new guest and lets teardowns in flight finish for up to 5 s; anything still running is abandoned, its lease is given back and the next instance resumes it from the top (the teardown is idempotent). The host's `POST /guest/invites/{invite_id}/end` and `POST /guest/meetings/end` answer `503 unavailable` when the guests' deadlines cannot be moved to now, so they never answer 200 while a guest stays live; the host repeats the call.

**Host API (S2b).** `POST /guest/invites`, `GET /guest/invites`, `POST /guest/invites/{invite_id}/end` and `POST /guest/meetings/end` take a Bearer access token and answer `403` with a fixed `error` class: `not_a_host` (not in `guest_hosts`; a localpart entry matches the account's localpart, an entry starting `did:` matches the DID byte for byte), `admin_token`, `guest_token` (the account holds an unpromoted guest record) or `disabled` (`guest:control` is `disabled`). Create refuses over a limit with `400` and never clamps: `count` at most `guest_max_guests`, `expires_in` at most 259200 (default 86400), `session_secs` 600 to 14400 (default 7200), `kind: open` only with `guest_allow_open_links` (then `max_guests` at most `guest_open_link_max_uses` and `expires_in` at most `guest_open_link_max_ttl_secs`). A room that fails the template answers `422 room_template` with a `reasons` list. On power levels the template allows a per-type `events` override below 50 only for the call types (the four call-member state types at 0, plus the call keys, reaction, notification, decline and redaction types) and for `m.room.encrypted` (F14-R07: registered participants chat in the encrypted room; `events_default` stays 50, and the Synapse guest-policy module still refuses a guest's messages). `m.room.encrypted` is allowed, never required; any other override below 50 answers `room_power_levels`. The per-host quotas `guest_host_max_invites` (active links), `guest_host_max_open_invites` and `guest_host_invites_per_hour` answer `429 quota_exceeded` and write nothing. An invite id is 96 random bits (16 characters of base64url); the secret is `gi_` plus 32 base62 characters, and only its SHA-256 is stored.

**Peek and redeem (S3b).** `POST /guest/peek` and `POST /guest/redeem` carry the invite secret in the body and are authorised by nothing else. An unknown id, a wrong secret and a body that does not parse answer the same `404 {"error":"invalid_link"}`; after the secret verifies, an ended invite is `410` (`expired`, `exhausted`, `revoked`), a rejected input `422` with one reason class, a DID this server already knows `409 did_in_use`, a quota `429 quota_exceeded` with `quota` (`global_active` from `guest_global_max_active`, `daily_mint` from `guest_daily_mint_max`, `host_live_guests` from `guest_host_max_live_guests`) and the kill switch (`guest:control` = `disabled`) `503 disabled`. The browser proves possession of its `did:key` by signing a CAIP-122 message over the peek nonce; the signature is base64url without padding (standard base64 is accepted). The nonce key is derived from `signing_key_pem` when one is configured, else random per process: without a configured signing key a restart, or a second instance, invalidates nonces issued before it (they live five minutes). Success sets `__Host-guest_session` (`Secure; HttpOnly; SameSite=Lax; Path=/`, `Max-Age` to the deadline); with a plain-http `base_url` (local development) the cookie is `guest_session` without `Secure`. The deadline is Redis `TIME` plus the invite's `session_secs`. Redeem makes no Synapse write.

### Variables outside the config struct

| Variable | Meaning |
|---|---|
| `RUST_LOG` | Log filter, see [Logging](#logging). |
| `AQUA_WEBAUTHN_REDIS_URL` | Unset or empty (default): passkeys live only in `webauthn:credential/*`. Set to a Redis URL: every passkey write is mirrored into aqua-auth's credential store there and reads fall back through it. The server refuses to start if the URL is set but the store cannot be opened. The legacy namespace stays authoritative, so unsetting it loses nothing. The URL carries the Redis password when that Redis has one; to keep the password out of the environment, leave it out of the URL and use `AQUA_WEBAUTHN_REDIS_PASSWORD_FILE`. |
| `AQUA_WEBAUTHN_REDIS_PASSWORD_FILE` | Path of a file holding the Redis password of `AQUA_WEBAUTHN_REDIS_URL`, read at start and put into that URL as its password, under exactly the rules of `redis_password_file` ([Secrets in files](#secrets-in-files)): an absolute path to a regular file, one trailing newline removed, no whitespace at either end. Start-up refuses it when the URL already carries a password (the file and an inline password together are never accepted), when the URL is a unix-socket URL of any spelling or has no host, when the file is unusable, and when it is set with no `AQUA_WEBAUTHN_REDIS_URL` (the store would stay off while its password looks configured). An empty value is unset. |

The image also ships `migrate-credentials`, which backfills existing passkeys into that store:
`migrate-credentials [--apply] [--source-redis URL] [--target-redis URL]` (an option takes its
value as the next argument or as `--option=value`). It is a dry run without `--apply`, only
adds keys, and can be re-run. A URL may carry the Redis password, so give it in the environment
rather than on the command line: the target defaults to `AQUA_WEBAUTHN_REDIS_URL` with the
password from `AQUA_WEBAUTHN_REDIS_PASSWORD_FILE`, the source to `REDIS_URL`. The tool prints
each endpoint as scheme, host, port and path only, and an argument it does not know without its
text.

## Logging

Logs go to stdout through `tracing`. `RUST_LOG` sets the filter (default
`siwx_oidc=info,tower_http=info,guest_audit=info,warn`; for example `RUST_LOG=siwx_oidc=debug,tower_http=debug`).
`SIWXOIDC_LOG_FORMAT=json` switches to one JSON object per line for log aggregation. Secrets,
tokens and key material are never logged; the signing key appears only as its `kid` (and, for
a generated key, a public-key fingerprint). A credential that a log line has to refer to (a
token, authorization code, device code, user code, session id, passkey credential id) appears
as a fingerprint, the first eight hex characters of its SHA-256, which you can compute for a
value you hold to find the lines about it: `printf %s "$value" | sha256sum | cut -c1-8`. A
request is logged by method and path, never by query.

## Running locally

```bash
docker run -d --rm --name siwx-redis -p 6379:6379 redis:7-alpine  # Redis on localhost:6379
(cd js/ui && npm ci && npm run build)  # login page into static/build
SIWXOIDC_BASE_URL=http://localhost:8000 cargo run
```

Run from the repository root: static assets are served from `./static`.

## Docker

CI (`.github/workflows/docker.yml`) publishes `ghcr.io/inblockio/siwx-oidc`. A push to `main`
is tagged `main`, `latest` and `sha-<short commit>`; a push to the `fork-stable` branch is
tagged `fork-stable` and `sha-…` (pushes that change only docs are not built); a published
GitHub release with a semver tag `vX.Y.Z` is tagged `X.Y.Z`, `X.Y` and `sha-…`. There are no
releases yet, so no semver tags exist. The image contains the `siwx-oidc` server, the
`migrate-credentials` tool and the built login page; it sets `SIWXOIDC_ADDRESS=0.0.0.0` and
exposes port 8000. Because `SIWXOIDC_` outranks `SIWEOIDC_`, a legacy `SIWEOIDC_ADDRESS` cannot
override that image default: use `SIWXOIDC_ADDRESS`. A config file goes in the working
directory, `/siwx-oidc`. `GET /health` answers when the server is up.

- **Unprivileged user.** The server runs as UID/GID 10001, not root. It writes nothing to
  disk (all state is in Redis), so it needs no writable volume; a mounted config file only
  has to be readable by UID 10001. Keep the port at 1024 or above (the default 8000 is):
  an unprivileged process cannot bind a lower one unless the runtime allows it.
- **Stopping.** SIGTERM (`docker stop`) and SIGINT stop the server gracefully: it stops
  accepting connections, answers the requests already in flight and exits with status 0,
  logging one `shutting down` line naming the signal. With no request in flight a stop takes
  well under a second, not the 10 s grace period; an open idle connection does not delay it
  (`tests/graceful_shutdown.rs`).
- **License notices.** `/usr/share/licenses/siwx-oidc/` holds `LICENSE`, `NOTICE` and the
  third-party license texts generated during the build: `THIRD-PARTY-LICENSES-rust.txt` for
  the crates linked into the binaries (cargo-about, configured in `about.toml`) and
  `THIRD-PARTY-LICENSES-js.txt` for the npm packages bundled into the login page. The image
  is built on Alpine Linux 3.24.2. Its packages declare their licenses in
  `/lib/apk/db/installed`, and `/usr/share/licenses/alpine/` holds the text of every license
  they declare (SPDX license-list-data, pinned by tag and checksum). `NOTICE` says where the
  packages' source is: the aports tag `v3.24.2` and Alpine's `distfiles/v3.24/`.
- **Building it yourself.** The base images are pinned by digest and the build uses
  `Cargo.lock` and `package-lock.json` as they are (`--locked`, `npm ci`). The build fails
  when a dependency brings a license outside the accepted lists in `about.toml` and
  `js/ui/third-party-licenses.js` (review the license, then add it), when cargo-about warns,
  for example about a stale clarification checksum (`scripts/third-party-notices.sh`), and
  when an Alpine package declares a license with no text in the `alpine_licenses` stage or
  `NOTICE` does not name the Alpine release. How to bump a base image is described at the
  top of the `Dockerfile`.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-key.pem
docker network create siwx
docker run -d --name redis --network siwx redis:7-alpine
docker run -d --name siwx-oidc --network siwx -p 8000:8000 \
  -e SIWXOIDC_BASE_URL=https://id.example.org \
  -e SIWXOIDC_REDIS_URL=redis://redis:6379 \
  -e SIWXOIDC_SIGNING_KEY_PEM="$(cat signing-key.pem)" \
  ghcr.io/inblockio/siwx-oidc:main
```

The `SIWXOIDC_` names need an image built with the `SIWXOIDC_` rename or later;
older images read only `SIWEOIDC_`, which remains accepted either way.

For a Matrix deployment add `SIWXOIDC_MAS_SHARED_SECRET`, `SIWXOIDC_SYNAPSE_ENDPOINT` and
`SIWXOIDC_MATRIX_SERVER_NAME`, and configure Synapse as described in
[matrix-integration.md](matrix-integration.md). A complete Synapse + Element Web + siwx-oidc
stack is maintained in [siwx-oidc-matrix-server](https://github.com/inblockio/siwx-oidc-matrix-server).

Redis holds passkeys and account links with no TTL, and dynamically registered clients for
30 days; enable Redis persistence (AOF or RDB) or they are lost on restart.

## Reverse proxy and CORS

siwx-oidc answers cross-origin requests itself: it sends `Access-Control-Allow-Origin: *` for
`GET`, `POST` and `OPTIONS` with `Content-Type` and `Authorization` headers. If your reverse
proxy also sets CORS headers (for example a restricted origin for the homeserver's web client),
**strip the upstream ones** in the proxy. Otherwise the browser sees two
`Access-Control-Allow-Origin` values, rejects the response, and the OIDC flow fails without a
clear error. In Caddy:

```caddyfile
(strip_upstream_cors) {
	header_down -Access-Control-Allow-Origin
	header_down -Access-Control-Allow-Methods
	header_down -Access-Control-Allow-Headers
	header_down -Access-Control-Allow-Credentials
	header_down -Access-Control-Expose-Headers
	header_down -Access-Control-Max-Age
	header_down -Vary
}

id.example.org {
	header Access-Control-Allow-Origin "https://element.example.org"
	reverse_proxy siwx-oidc:8000 {
		import strip_upstream_cors
	}
}
```

Check with `curl -sI https://id.example.org/.well-known/openid-configuration -H "Origin: https://element.example.org" | grep -ci access-control-allow-origin`,
which must print `1`. A fuller example, including the Matrix client-server paths siwx-oidc
serves, is [e2e/real-stack/Caddyfile](../e2e/real-stack/Caddyfile). `GET /resolve` is
unauthenticated by design; if you want it rate-limited, do it in the proxy.
