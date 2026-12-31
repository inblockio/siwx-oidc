# Directory search module

`inblock_directory` is a Synapse module with two searches for people. Each is served only
when its setting is present.

- **For services (v1).** An admitted **service account** asks "whom may this person find
  under this term?" and gets exactly the people Synapse's own user directory would show
  that person.
- **By pass (v2).** An app sends a signed pass of the person who is signed in to it, and
  gets the people that person has written with, by name. See [Search by pass](#search-by-pass-v2).

Both return local users with the raw `io.inblock.did` profile field (the DID and the
provider's proof). Both are lookup only: the module never verifies the proof and it grants
nothing. The caller verifies the proof against siwx-oidc's JWKS.

Code: `synapse-modules/inblock_directory/`. Tests: `synapse-modules/run-tests.sh`. The image
and the entrypoint that run it are in
[siwx-oidc-matrix-server](https://github.com/inblockio/siwx-oidc-matrix-server).
Design and the consumers (a Rust client, a node's share dialog): aqua-ops
`docs/directory-registry/plan.md` (PR #204), section 4.2 is this contract.

The sections from here to "Cutting a service off" are about the search for services (v1),
unless they say otherwise.

## Endpoint

`POST /_synapse/client/io.inblock/directory/v1/search` on the client listener. POST, so
the search term stays out of access logs. The path reaches Synapse through a proxy
catch-all; no proxy rule is needed. Only POST is served.

Request (JSON object, at most 4 KiB), authenticated with the service's Matrix access
token as `Authorization: Bearer ...`:

```json
{ "asker": "@person:example.org", "term": "ada", "limit": 10 }
```

- `asker`: a Matrix user ID, printable, no spaces, at most 255 characters.
- `term`: a string, 1 to 64 characters after trimming, no control characters, and text that
  UTF-8 can encode (a JSON escape for a lone surrogate such as `\ud800` is refused; a
  surrogate pair is one character and fine). The trimmed value is what Synapse searches for.
- `limit`: an integer from 1 to `max_limit`; default 10 (or `max_limit` when that is lower).

Response `200`:

```json
{ "results": [
    { "user_id": "@ada:example.org", "display_name": "Ada",
      "did_field": { "did": "did:key:z...", "proof": "..." } },
    { "user_id": "@remote:other.example", "display_name": "Remy" } ],
  "limited": false }
```

- Rows come back in Synapse's order, remote users included, so the set equals what
  `/_matrix/client/v3/user_directory/search` returns for the same asker. Synapse's
  `avatar_url` is not passed on.
- `did_field` is the user's `io.inblock.did` profile value as stored (normally
  `{"did", "proof"}`). It is absent for remote users and for users without the field.
  Treat it as untrusted until verified.

## Who gets what

| Case | Answer |
|---|---|
| No token or an invalid token | `401 M_UNKNOWN_TOKEN` (Synapse alone would say `M_MISSING_TOKEN` for no token; the contract says one code) |
| Requester is an application service (an appservice token, whatever `user_id` it names) | `403 M_FORBIDDEN` |
| Requester not in `admitted_services`, or its account is deactivated, locked or guest-typed, or the account lookup fails | `403 M_FORBIDDEN` |
| A valid token whose user has no `users` row, an admitted MXID included | `500 M_FORBIDDEN`, error text `User not found`: Synapse's own auth (`api/auth/mas.py`) answers before the module runs, so this is not the module's 403 |
| Body too large | `413 M_TOO_LARGE` |
| Body not JSON or not an object | `400 M_NOT_JSON` / `400 M_BAD_JSON` |
| `asker`, `term` or `limit` out of bounds, or a `term` that is not encodable as UTF-8 | `400 M_INVALID_PARAM` |
| `user_directory.enabled` is false | `{"results": [], "limited": false}` |
| Asker not a local user, or missing, deactivated, locked or guest-typed (or the lookup fails) | `{"results": [], "limited": false}`, and the search is not run |
| Per-asker rate limit exceeded | `429 M_LIMIT_EXCEEDED` |
| The search itself fails | `500 M_UNKNOWN`, fixed text |

The **account check** reads the `users` row: it must exist, not be deactivated, not be
locked, and its `user_type` must not be the guest marker (Synapse's own guest flag is never
set under delegated auth, so the user type is the only signal). The marker is the
`guest_user_type` setting, `io.inblock.guest` unless the entrypoint passes another value
(`GUEST_POLICY_USER_TYPE`, the one the guest policy module is configured with). Synapse's
token check does not look at locked or deactivated accounts, which is why the module does;
the check runs on every request, so locking an admitted service takes effect at once even
while Synapse still caches the token. A missing row never reaches the module (see the
`500 User not found` row above); the module's own check for it is a second line.

An **application service** token never gets results. An appservice names the user it acts
as with `?user_id=`, so with an admitted service's MXID inside its namespace it would look
like that service; the module refuses any requester that is an application service
(`requester.app_service_id` is set). A service signs in as an ordinary user.

The empty answer for a bad asker has the same body as "no match", **but it does not hide
whether an asker exists, and an admitted service can tell**: a missing, deactivated, locked,
guest-typed or remote asker always gets the empty object, an existing one gets at least the
members of public rooms when there are any, and only an existing asker's bucket ever reaches
the rate limit's `429` (a bad asker returns before the limiter). So a service can learn
whether an MXID is a live local account. That is accepted: whether a DID has an account is
already public through siwx-oidc `GET /resolve`, which anyone can call. The check exists so
that Synapse's search is not run for an asker that does not exist (it would still return the
members of public rooms), not to keep accounts secret.

The **rate limit** is Synapse's own limiter with the `rc_user_directory` settings, one
bucket per asker.

## Configuration

```yaml
modules:
  - module: inblock_directory.DirectoryModule
    config:
      admitted_services: ["@dir-service:example.org"]
      max_limit: 20
      guest_user_type: io.inblock.guest
      did_field: io.inblock.did
```

- `admitted_services` (required, unless `pass` is set; without it there is no v1): non-empty list of Matrix user IDs. Every entry must be
  well formed and a user of this homeserver; otherwise Synapse refuses to start. The list
  is per environment and public: it names accounts, not secrets.
- `max_limit` (optional, default 20): 1 to 50 (Element's own search clamps at 50).
- `guest_user_type` (optional, default `io.inblock.guest`): the `user_type` that marks a guest
  account, which is neither an admitted service nor an asker. 1 to 255 characters from
  `A-Za-z0-9._-`. It must be the value the guest policy module uses.
- `did_field` (optional, default `io.inblock.did`): the profile field whose raw value
  becomes `did_field` in a row. Synapse's identifier grammar `^[a-z][a-z0-9_.-]{0,254}$`.
  It must be the field siwx-oidc writes and the field protection denylists.
- `pass` (optional): the search by pass, see [its settings](#settings).
- Any other key is refused.

The Synapse image of siwx-oidc-matrix-server takes the module from this repository at one
fixed commit ([`dockerfiles/Dockerfile`](https://github.com/inblockio/siwx-oidc-matrix-server/blob/main/dockerfiles/Dockerfile)), and
[`entrypoints/matrix_server.sh`](https://github.com/inblockio/siwx-oidc-matrix-server/blob/main/entrypoints/matrix_server.sh)`::apply_directory_search`
registers it on every boot, from environment variables (they reach the container through
`.env`; see [`env.example`](https://github.com/inblockio/siwx-oidc-matrix-server/blob/main/env.example)):

| Variable | Meaning |
|---|---|
| `DIRECTORY_ADMITTED_SERVICES` | Comma separated MXIDs; spaces around a comma are ignored. Unset or empty: the module is **not** registered and an entry from an earlier boot is removed. Any malformed entry, or a module that cannot be imported, refuses to start. |
| `DIRECTORY_MAX_LIMIT` | Optional, 1 to 50. |
| `GUEST_POLICY_USER_TYPE` | Not a setting of this module: read, with the guest policy's default `io.inblock.guest`, and written as `guest_user_type` on every boot. A value outside `A-Za-z0-9._-` (1 to 255 characters) refuses to start. |
| `SIWX_DID_PROFILE_FIELD` | Not a setting of this module: read, with the field protection's default `io.inblock.did`, and written as `did_field` on every boot. A value outside Synapse's identifier grammar refuses to start. |

The two last values are checked only when `DIRECTORY_ADMITTED_SERVICES` is set, and the
refusal never prints them.

The function removes its own `modules:` entry and adds it again, so other modules stay,
and it runs before `apply_did_field_protection`, which stays last.

## Logs

One INFO line per query on the logger `inblock_directory`:

```
directory search: requester=@dir-service:example.org asker=@person:example.org results=3
```

**The term is never logged**, nor the request body, nor an exception message from the
search (an error logs the exception class only). The module does not use Synapse's JSON
body helper because that helper logs the body when it cannot parse it. One thing the
module cannot cover: Synapse's own database logger (`synapse.storage.SQL`) prints query
arguments at DEBUG, which includes the term, as it does for Element's own search. Do not
run that logger at DEBUG in production.

## Cutting a service off

In this order, fastest first: remove it from `DIRECTORY_ADMITTED_SERVICES` and restart
Synapse (immediate); lock or deactivate its account (the module refuses a locked or
deactivated requester at once); delete its device and its siwx-oidc grant. An access token
alone lasts 5 minutes, and Synapse caches a positive token check for 2.

## Search by pass (v2)

`POST /_synapse/client/io.inblock/directory/v2/search` on the client listener. It is called
by the server of an app, not by a browser. Only POST is served.

```
Authorization: Bearer <pass>
{ "term": "ada", "limit": 10 }
```

- `term`: a string, 1 to 64 characters after trimming, no control characters.
- `limit`: an integer from 1 to 20, default 10.
- Nothing else is accepted: no other key, no query string, at most 4 KiB. **Who asks is
  taken from the pass alone**; a request cannot name anybody.

```json
{ "account": "@me:example.org", "limited": false,
  "results": [
    { "user_id": "@ada:example.org", "display_name": "Ada",
      "did_field": { "did": "did:key:z...", "proof": "..." } },
    { "user_id": "@remote:other.example", "display_name": "Remy" } ] }
```

`account` is the account of the pass. Rows are sorted by name; `limited` says that more
matched than `limit`. `did_field` is as for v1: local users only, and untrusted until
verified. A contact without any name has `"display_name": null`.

### The pass

An access token of siwx-oidc, sent in one `Authorization: Bearer` header of at most 4096
bytes. All of this must hold:

| Part | Requirement |
|---|---|
| `typ`, `alg` | `at+jwt`, `ES256` |
| `kid` and signature | the **first** key of the published key set |
| `iss` | exactly the setting `issuer`, a slash at the end included |
| `aud` | exactly the setting `receiver`, as one string (not a list) |
| `scope` | holds the word `directory:search`, other words may stand beside it |
| `iat`, `exp` | both present, not ended, `iat` at most 5 seconds ahead, `exp - iat` at most 600 seconds |
| `matrix_account` | an account of this server |
| `client_id` | the app, 1 to 255 characters |

`sub` is not used.

### Answers

| Status | When | What the app does |
|---|---|---|
| `200` | the result, `results` may be empty | |
| `401 M_UNKNOWN_TOKEN` `Pass not accepted` | no pass, or one that is not accepted: the same answer for every reason, given before the database is asked | get a new pass, once |
| `403 M_FORBIDDEN` | the account of the pass is deactivated, locked, suspended, a guest or unknown here; read on every request | |
| `400`, `413` | a request that does not follow the rules above | |
| `429 M_LIMIT_EXCEEDED` | a limit is reached; `retry_after_ms` and `Retry-After` say how long | wait |
| `503 M_UNKNOWN` `Try again later` | there is no current key to check the pass with (with `Retry-After`, in seconds), or Synapse is rebuilding its user directory | send the same pass again later |
| `500 M_UNKNOWN` `Directory search failed` | an error; nothing about it is in the answer | |

The pass is checked first, then the request, then the limits, then the account.

### Who is a contact

A person is found when all of this holds at the moment of the search:

- both are joined to the same room, and that room is **private** as Synapse's user directory
  sees it (not open to everybody to join, and its history not readable by everybody);
- **both have sent a message** in that room. A message is `m.room.message`, or anything sent
  encrypted (`m.room.encrypted`; the server cannot see what is inside). Joins, name changes
  and unencrypted reactions, stickers or polls do not count, nor does a state event of one of
  those two types. A deleted (redacted) message still counts; a message that the server has
  removed (message retention, history purge) does not;
- the person's account, if it is on this server, is not deactivated, locked or suspended.

Public rooms never make a contact. Leaving a room ends the contact at once. A new room can
take a moment to show, until Synapse's user directory has seen it, and a room that has just
become public can count until Synapse's own updater has caught up.

A name is matched by the beginnings of its words: every word of `term` must begin a word of
the name, without regard to case. Accents are kept (`e` does not find `é`), and characters
such as `%`, `_` or `*` mean themselves. The name is the one in Synapse's user directory,
else the one in the shared room; somebody without a name is matched by the local part of
the Matrix ID.

### Limits

| Counted per | Default | Setting |
|---|---|---|
| person (`matrix_account`) | 1 request a second, 30 in one burst | `pass.rc_person` |
| app (`client_id`) | 10 requests a second, 200 in one burst | `pass.rc_app` |

A request refused for the person does not count for the app. The counts are kept in memory
by each Synapse instance.

### Settings

```yaml
modules:
  - module: inblock_directory.DirectoryModule
    config:
      pass:
        issuer: "https://siwx.example.org/"
        receiver: "https://matrix.example.org/_synapse/client/io.inblock/directory"
        jwks_url: "http://siwx-oidc:8080/jwk"
        rc_person: { per_second: 1, burst_count: 30 }   # optional
        rc_app: { per_second: 10, burst_count: 200 }    # optional
```

- `issuer`, `receiver`, `jwks_url` are all required with `pass`, as `http` or `https`
  addresses. `jwks_url` is where the module reads the keys, so it may be an internal address;
  it needs a path and no query.
- A wrong, unknown or missing entry stops Synapse's start, and so does `pass` while
  `user_directory.enabled` is false.
- `guest_user_type` and `did_field` (above) hold for both searches; `max_limit` is v1 only.
- The module needs `joserfc`, in the version in `synapse-modules/joserfc-version`.

### Keys

The module keeps the first key of the published set in memory. It reads the set at start,
every 300 seconds, and when a pass names another key id; after a successful read it waits at
least 30 seconds before the next one, after a failed one 5. A read fails when the set cannot
be fetched within 10 seconds or its first entry is not a usable P-256 key with a key id.

So a new signing key is taken over at once or within the pause, and the old one stops
counting at the next read, at most 5 minutes later. If the set cannot be read, the kept key
stays in use until the last successful read is 15 minutes old; after that every pass gets
`503` until a read succeeds.

At start the module also reads `.well-known/openid-configuration` beside `jwks_url` (again
with each timed read until it got it once) and logs an **error** if the issuer named there
differs from the setting `issuer`. It only logs: passes are compared with the setting.

### Logs of the search by pass

```
directory v2: app=<client_id> results=3
directory v2 refused: receiver
directory v2 failed: OperationalError
```

One line per result, with the app and the number of results (the time comes with the log
line); one with a fixed reason word per refused pass or account. **The word searched for, the
person who asks and the people found are never logged**, also not on an error. Synapse's own
lines for a request hold its address line and no user, and for a `429` also which of the two
limits it was. Do not run `synapse.storage.SQL` at DEBUG in production: it prints query
arguments, which include the account that asks.

## Tests and Synapse bumps

`synapse-modules/run-tests.sh` runs the tests in Synapse's own test framework at the tag in
`synapse-modules/synapse-version`, on SQLite or, with `--postgres`, on PostgreSQL: the check of
a pass, the contacts from the database (with a time bound), the search by pass through the HTTP
resource, and for v1 delegated auth with a fake introspection endpoint, the
module loaded through `modules:`, every case through the HTTP resource, including "same user
set as the user directory servlet for the same asker". The number of tests is written down in
`synapse-modules/expected-tests`; a run that ran or passed another number is red.
In siwx-oidc-matrix-server, `scripts/directory-search-accept.sh` covers the entrypoint
function, and its Dockerfile imports the module with the installed Synapse at build time.

The module uses a few Synapse internals (listed at the top of
`module.py`, `pass_search.py`, `pass_check.py` and `contacts.py` in
`synapse-modules/inblock_directory/`; the search by pass also reads Synapse's database tables). They can change in any release. CI runs the
tests here on every pull request that changes code, and siwx-oidc-matrix-server runs them at
the Synapse tag of its image, so they are a step of its Synapse bump procedure
([`patches/synapse/README.md`](https://github.com/inblockio/siwx-oidc-matrix-server/blob/main/patches/synapse/README.md), rule 4). Three of the internals
they cover are looked up per request, so an image that imports the module can still fail every
search; only these tests show that.
