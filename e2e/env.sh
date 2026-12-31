# Shared env for the local E2E stack. `source` this.
#
# Default SIWEOIDC_PORT is 18080 (not 8080): this machine often has portal-e2e
# bound on :8080. Override with SIWEOIDC_PORT / SIWEOIDC_BASE_URL if needed.
export SIWEOIDC_ADDRESS=127.0.0.1
export SIWEOIDC_PORT="${SIWEOIDC_PORT:-18080}"
export SIWEOIDC_BASE_URL="${SIWEOIDC_BASE_URL:-http://localhost:${SIWEOIDC_PORT}}"
# Redis host port is separated out because up.sh must PUBLISH it, and the
# default 6379 is regularly already taken on this machine (the e2e-harness stack
# and assorted one-off redis containers). A hardcoded bind made the whole mock
# stack un-startable alongside them, which is a real reason these suites went
# unrun for two structural refactors (audit finding D12).
export SIWEOIDC_REDIS_PORT="${SIWEOIDC_REDIS_PORT:-6379}"
export SIWEOIDC_REDIS_URL="${SIWEOIDC_REDIS_URL:-redis://localhost:${SIWEOIDC_REDIS_PORT}}"
export SIWEOIDC_MAS_SHARED_SECRET="${SIWEOIDC_MAS_SHARED_SECRET:-testsecret}"
export SIWEOIDC_SYNAPSE_ENDPOINT="${SIWEOIDC_SYNAPSE_ENDPOINT:-http://localhost:8090}"
export SIWEOIDC_MATRIX_SERVER_NAME="${SIWEOIDC_MATRIX_SERVER_NAME:-matrix.test}"
export SIWEOIDC_REQUIRE_SECRET=false
export SIWEOIDC_LOG_FORMAT=pretty
export RUST_LOG="${RUST_LOG:-siwx_oidc=info,tower_http=warn,warn}"
export SYNAPSE_MOCK_SECRET="${SYNAPSE_MOCK_SECRET:-testsecret}"
export SYNAPSE_MOCK_PORT="${SYNAPSE_MOCK_PORT:-8090}"
# The mock keys its device/lifecycle/profile state on `@localpart:server`, so it
# must agree with SIWEOIDC_MATRIX_SERVER_NAME: the MAS wire format is
# localpart-scoped, and the mock is the side that rebuilds the mxid.
export SYNAPSE_MOCK_SERVER_NAME="${SYNAPSE_MOCK_SERVER_NAME:-$SIWEOIDC_MATRIX_SERVER_NAME}"
# Since the Synapse 1.157 port the mock's ADMIN surface validates the minted
# `msa_` token by really introspecting it at siwx-oidc, exactly as Synapse's
# MasDelegatedAuth does. Without this the mock cannot authorise ANY admin call
# (deliberately: it refuses rather than rubber-stamping). See e2e/synapse_mock.py.
export SYNAPSE_MOCK_OIDC_BASE="${SYNAPSE_MOCK_OIDC_BASE:-$SIWEOIDC_BASE_URL}"
# `matrix_host()` in tests/e2e_device_code.rs, tests/e2e_msc3861.rs and
# tests/e2e_session_teardown.rs. Its built-in default is :8448 -- a REAL Synapse
# -- which the mock stack does not run, so those suites died on a refused
# connection inside a bare `.unwrap()`. The mock serves the two C-S routes they
# drive (GET account/whoami, GET devices) through a real introspection against
# siwx-oidc. Overridable, because a real-stack run must still point at Synapse.
export MATRIX_HOST="${MATRIX_HOST:-http://localhost:${SYNAPSE_MOCK_PORT}}"
# A static client for tests/e2e_client_lifetime.rs. The `if` form is needed because a
# `${VAR:-...}` default cannot contain the JSON's closing brace.
if [ -z "${SIWXOIDC_DEFAULT_CLIENTS__E2ESTATIC:-}" ]; then
  export SIWXOIDC_DEFAULT_CLIENTS__E2ESTATIC='{"secret":"not-a-secret-e2e-fixture","metadata":{"redirect_uris":["http://localhost:0/callback"],"token_endpoint_auth_method":"none"}}'
fi
# A generic-class static client (the kind a mail client is) for tests/e2e_generic_client.rs,
# and the mail domain its mailbox claim needs. It may be granted `openid`, `io.inblock.mail` and
# `offline_access` and never a Matrix scope, and it may refresh.
#
# It belongs to the Matrix-mode server only: a generic-class client needs a Synapse, so a
# generic-mode server (the second server of e2e_backchannel_logout) refuses to start with one.
# Start that server without both variables.
export SIWXOIDC_MAIL_DOMAIN="${SIWXOIDC_MAIL_DOMAIN:-matrix.test}"
if [ -z "${SIWXOIDC_DEFAULT_CLIENTS__MAILE2E:-}" ]; then
  export SIWXOIDC_DEFAULT_CLIENTS__MAILE2E='{"secret":"not-a-secret-e2e-fixture","class":"generic","allowed_scopes":["openid","io.inblock.mail","offline_access"],"metadata":{"redirect_uris":["http://localhost:0/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}}'
fi
# A resource server (RFC 8707) for tests/e2e_resource_binding.rs: a request that names it is
# granted its scopes and gets RFC 9068 JWT access tokens with its URI as `aud`. No server
# listens there; the suite verifies the tokens against `/jwk` itself. Mode-independent.
if [ -z "${SIWXOIDC_RESOURCES__MCPE2E:-}" ]; then
  export SIWXOIDC_RESOURCES__MCPE2E='{"uri":"http://mcp.test/mcp","scopes":["aqua:read","aqua:write"]}'
fi
# A receiver with named apps, existing accounts only and a sentence (tests/e2e_resource_binding.rs,
# e2e/browser/receiver-real.spec.mjs), and its one app, a generic-class static client.
#
# Like the mail client, both belong to the Matrix-mode server only: a generic-mode server
# (the second server of e2e_backchannel_logout) refuses a generic-class client, and a receiver
# that names a missing client or wants existing accounts without a Synapse. Start that server
# without SIWXOIDC_RESOURCES__DIRE2E and SIWXOIDC_DEFAULT_CLIENTS__DIRE2E.
if [ -z "${SIWXOIDC_RESOURCES__DIRE2E:-}" ]; then
  export SIWXOIDC_RESOURCES__DIRE2E='{"uri":"http://directory.test/io.inblock/directory","scopes":["directory:search"],"apps":["dire2e"],"account":"existing","sentence":"{app} may search the directory for you and learns which Element account is yours."}'
fi
if [ -z "${SIWXOIDC_DEFAULT_CLIENTS__DIRE2E:-}" ]; then
  export SIWXOIDC_DEFAULT_CLIENTS__DIRE2E='{"secret":"not-a-secret-e2e-fixture","class":"generic","allowed_scopes":["openid","offline_access"],"metadata":{"client_name":"Aqua Directory E2E","redirect_uris":["http://localhost:0/callback"],"token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code","refresh_token"]}}'
fi
