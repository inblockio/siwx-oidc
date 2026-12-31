#!/usr/bin/env bash
# Bring up the local E2E stack: Redis + Synapse mock + siwx-oidc, all in podman
# (the host sandbox reaps host processes that bind a listening socket, so every
# listener runs in a container; ubuntu:rolling matches the host glibc 2.43 so the
# natively-built debug binary runs as-is).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
# shellcheck disable=SC1091
source "$REPO/e2e/env.sh"

cargo build --bin siwx-oidc

podman rm -f siwx-e2e-redis siwx-e2e-mock siwx-e2e-oidc >/dev/null 2>&1 || true

# Named volume + AOF: an anonymous, unpersisted Redis meant every up.sh silently
# wiped all session state (WebAuthn credentials, device codes, refresh tokens,
# the reverse indices) on every bring-up -- exactly the failure mode this
# durability work exists to prevent. `podman rm -f` above removes only the
# CONTAINERS (correct and expected); it never touches the volume (no `-v`
# there), so the data survives a routine stack recycle.
podman volume exists siwx-e2e-redis-data || podman volume create siwx-e2e-redis-data >/dev/null

podman run -d --name siwx-e2e-redis -p "127.0.0.1:${SIWEOIDC_REDIS_PORT}:6379" \
  -v siwx-e2e-redis-data:/data \
  docker.io/library/redis:7-alpine redis-server --appendonly yes >/dev/null

# Gate on Redis actually answering before starting siwx-oidc against it. The
# /health poll at the bottom of this script only proves siwx-oidc's own HTTP
# listener came up -- it says nothing about whether its Redis backend was
# reachable in time, so a slow Redis start previously surfaced as a confusing
# siwx-oidc-side failure instead of a plain "redis isn't up yet".
redis_ready=false
for i in $(seq 1 60); do
  if podman exec siwx-e2e-redis redis-cli ping 2>/dev/null | grep -q PONG; then
    redis_ready=true
    break
  fi
  sleep 0.5
done
if [ "$redis_ready" != "true" ]; then
  echo "redis did not become ready (siwx-e2e-redis)" >&2
  podman logs siwx-e2e-redis | tail -20 >&2
  exit 1
fi

podman run -d --name siwx-e2e-mock --network host \
  -v "$REPO/e2e:/app:ro" \
  -e SYNAPSE_MOCK_SECRET="$SYNAPSE_MOCK_SECRET" -e SYNAPSE_MOCK_PORT="$SYNAPSE_MOCK_PORT" \
  -e SYNAPSE_MOCK_SERVER_NAME="$SYNAPSE_MOCK_SERVER_NAME" \
  -e SYNAPSE_MOCK_OIDC_BASE="$SYNAPSE_MOCK_OIDC_BASE" \
  docker.io/library/python:3-alpine python /app/synapse_mock.py >/dev/null

# Gate on the MOCK answering before siwx-oidc starts against it.
#
# up.sh used to gate only on siwx-oidc's own /health at the bottom, which says
# nothing about the mock: the python container needs a moment to bind, so a
# suite launched in the same command as `up.sh` hit a mock that was not
# listening yet and reported 5 of 6 account-management tests FAILED in 0.03s,
# every one of them green on a warm retry a minute later. A harness whose
# verdict depends on how fast the next command runs is worse than a slow one --
# and the same readiness argument already applies to Redis just above.
mock_ready=false
for i in $(seq 1 60); do
  if curl -sf "http://localhost:${SYNAPSE_MOCK_PORT}/health" >/dev/null 2>&1; then
    mock_ready=true
    break
  fi
  sleep 0.5
done
if [ "$mock_ready" != "true" ]; then
  echo "synapse mock did not become ready on :${SYNAPSE_MOCK_PORT}" >&2
  podman logs siwx-e2e-mock | tail -20 >&2
  exit 1
fi

podman run -d --name siwx-e2e-oidc --network host -w /app -v "$REPO:/app:z" \
  -e SIWEOIDC_ADDRESS="$SIWEOIDC_ADDRESS" -e SIWEOIDC_PORT="$SIWEOIDC_PORT" \
  -e SIWEOIDC_BASE_URL="$SIWEOIDC_BASE_URL" \
  -e SIWEOIDC_REDIS_URL="$SIWEOIDC_REDIS_URL" \
  -e SIWEOIDC_MAS_SHARED_SECRET="$SIWEOIDC_MAS_SHARED_SECRET" \
  -e SIWEOIDC_SYNAPSE_ENDPOINT="$SIWEOIDC_SYNAPSE_ENDPOINT" \
  -e SIWEOIDC_MATRIX_SERVER_NAME="$SIWEOIDC_MATRIX_SERVER_NAME" \
  -e SIWEOIDC_REQUIRE_SECRET="$SIWEOIDC_REQUIRE_SECRET" \
  -e SIWXOIDC_DEFAULT_CLIENTS__E2ESTATIC="$SIWXOIDC_DEFAULT_CLIENTS__E2ESTATIC" \
  -e SIWXOIDC_DEFAULT_CLIENTS__MAILE2E="$SIWXOIDC_DEFAULT_CLIENTS__MAILE2E" \
  -e SIWXOIDC_MAIL_DOMAIN="$SIWXOIDC_MAIL_DOMAIN" \
  -e SIWXOIDC_RESOURCES__MCPE2E="$SIWXOIDC_RESOURCES__MCPE2E" \
  -e SIWXOIDC_RESOURCES__DIRE2E="$SIWXOIDC_RESOURCES__DIRE2E" \
  -e SIWXOIDC_DEFAULT_CLIENTS__DIRE2E="$SIWXOIDC_DEFAULT_CLIENTS__DIRE2E" \
  -e RUST_LOG="$RUST_LOG" \
  docker.io/library/ubuntu:rolling /app/target/debug/siwx-oidc >/dev/null

for i in $(seq 1 60); do
  if curl -sf "${SIWEOIDC_BASE_URL}/health" >/dev/null 2>&1; then
    echo "stack up (${SIWEOIDC_BASE_URL})"
    exit 0
  fi
  sleep 0.5
done
echo "siwx-oidc did not become healthy on ${SIWEOIDC_BASE_URL}" >&2
podman logs siwx-e2e-oidc | tail -20 >&2
exit 1
