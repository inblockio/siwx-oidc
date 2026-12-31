#!/usr/bin/env bash
#
# run-tests.sh: run the tests of the Synapse module inblock_directory
# (docs/directory-search.md) in Synapse's own test framework.
#
# WHY. The module calls a few Synapse internals (listed at the top of
# inblock_directory/module.py). They can change in any release, so these tests are a
# step of every Synapse version change.
#
# HOW. Clones element-hq/synapse at the tag (shallow), makes a venv, installs Synapse
# with its test extras, and runs the tests with `trial` from the checkout, with this
# directory on PYTHONPATH. Nothing is installed into the system Python and nothing is
# copied into the checkout. The first run builds Synapse's Rust extension (a minute or
# two); later runs reuse the venv.
#
# The Synapse tag is written down in the file `synapse-version` next to this script, the
# number of tests in `expected-tests`. A run of all tests is green only when exactly that
# many tests ran and passed and every test file loaded: a run that finds no failure
# because it ran less is red. Change the number together with the tests.
#
# Usage:
#   synapse-modules/run-tests.sh                  # all tests, on SQLite
#   synapse-modules/run-tests.sh --postgres       # the same on PostgreSQL; comes first, test ids may follow
#   synapse-modules/run-tests.sh inblock_directory_tests.test_directory_module.DirectoryModuleTestCase.test_term_bounds
#                                                 # arguments replace the default target and go to trial
#   SYNAPSE_TAG=v1.167.1 synapse-modules/run-tests.sh   # another tag than the file's
#   synapse-modules/run-tests.sh --print-tag      # print the tag that would be tested and exit
#
# CI. The job "inblock_directory tests" in .github/workflows/ci.yml runs this script.
#
# --postgres needs a reachable server and its login in SYNAPSE_POSTGRES_HOST, _PORT, _USER and
# _PASSWORD (Synapse's test harness creates and drops its own databases there). The script
# installs psycopg2-binary into the venv for it.
#
# The module checks signatures with `joserfc`, in the version written down in the file
# `joserfc-version` next to this script; the script installs it into the venv.
#
# Needs: git, network on the first run, a Rust toolchain (cargo) for the extension, and
# either `uv` (preferred) or python3.13 with venv.
# Env:
#   SYNAPSE_TAG                tag to test against (default: the file synapse-version)
#   SIWX_DIRECTORY_TESTS_DIR   where the checkout, venv and trial output live, on disk and
#                              never tmpfs (default ~/.cache)
#
# Exit code: trial's if it is not 0; 1 if tests are missing or a file did not load, or if a
# test was skipped (also with test ids as arguments); 2 for a setup problem.

set -euo pipefail

MODULES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

POSTGRES=0
[ "${1:-}" != "--postgres" ] || { POSTGRES=1; shift; }

case "${1:-}" in
  -h|--help) sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
esac

TAG="${SYNAPSE_TAG:-$(cat "${MODULES_DIR}/synapse-version")}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot determine the Synapse tag (got '${TAG}')" >&2; exit 2; }

if [ "${1:-}" = "--print-tag" ]; then echo "$TAG"; exit 0; fi

BASE="${SIWX_DIRECTORY_TESTS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}}"
# Absolute: trial runs from the checkout, and the check for /tmp below must see the real place.
BASE="$(realpath -m "$BASE")"
SRC="${BASE}/synapse-${TAG}"
VENV="${BASE}/synapse-${TAG}-venv"
STAMP="${VENV}/.inblock-directory-tests-installed"
TRIAL_TMP="${BASE}/synapse-${TAG}-trial-temp"

case "$BASE" in /tmp|/tmp/*) echo "refusing to build under /tmp (RAM-backed): set SIWX_DIRECTORY_TESTS_DIR" >&2; exit 2 ;; esac

if [ ! -d "${SRC}/.git" ]; then
  mkdir -p "$BASE"
  git clone -q --depth 1 --branch "$TAG" https://github.com/element-hq/synapse "$SRC"
fi
[ "$(git -C "$SRC" describe --tags --exact-match 2>/dev/null)" = "$TAG" ] \
  || { echo "${SRC} is not a checkout of ${TAG}" >&2; exit 2; }

# One line of context at the top of a CI log: which Synapse, where it lives.
[ -z "${CI:-}" ] || echo "run-tests.sh: Synapse ${TAG}, working directory ${BASE}" >&2

if [ ! -f "$STAMP" ]; then
  command -v cargo >/dev/null || { echo "need cargo (a Rust toolchain) to build Synapse's Rust extension" >&2; exit 2; }
  if command -v uv >/dev/null; then
    uv venv --clear --python 3.13 "$VENV"
    VIRTUAL_ENV="$VENV" uv pip install -e "${SRC}[test]"
  else
    command -v python3.13 >/dev/null || { echo "need uv or python3.13" >&2; exit 2; }
    python3.13 -m venv "$VENV"
    "${VENV}/bin/pip" install -e "${SRC}[test]"
  fi
  touch "$STAMP"
fi

# Outside the block above, so that a venv made earlier gets it too and follows the file.
JOSERFC="$(cat "${MODULES_DIR}/joserfc-version")"
[[ "$JOSERFC" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "joserfc-version: not a version: '${JOSERFC}'" >&2; exit 2; }
pip_install() {
  if command -v uv >/dev/null; then VIRTUAL_ENV="$VENV" uv pip install "$@"
  else "${VENV}/bin/pip" install "$@"; fi
}
if [ "$("${VENV}/bin/python" -c 'from importlib.metadata import version; print(version("joserfc"))' 2>/dev/null)" != "$JOSERFC" ]; then
  pip_install "joserfc==${JOSERFC}"
fi

if [ "$POSTGRES" = 1 ]; then
  for v in SYNAPSE_POSTGRES_HOST SYNAPSE_POSTGRES_USER SYNAPSE_POSTGRES_PASSWORD; do
    [ -n "${!v:-}" ] || { echo "--postgres needs ${v}" >&2; exit 2; }
  done
  export SYNAPSE_POSTGRES=1
  "${VENV}/bin/python" -c 'import psycopg2' 2>/dev/null || pip_install psycopg2-binary
  TRIAL_TMP="${TRIAL_TMP}-postgres"
fi

# trial runs from the checkout so that Synapse's `tests` package (the framework) imports.
cd "$SRC"
export PYTHONPATH="${MODULES_DIR}${PYTHONPATH:+:${PYTHONPATH}}"

# A test file that does not load is counted and named on its own.
NOT_LOADED=0
for file in "${MODULES_DIR}"/inblock_directory_tests/test_*.py; do
  [ -e "$file" ] || continue
  name="inblock_directory_tests.$(basename "$file" .py)"
  "${VENV}/bin/python" -c 'import importlib, sys; importlib.import_module(sys.argv[1])' "$name" \
    || { echo "run-tests.sh: NOT LOADED: ${name}" >&2; NOT_LOADED=$((NOT_LOADED + 1)); }
done

ALL=0
if [ "$#" -eq 0 ]; then ALL=1; set -- inblock_directory_tests; fi

LOG="${TRIAL_TMP}.log"
RC=0
"${VENV}/bin/python" -m twisted.trial --temp-directory "$TRIAL_TMP" "$@" 2>&1 | tee "$LOG" || RC=$?

# trial's last lines: "Ran N tests in ...s" and "PASSED (successes=N)" or "FAILED (...)".
RAN="$(sed -n 's/^Ran \([0-9]*\) tests\{0,1\} in .*/\1/p' "$LOG" | tail -n1)"
RESULT="$(grep -E '^(PASSED|FAILED)' "$LOG" | tail -n1 || true)"
count() { local n; n="$(sed -n "s/.*[( ]$1=\([0-9]*\).*/\1/p" <<<"$RESULT")"; echo "${n:-0}"; }
PASSED="$(count successes)"
SUMMARY="ran ${RAN:-0}, passed ${PASSED}, failed $(count failures), errors $(count errors), skipped $(count skips), test files not loaded ${NOT_LOADED}"

if [ "$ALL" = 1 ]; then
  EXPECTED="$(cat "${MODULES_DIR}/expected-tests")"
  SUMMARY="expected ${EXPECTED}, ${SUMMARY}"
  if [ "${RAN:-0}" != "$EXPECTED" ] || [ "$PASSED" != "$EXPECTED" ]; then
    [ "$RC" != 0 ] || RC=1
  fi
fi
# A skipped test is a test that did not run: red, whichever tests were asked for.
[ "$(count skips)" = 0 ] || [ "$RC" != 0 ] || RC=1
[ "$NOT_LOADED" = 0 ] || [ "$RC" != 0 ] || RC=1

echo "run-tests.sh: Synapse ${TAG}: ${SUMMARY}"
exit "$RC"
