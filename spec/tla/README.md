# TLA+ Formal State Machine (`spec/tla/`)

Modular TLA+ specification checked by **TLC** in CI (`tla-model-check` in `.github/workflows/ci.yml`),
covering the full login, passkey/wallet ceremony, OAuth grant & Synapse device lifecycle,
cross-signing/4S/QR reset flow, and Element Web window/modal/popup/busy-overlay exclusivity.

Every module carries Snowcat `\* @type:` comments for future Apalache compatibility while keeping
CI fast and deterministic on TLC (`tla2tools.jar` `v1.7.4`, `< 60 s`).

## Modules

| File | Scope | Positive Config | Negative-Control Repro (`LegacyMode = TRUE`) |
|---|---|---|---|
| `Types.tla` | Single source of truth for all 53 `CanonicalStateIds` (`OwnedStateIds`, `ObservedStateIds`, `OutStateIds`), pinned `ELEMENT_WEB_TAG` & `SYNAPSE_TAG`, shared domains | — | — |
| `AuthIdentity.tla` | SM1+SM2: wallet, dual-RP passkey (`NeedSecondAssertion`), new-user gate, `/link/webauthn`, 300 s expiry redirect, MSC4191 `/account` (incl. PR #133) | `MC_AuthIdentity.cfg` | `Legacy_DeadAccountLink.cfg` (2026-08-02 dead-account passkey link) |
| `GrantDevice.tla` | SM4: `peek_code` before consume (PR #126), Lua grant rotation & sealed replay, reuse, Redis 503 vs tombstone (I8), Synapse device & SS4 flags 1+2 | `MC_GrantDevice.cfg` | `Legacy_LiveNoDev.cfg` (`OS.live-nodev` warn-only upsert) |
| `CryptoResetQR.tla` | SM3+SM5: orthogonal `(pubXs, priv4S, backup)`, `{}` tombstone, indeterminate probe (`U3'`), Option A loss preview & master-key consistency before QR | `MC_CryptoResetQR.cfg` | `Legacy_HalfReset.cfg` (2026-12-01 half-reset / QR orphan / `U3'`) |
| `ClientWindow.tla` | SM6: 6 window-covering classes (`SingleModalMutex`, post-`Done` no-reprompt, `TopControlUnoccluded`, `NoWedgedBusy`, `PopupOpenerTotality`) | `MC_ClientWindow.cfg` | `Legacy_WindowWedge.cfg` (stacked modals + `Phase.Busy` timeout wedge) |
| `SessionDetails.tla` | SM7: `/account` session details, dual-RP passkey re-auth, Safari gesture gate, `signalUnknownCredential` guard, `pushState`/`popstate`, 401 recovery & device delete | `MC_SessionDetails.cfg` | `Legacy_AccountWrongRpId.cfg` (`5bb8957` host-RP passkey), `Legacy_AccountPrunesUnifiedRp.cfg` (unguarded `signalUnknownCredential`) |
| `SystemFlow.tla` | End-to-end synchronized composition (`StateClassified`, `CrossLayerShellConsistent`, `CrossLayerNoOrphanQr`, `AlwaysRecoverable`) | `SystemFlow.cfg` | `SystemFlow_LegacyBugRepro.cfg` (cross-layer half-reset -> orphan QR) |

## Running locally

Download pinned `tla2tools.jar` `v1.7.4` (`sha256:936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`)
and run:

```bash
python3 scripts/check-tla-ledger.py --tla-jar /path/to/tla2tools.jar --write-ledger --check-clean
```

## `##STATE##` coverage marker format

Tests emit one JSON line per verified canonical state:

```text
##STATE## {"state":"OWNED_AUTH_LINK_REFUSED_DEAD_ACCOUNT","suite":"rust:webauthn","mode":"asserted"}
```

Pass `--markers <log-glob>... --enforce-owned` to `scripts/check-tla-ledger.py` to fail whenever
any `OWNED` canonical state lacks an `asserted` test marker.

## Deleting a meeting (`MeetingDelete.tla`)

One room. The actors are the host's page (it may send the request twice), a second host who may
open the meeting again, two workers with a lease that can expire, Synapse's delete task, crashes
of the service between two steps, and Synapse being down, losing an answer or failing a task (a
bounded number of times). The model is written from the design, before the code; no test ties the
code to it yet.

**Safety** (`MC_MeetingDelete.cfg`):

| Property | Meaning |
|---|---|
| `NoUnjudgedCall` | Synapse is asked for nothing without a job that was judged and has `leave_asked` |
| `NoPurgeWhileIn` | no worker calls the purge after reading somebody in, or empty for less than 60 s |
| `RefusedNeverCalled` | a REFUSED job never led to a call |
| `OneLiveJob` | an unfinished job is never replaced by a second one |
| `ErasedIsErased` | ERASED only when the room is gone and a purge was seen complete |
| `PromiseKept` | once `leave_asked` is written, the job stays until the room is gone |

**Liveness** (`MC_MeetingDeleteLive.cfg`), if Synapse answers again some day and the workers keep
running: a job with `leave_asked` ends in ERASED, and a job in ASKED ends in ERASED or REFUSED.
It runs with one request, because two are too many states for the CI budget.

**Controls that must fail:**

| Config | What is taken away | Fails |
|---|---|---|
| `Legacy_DeletePurgeOccupied.cfg` | worker rule 3 (somebody is in: leave) | `NoPurgeWhileIn` |
| `Legacy_DeletePurgeEarly.cfg` | worker rule 4 (empty for less than 60 s: wait) | `NoPurgeWhileIn` |
| `Legacy_DeleteJobOverwritten.cfg` | the job is written only if absent | `OneLiveJob` |
| `Legacy_DeleteRefusedAfterAsked.cfg` | nobody judges after `leave_asked` | `RefusedNeverCalled` |
| `Legacy_DeleteJobExpires.cfg` | the time limit removes finished jobs only | `PromiseKept` |

**What the code has to do, as the model assumes it:** `leave_asked` and REFUSED are each written
only while the job is still in the state that was judged, in one step. No property here fails if
`leave_asked` is written without that check.

**Left out:** the checks behind a judgement (here: the room exists and its marker says ended),
guest invites, the 2 minutes before a worker judges an ASKED job (it may at once), backoff, more
than one room, Redis losing data, a purge that ends complete with the room still there (the worker
counts it as a failed step), and a request or worker still running when a finished record expires
days later. Guest links are ended before the first call and
again before every purge; the model leaves this out. `empty_since` is only cleared by a tick that sees somebody, so a visit between
two ticks does not restart the 60 s. Somebody who comes back between a worker's read and its purge
call is removed with everybody else; the design accepts that.

Run: `scripts/check-tla-ledger.py` runs all seven after the login models, with a budget of their
own. They are not part of the state ledger. One config by hand:

```bash
cd spec/tla && java -cp /path/to/tla2tools.jar tlc2.TLC -workers 4 -config MC_MeetingDelete.cfg MeetingDelete.tla
```
