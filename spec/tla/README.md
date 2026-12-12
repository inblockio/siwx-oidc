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
