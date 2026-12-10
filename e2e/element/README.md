# Element Web Playwright suite (Phase 2.0)

Drives a **real Element Web** instance against local Synapse + siwx-oidc (MSC3861).

## Stack

Bring up from `siwx-oidc-matrix-server` (sibling repo):

```bash
# From siwx-oidc-matrix-server (needs ../siwx-oidc build context)
docker compose -f docker-compose.local.yml --env-file .env.local up --build -d
# Element:  http://localhost:8088
# Matrix:   http://localhost:8080
# siwx:     http://localhost:8081
```

Or from this repo:

```bash
bash e2e/element/stack-up.sh
bash e2e/element/run.sh
bash e2e/element/stack-down.sh
```

`run.sh` runs the specs in the Playwright container. With `CTRF_OUTPUT` (a file) or
`CTRF_OUTPUT_DIR` (a directory, file `ctrf-report.json`) set to an absolute host path it also
writes a CTRF report through `playwright-ctrf-json-reporter`, mounting that location into the
container at the same path; `QUALIFY_STATE_DIR` is mounted the same way, and `T2_*`, `EW_*`,
`E2E_STRICT_SKIPS` and `MAS_SHARED_SECRET` are passed through by name. Other arguments go to
`playwright test` unchanged (spec files, `--grep`, `--list`).

### Upgrade continuity (T2, T2-EW)

`upgrade-survival.sh` captures a signed-in Element Web user on the baseline image, switches only
one service to the candidate, and checks the same browser profile afterwards. `T2_SWAP` picks the
service: `siwx-oidc` (default; `ew-upgrade-capture.spec.mjs`, `ew-upgrade-assert.spec.mjs`) or
`element-web` (T2-EW; `ew-upgrade-ew-capture.spec.mjs`, `ew-upgrade-ew-assert.spec.mjs`: session,
device and the browser EventIndex of patch entry 6 across an Element image switch).
`T2_DIRECTION=rollback` runs candidate -> baseline. It runs on the lab pinned by digest
(siwx-oidc-matrix-server `docker-compose.qualify.yml`); commands, variables and the negative
controls are in [../README.md](../README.md#element-web-upgrade-continuity-elementupgrade-survivalsh).
A plain run of the whole suite leaves these pairs out: they run only with `QUALIFY_STATE_DIR` set.

## Patch legs: tags and the promotion selection

Element Web is promoted with the vendored patches of siwx-oidc-matrix-server
`patches/element-web/` (numbered registry entries in that directory's README) and the runtime
deltas of `dockerfiles/Dockerfile.element` and `config/`. A test that exercises one of them
carries a Playwright tag naming it, so a promotion runs exactly those legs and never re-runs
upstream behaviour or the integration specs:

- `@ew-p<N>`: the test exercises patch registry entry N (a test may carry several);
- `@ew-delta-<name>`: the test exercises a runtime or config delta, `<name>` naming it
  (`theme-overrides`: `config/element-theme-overrides.css`).

Tags are test metadata (`test(title, { tag }, fn)`), not part of the title: CTRF reports keep the
same test names and list the tags separately. Today's legs:

| Tag | Tests (spec file) |
|---|---|
| `@ew-p1` force-first-device-recovery | EW-C1 (clickpath), EW-J1, EW-J2, EW-J4, EW-J5 (journey-exits), EW-L1b (login), EW-R1 (journey-reset-after-no-recovery), EW-R1-0, EW-R1-1 (recovery-entry), EW-U3P-0 (u3prime-no-forced-reset), EW-PR133-1, EW-PR133-2 (pr133-reset-popup), EW-WIN-1, EW-WIN-3 (window-occlusion). Untagged: EW-U3P-1, EW-U3P-2 (inconclusive on every build; see the spec) |
| `@ew-p2` setup-encryption-busy-wedge | EW-V1 (verify-sas, its assertion 8), H3-C (h3-second-device-walk), EW-R1-2 (recovery-entry), EW-D1 (journey-add-device), and EW-WIN-2 (window-occlusion), which assert the ceremony never sits in the zero-control `Phase.Busy` wedge |
| `@ew-p3` honest-qr-disabled-reason | PH-0, PH-1 (patch-honesty), EW-HR-QR-1 (half-reset-qr-guard) |
| `@ew-p4` offer-verify-current-session | PH-0, PH-2 (patch-honesty) |
| `@ew-p6` browser-eventindex | UX1-UX8 (encrypted-search); EW-S1 (s1-redacted-edit-crawl); T2-EW's EW-EA3 to EW-EA7 judge the same patch across an image switch (driver only, see above) |
| `@ew-p7` show-attested-did | EW-DID1, EW-DID2 (attested-did) |
| `@ew-p8` resolve-did-search | EW-U5, EW-UA6 (the T2 pair, so only under `upgrade-survival.sh`) |
| `@ew-p9` sw-versions-no-cache-on-error | SW-1, SW-2 (sw-media-auth) |
| `@ew-p10` sw-media-401-token-retry | SW-3 (sw-media-auth) |
| `@ew-p11` copy-markdown | CM1-CM7 (copy-markdown; CM3, "absent on media", passes on a build without the entry by design) |
| `@ew-p13` room-retention | EW-RR1 (room-retention; needs `EW_RET_USER_DIR`, skips without it) |
| `@ew-p16` room-retention-indicator | EW-RR3 (retention-indicator; needs `EW_RET_USER_DIR`, skips without it; its face steps S4 and S5 are SKIPPED when the target's `config.json` has no `client_views`) |
| `@ew-p17` calls-open-in-aqua-meet | EW-AM1 (calls-open-in-aqua-meet; needs `EW_AM_USER_DIR`, skips without it; with no `io.inblock.aqua_meet.url` in the target's `config.json` it only proves the setting is not shown and SKIPS the rest) |
| `@ew-delta-face-retention` | EW-RR2 (face-retention; the Rocket.Chat face on top of entry 13; needs `EW_RET_USER_DIR`, skips without it; not in the promotion selection below, it needs the `client_views` kit) |
| `@ew-delta-theme-overrides` | EW-MX25 (attested-did) |

Entry 5 (auto-approve-check-code) has no leg: it needs a second MSC4108 client.

The selection, on a lab whose Element runs the build under test (the T2 pairs stay out because
`QUALIFY_STATE_DIR` is unset; list the spec files so nothing else is even loaded):

```bash
./run.sh --grep '@ew-p|@ew-delta' \
  ew-attested-did.spec.mjs ew-clickpath.spec.mjs ew-copy-markdown.spec.mjs ew-encrypted-search.spec.mjs \
  ew-h3-second-device-walk.spec.mjs ew-journey-add-device.spec.mjs ew-journey-exits.spec.mjs \
  ew-journey-reset-after-no-recovery.spec.mjs ew-login.spec.mjs ew-patch-honesty.spec.mjs \
  ew-recovery-entry.spec.mjs ew-room-retention.spec.mjs ew-retention-indicator.spec.mjs ew-calls-open-in-aqua-meet.spec.mjs \
  ew-s1-redacted-edit-crawl.spec.mjs ew-sw-media-auth.spec.mjs \
  ew-u3prime-no-forced-reset.spec.mjs ew-verify-sas.spec.mjs
./run.sh --grep '@ew-p1\b' ...     # one entry: \b, or @ew-p1 also selects @ew-p10 and @ew-p11
./run.sh --list --grep '@ew-p|@ew-delta' ...   # what would run
```

`run.sh` hands its arguments to `playwright test` unchanged and passes every `EW_*` variable
through (an absolute file path in one, such as `EW_THEME_OVERRIDES_CSS` or `EW_SW_OVERRIDE`, has
its directory mounted read-only at the same path). On the build a promotion starts from, the legs
of entries the candidate adds or changes are expected to fail (they test what is not there yet);
on the candidate, no patch leg may fail.

Negative controls of the newer legs: `EW_DID_NEGATIVE=hide-field` (EW-DID1 and EW-DID2 must
fail: the browser's reads of the DID profile field answer 404); EW-MX25 fails on the
theme-overrides CSS served before the #25 fix, and `EW_THEME_OVERRIDES_CSS=<file>` judges a CSS
file before an image carries it; T2-EW's `T2_NEGATIVE=drop-eventindex` (EW-EA3 must fail).

## Specs (EW-* IDs from the audited plan)

| Spec file | Coverage |
|-----------|----------|
| `ew-login.spec.mjs` | EW-L1 wallet login via Element OIDC |
| `ew-sessions.spec.mjs` | EW-S1–S4 manage sessions / remove device / logout |
| `ew-crypto.spec.mjs` | EW-X1–X2 bootstrap / reset (as far as UI allows) |
| `ew-device-link.spec.mjs` | EW-D1 device-code / link new device |
| `ew-passkey.spec.mjs` | EW-P1–P3 passkey OIDC login: new-user gate, returning-user scoped picker + multi-device, synced passkey in a second context |
| `ew-clickpath.spec.mjs` | EW-C1–C3 REAL Element DOM: SSO click-login through the siwx UI + Secure Backup wizard, Settings→Sessions sign-out (teardown policy), Manage-account deep-link |
| `ew-verify-sas.spec.mjs` | EW-V1 R4/AC4 proof: a second session is cross-signed by SAS/emoji driven from a live first session (Settings→Sessions→"Verify session", named Devices→"Verify device" from Element Web 1.12.31), with a positive tripwire asserting **no recovery phrase** was typed and no 4S entry surface appeared during the SAS leg |
| `ew-sw-media-auth.spec.mjs` | SW-1..3: Element's service worker keeps authenticated media working when its `/versions` check hits an expired token (401, anonymous retry), a transient 5xx (never cached), or a media 401 while the app refreshes (one bounded retry). Covers siwx-oidc-matrix-server `patches/element-web` entries 9 and 10. `EW_SW_OVERRIDE=<stock sw.js>` serves the unpatched worker through `helpers/stock-sw-proxy.mjs`; every leg must then fail. |
| `ew-encrypted-search.spec.mjs` | UX1–UX8: search in encrypted rooms through the browser EventIndex (siwx-oidc-matrix-server `patches/element-web` entry 6, `browser-eventindex.patch`): the room-info search finds a freshly sent message, an `m.replace` moves the hit to the new body under the original event id, the index survives a reload, sign-out leaves no plaintext in the Element origin's storage, and a second account on the same browser profile cannot find the first one's message. Needs `features.feature_web_event_index: true` in the target's `config.json`; `beforeAll` fails naming the key otherwise. |
| `ew-s1-redacted-edit-crawl.spec.mjs` | EW-S1: a message that was edited and then deleted (original redacted, edit left on the server) stays out of a NEW device's browser EventIndex after its backward crawl. Two devices of one fresh account; device 2 passes the new-device gate with the recovery key, restores the key backup, and its `/messages` requests are held until then (the crawler drops events it cannot decrypt). The oldest message must be found (positive control, else the leg is broken), the edited-not-deleted message and a late one must be found, and the deleted message must be found by neither its original nor its edited text. Red on any build without the redaction tombstones. `EW_S1_OUT_DIR` (a writable directory) receives the account (`account.txt`), the per-search counts and stats (`s1-searches.json`) and screenshots. Needs `features.feature_web_event_index: true`. |
| `ew-upgrade-capture.spec.mjs`, `ew-upgrade-assert.spec.mjs` | EW-U1..U6 / EW-UA1..UA10, EW-UZ: T2 upgrade continuity, driven by `upgrade-survival.sh` (see above) |
| `ew-attested-did.spec.mjs` | EW-DID1, EW-DID2: the provider-attested DID (siwx-oidc-matrix-server `patches/element-web` entry 7, `show-attested-did.patch`) after a fresh wallet sign-in, whose binding siwx-oidc publishes into the account's `io.inblock.did` profile field: the user-info panel shows a "DID" row directly under the MXID, abbreviated from the wallet's `did:pkh:eip155:1:0` prefix, and its copy button copies the full DID (EW-DID1); Settings > Account shows the full DID in a "DID" row whose copy button copies it (EW-DID2). EW-MX25 (siwx-oidc-matrix-server#25, `config/element-theme-overrides.css`): in the user-info panel the MXID's copy button sits within -1..8 px of the right edge of the MXID's last line, on that line, and the MXID with its button is centred within 4 px in the profile column. `EW_THEME_OVERRIDES_CSS=<file>` serves that file as the theme overrides (and checks the page applied it rule for rule); `EW_DID_NEGATIVE=hide-field` answers the browser's DID profile reads with 404, and EW-DID1 and EW-DID2 must then fail. Grants `clipboard-read`/`clipboard-write`. |
| `ew-upgrade-ew-capture.spec.mjs`, `ew-upgrade-ew-assert.spec.mjs` | EW-EC1..EC4 / EW-EA1..EA7, EW-EZ: T2-EW, continuity across an Element Web image switch (session, device, the browser EventIndex not reset), driven by `upgrade-survival.sh` with `T2_SWAP=element-web` |
| `ew-copy-markdown.spec.mjs` | CM1-CM7: the message context menu's "Copy Markdown" entry (siwx-oidc-matrix-server#24) in an encrypted room: it sits directly above "Pin" (CM1), copies an edited HTML message as exact CommonMark + GFM through the clipboard (CM2), is absent on an `m.image` (CM3), escapes Markdown and HTML metacharacters of a message with raw HTML and no formatted body (CM4), copies Markdown typed into the real composer (pasted, sent with Enter) back exactly as typed, GFM table, task list and soft line breaks included (CM5), and does the same for content Element did not compose: a Rust SDK message whose `formatted_body` is ruma's real `text_markdown` rendering (CM6) and a bot's plain `body` with no HTML (CM7), both sent from the test account because the rule reads the event content only, never the sender. Grants `clipboard-read`/`clipboard-write` to the browser context. Run against an Element without the entry, CM1, CM2, CM4, CM5, CM6 and CM7 must fail on the missing "Copy Markdown" menu item; against one whose entry only converts the displayed HTML, CM5, CM6 and CM7 fail on the clipboard comparison. |
| `ew-room-retention.spec.mjs` | EW-RR1 (registry entry 13, `@ew-p13`): disappearing messages. Room Settings > Security & Privacy shows "Disappearing messages" with Off and the configured choices (config key `io.inblock.room_retention`); choosing the short one (`EW_RET_SHORT_MS`, default 120000) sets `m.room.retention` `{max_lifetime}` and a timeline notice, a sent message disappears from the timeline without a reload within lifetime + 75 s (the measured seconds go into the `client-hide-latency` annotation) and `GET /rooms/{id}/event/{eventId}` answers 404; after a reload it is still gone; Off sets exactly `{min_lifetime: 0}` and a second message outlives the lifetime. Signs in as the STANDING user in `EW_RET_USER_DIR` (`wallet.key`, `recovery.key`; never a new identity; skips without the variable), keeps one room `rret-e2e` (id in `retention-room.id`), removes the user's other devices and logs out in `afterAll`. Sign-in helper: `helpers/standing-user.mjs`. |
| `ew-retention-indicator.spec.mjs` | EW-RR3 (registry entry 16, `@ew-p16`): the room retention indicator. With `m.room.retention` `{max_lifetime}` set to the configured choice `EW_RR3_MS` (default 14 days, "2 weeks"), the room list shows a clock before the room name (`role="img"`, label and tooltip "Messages are deleted after <period>", the row's accessible description) and the room header a line visible without hovering ("Messages here are deleted after <period>", the header button's description); Off removes both, and both checks run without a reload (a window marker). A second standing room, `rret-indicator-none` (id in `retention-indicator-none-room.id`, never given a setting), shows neither. The same in the Rocket.Chat face (`[data-kit-retention-clock]` before the sidebar row's title, `[data-kit-retention-text]` after the header title, live, without a reload of the kit), skipped when the target has no `client_views`. Same standing user as EW-RR1 and EW-RR2; skips without `EW_RET_USER_DIR`; `EW_RET_SHOTS` collects screenshots for the eye check of the look, `EW_RR3_OUT` a `results.json`. |
| `ew-calls-open-in-aqua-meet.spec.mjs` | EW-AM1 (registry entry 17, `@ew-p17`): the aqua-meet hook. With the per-user setting "Calls open in" (Settings, Voice & Video, `InBlock.callsOpenIn` in the account data) on aqua-meet, a click on the call button of the encrypted standing room `am-hook-e2e` opens one window at `<aqua-meet>/r/<room id>#from=element&t=<time>` named `aqua-meet-call`, with no link back to Element (`window.opener` is null), and starts no Element call; a second click opens no window, makes no second request to aqua-meet and leaves the window's page unchanged, only its fragment changes; a window that has gone to another aqua-meet page loads the room's call on the next click (the context answers the aqua-meet origin with a stub, so requests count loads); on the starting value "Element call" and after choosing it again the click starts Element's call (a call frame), also without a reload of Element; the video room `am-hook-video` keeps Element's call. Without `io.inblock.aqua_meet.url` in the served config the setting is not shown. Not asserted: that the window comes to the front. Skipped without `EW_AM_USER_DIR`. |
| `ew-pr133-reset-popup.spec.mjs` | EW-PR133-1, EW-PR133-2 (`@ew-p1`): first-device 4S setup, quantified backup-key loss preview before reset, Synapse 401 -> MSC4312 `/account` popup -> `authDone` auto-retry -> consistent rotated master key, plus popup-blocked in-tab exit and direct `/account` manual-retry fallback (`OBS_CRYPTO_FIRST_DEVICE_SETUP`, `OBS_CRYPTO_RESET_LOSS_PREVIEW`, `OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY`, `OBS_CRYPTO_CONSISTENT`, `OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT`) |
| `ew-half-reset-qr-guard.spec.mjs` | EW-HR-QR-1 (`@ew-p3`): half-reset master-key divergence disables "Show QR code", blocks stale-button clicks, renders honest half-reset copy + "Finish identity reset" exit, and clears once consistency is restored (`OBS_CRYPTO_HALF_RESET_QR_BLOCKED`) |
| `ew-window-occlusion.spec.mjs` | EW-WIN-1..3 (`@ew-p1`, `@ew-p2`): `elementFromPoint` occlusion + single-modal checks, post-Done reload stability without re-prompt, Patch #2 10s busy-timeout exit to `Phase.Intro`, and indeterminate 502 4S-probe unlock-only guard (`OBS_WIN_SINGLE_MODAL_UNOCCLUDED`, `OBS_WIN_POST_DONE_NO_REPROMPT`, `OBS_WIN_BUSY_TIMEOUT_EXIT`, `OBS_CRYPTO_INDETERMINATE_UNLOCK_ONLY`) |
| `ew-face-retention.spec.mjs` | EW-RR2 (`@ew-delta-face-retention`): the same disappearing-messages feature in the Rocket.Chat face (`client_views` kit) of the standing user's Element: stock settings, Switch to Rocket.Chat, the Room Information card entry "Disappearing messages", the notice line in the face timeline, a face message leaving the face timeline without reload (and after a reload) and the server answering 404, Off, a member's read-only view (S8, needs user B by API through `EW_FACE_B_HOST`, skipped without it), the notices in the stock timeline, cleanup. Same standing user and rooms as EW-RR1; skips without `EW_RET_USER_DIR`; run on the host (see below) |

### Room retention against dev (EW-RR1)

Needs an Element image with registry entry 13 and, in the target's `config.json`, `io.inblock.room_retention`
with a short test choice such as `{"ms": 120000, "label": "2 minutes (test)"}`; on any other build the
spec fails at step 1 on the missing section. It takes about `2 * EW_RET_SHORT_MS + 5 min`.

```bash
EW_RET_USER_DIR=~/.local/state/element-dev-check EW_RET_SHORT_MS=120000 \
ELEMENT_URL=<dev element url> MATRIX_URL=<dev matrix url> SIWX_URL=<dev siwx url> \
  ./run.sh --grep '@ew-p13' ew-room-retention.spec.mjs
```

`EW_RET_USER_DIR` is the standing dev user's state directory (an absolute path, mounted writable); the spec
never creates an identity and writes only `retention-room.id` there.

### Room retention in the face against dev (EW-RR2)

Needs, besides entry 13 and the retention config key above, the `client_views` kit in the target's `config.json`.
Same standing user, same `EW_RET_USER_DIR`; the member-view step (S8) additionally needs a second room, where the standing
user is a plain member and user B is admin (`retention-member-room.id` in the state directory), and B's API access as an ES
module outside this repo: `EW_FACE_B_HOST=<absolute path>` exporting `hostApi()` (`{ req(method, path, body) }` returning
`{ status, json }` as B) and `rd(name)`. Without `EW_FACE_B_HOST` S8 is skipped with that reason and the rest runs. B's module
imports from its own checkout, so a run that includes S8 is a host run, not `run.sh`'s container (only `EW_*` directories are
mounted there). Takes about 6 minutes. No tracing or video (the typed recovery key); `EW_FACE_OUT` (results.json) and
`EW_RET_SHOTS` (screenshots) are optional absolute directories.

```bash
EW_RET_USER_DIR=~/.local/state/element-dev-check EW_RET_SHORT_MS=120000 EW_FACE_B_HOST=<abs path> \
ELEMENT_URL=<dev element url> MATRIX_URL=<dev matrix url> SIWX_URL=<dev siwx url> \
  npx playwright test --trace off --grep '@ew-delta-face-retention' ew-face-retention.spec.mjs
```

### Room retention indicator against dev (EW-RR3)

Needs an Element image with registry entry 16 and `io.inblock.room_retention` in the target's `config.json` with a choice
for `EW_RR3_MS` (default 1209600000, the "2 weeks" choice); the face steps also need the `client_views` kit. Same standing
user and `EW_RET_USER_DIR` as EW-RR1; the spec creates the control room `rret-indicator-none` once and writes its id there.
Takes about 3 minutes. No tracing or video (the typed recovery key).

```bash
EW_RET_USER_DIR=~/.local/state/element-dev-check [EW_RET_SHOTS=<abs dir>] \
ELEMENT_URL=<dev element url> MATRIX_URL=<dev matrix url> SIWX_URL=<dev siwx url> \
  ./run.sh --grep '@ew-p16' ew-retention-indicator.spec.mjs
```

### aqua-meet hook against dev (EW-AM1)

Needs an Element image with registry entry 17 and `io.inblock.aqua_meet` (`{"url": "https://<aqua-meet>"}`) in the target's
`config.json`. Same standing user as EW-RR1, in `EW_AM_USER_DIR` (the spec creates the rooms `am-hook-e2e` and
`am-hook-video` once and writes their ids there; it clears A's stored setting at the start and again at the end).
aqua-meet need not run: the spec answers its address with a stub. Takes about 4 minutes. No tracing or video (the typed
recovery key).

```bash
EW_AM_USER_DIR=~/.local/state/element-dev-check [EW_AM1_OUT=<abs dir>] \
ELEMENT_URL=<dev element url> MATRIX_URL=<dev matrix url> SIWX_URL=<dev siwx url> \
  ./run.sh --grep '@ew-p17' ew-calls-open-in-aqua-meet.spec.mjs
```

## Helpers

- `helpers/element.mjs` — open Element, wait for room list / login
- Reuses `../browser/wallet-helper.mjs` and `webauthn-helper.mjs` for OIDC redirect origin

## Notes

- Element OIDC redirects land on `http://localhost:8081` (siwx); mock wallet must be injected on **both** Element and siwx origins when needed.
- Device delete/logout need the Caddy MSC3861 edge routes (logout/all, devices/*) on `:8080`.
