/**
 * EW-AM1: the aqua-meet hook (siwx-oidc-matrix-server `patches/element-web` registry entry 17,
 * `calls-open-in-aqua-meet.patch`). With the per-user setting "Calls open in" (Settings, Voice & Video) on
 * "aqua-meet", a click on the call button opens the room's call in ONE aqua-meet window; a second click brings that
 * window forward without a reload and without a second window; with the setting on "Element call" (its starting
 * value) Element's built-in call starts as before; a video room always keeps the built-in call. The setting and the
 * hook exist only while the served `config.json` carries `io.inblock.aqua_meet.url`.
 *
 * Standing user A (never a new identity) from EW_AM_USER_DIR, as in EW-RR3; without it the test skips. Two rooms of A,
 * created once (ids in <EW_AM_USER_DIR>/am-hook-room.id and am-hook-video-room.id): "am-hook-e2e" (encrypted) and
 * "am-hook-video" (a video room, type org.matrix.msc3417.call). aqua-meet itself is not needed: the browser context
 * answers every request to the configured aqua-meet origin with a stub page, so the number of requests is the number of
 * (re)loads of the window.
 *
 * Steps (one test; each records PASS / FAIL / NOT-REACHED / SKIPPED with what it saw, printed and, when EW_AM1_OUT is
 * set, written to <EW_AM1_OUT>/results.json; the test fails at the end if any step failed):
 *  S0  sign in A; served config; A's stored setting is cleared (A "never touched" it)
 *      without io.inblock.aqua_meet in the served config: S1 only checks the setting is NOT shown, S2 to S7 are SKIPPED
 *  S1  Settings, Voice & Video: "Calls open in" is shown and starts on "Element call"
 *  S2  starting value: a click on the call button starts Element's call (a call frame), no window opens
 *  S3  choosing "aqua-meet" in the dialog is written to A's account data, without reload of Element
 *  S4  first click: one window opens, its address is <aqua-meet>/r/<room id>#from=element&t=<time> (the flag is in the
 *      fragment), its name is aqua-meet-call, it is the only window (it keeps its link back to Element on purpose: without
 *      it Chromium refuses the second click's address change and opens a second window; entry 17, issue 107), Element
 *      starts no call and stays on the timeline
 *  S5  second click: no new window, no second request to aqua-meet, the window's page is the same (no reload); the address
 *      was assigned again with a changed fragment and nothing else
 *  S5b the window has gone to another page of aqua-meet (the stub's /host): the next click loads the room's call in the
 *      same window (one more request, the room's address), still no second window
 *  S6  the video room keeps Element's call: a call frame, no window
 *  S7  choosing "Element call" again: the next click starts Element's call, without reload of Element
 *  S8  cleanup, always: the stored setting removed, A signed out (other devices removed)
 *
 *   EW_AM_USER_DIR=~/.local/state/element-dev-check \
 *   ELEMENT_URL=<dev element url> MATRIX_URL=<dev matrix url> SIWX_URL=<dev siwx url> [EW_AM1_OUT=<abs dir>] \
 *   ./run.sh --grep '@ew-p17' ew-calls-open-in-aqua-meet.spec.mjs
 *
 * Not asserted: that the window is brought to the FRONT (a headless Chromium has no window stack; read it by eye on
 * dev), and the ring toast and timeline tile entries (they end in the same ViewRoom handler as the button; the unit
 * tests of the patch drive that handler directly).
 * No tracing, no video: the typed recovery key would be recorded.
 */
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { ELEMENT_URL, MATRIX_URL } from './helpers/element.mjs';
import { loadStandingUser, standingUserSignIn, standingUserSignOut, ensureStandingRoom, openRoomById } from './helpers/standing-user.mjs';

const USER_DIR = process.env.EW_AM_USER_DIR;
const OUT = process.env.EW_AM1_OUT; // optional absolute directory: results.json
const ROOM = 'am-hook-e2e';
const ROOM_ID_FILE = 'am-hook-room.id';
const VIDEO = 'am-hook-video';
const VIDEO_ID_FILE = 'am-hook-video-room.id';
const SETTING = 'InBlock.callsOpenIn';
const WINDOW_NAME = 'aqua-meet-call';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const check = (cond, msg) => { if (!cond) throw new Error(msg); };

const R = { started: new Date().toISOString(), target: { element: ELEMENT_URL, matrix: MATRIX_URL }, steps: {}, final: {} };
const save = () => { if (OUT) { fs.mkdirSync(OUT, { recursive: true }); fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(R, null, 1)); } };
const failed = [];

let page, context;
let cleaned = false;
const popups = [];
let stubRequests = 0;

async function step(id, title, fn, needs = [], skipReason = null) {
  const bad = needs.filter((n) => R.steps[n]?.status !== 'PASS');
  if (skipReason) R.steps[id] = { title, status: 'SKIPPED', saw: skipReason };
  else if (bad.length) R.steps[id] = { title, status: 'NOT-REACHED', saw: `needs ${bad.join(', ')} (not PASS)` };
  else {
    try {
      R.steps[id] = { title, status: 'PASS', saw: (await fn()) ?? '' };
    } catch (e) {
      R.steps[id] = { title, status: 'FAIL', saw: String(e?.message || e).slice(0, 900) };
      failed.push(id);
    }
  }
  console.log(`[AM1] ${id} ${R.steps[id].status}: ${JSON.stringify(R.steps[id].saw).slice(0, 400)}`);
  save();
  return R.steps[id].status === 'PASS';
}

// ---------- A's in-page client ----------
const ready = () => page.waitForFunction(() => window.mxMatrixClientPeg?.get()?.isInitialSyncComplete?.() === true, null, { timeout: 90_000, polling: 1000 });
/** A marker on the window: still there later means Element was not reloaded in between. */
const markWindow = () => page.evaluate(() => { window.__am1Mark = Math.random().toString(36).slice(2); return window.__am1Mark; });
const windowMark = () => page.evaluate(() => window.__am1Mark ?? null);
/** The value of the setting stored in A's account data (undefined while A never set it). */
const storedSetting = () => page.evaluate((k) => window.mxMatrixClientPeg.get().getAccountData('im.vector.web.settings')?.getContent()?.[k], SETTING);
const clearStoredSetting = () => page.evaluate(async (k) => {
  const c = window.mxMatrixClientPeg.get();
  const content = { ...(c.getAccountData('im.vector.web.settings')?.getContent() ?? {}) };
  if (!(k in content)) return false;
  delete content[k];
  await c.setAccountData('im.vector.web.settings', content);
  return true;
}, SETTING);
const callFrame = () => page.frames().find((f) => /element-call/.test(f.url())) ?? null;
const callButton = () => page.locator('.mx_RoomHeader').getByRole('button', { name: /^Video call$/ }).first();
const openVoiceSettings = async () => {
  await page.evaluate(() => window.mxDispatcher.dispatch({ action: 'view_user_settings', initialTabId: 'USER_VOICE_TAB' }));
  await page.locator('.mx_Dialog').first().waitFor({ timeout: 20_000 });
};
const closeDialog = async () => { await page.keyboard.press('Escape'); await page.locator('.mx_Dialog').first().waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {}); };
async function ensureRoom(user, idFile, name, extra = {}) {
  if (!user.readFile(idFile)) {
    const id = await page.evaluate(async ([n, e]) => (await window.mxMatrixClientPeg.get().createRoom({ name: n, preset: 'private_chat', ...e })).room_id, [name, extra]);
    user.writeFile(idFile, id);
  }
  return ensureStandingRoom(page, user, idFile, name);
}
/** A click, and what it opened: the new window (or null after a quiet wait). */
async function clickCall(wait = 6_000) {
  const before = popups.length;
  await callButton().click({ timeout: 20_000 });
  const until = Date.now() + wait;
  while (Date.now() < until && popups.length === before) await sleep(250);
  return popups.length > before ? popups[popups.length - 1] : null;
}
async function expectBuiltInCall() {
  let frame = null;
  for (let i = 0; i < 40 && !frame; i++) { frame = callFrame(); if (!frame) await sleep(1000); }
  check(frame, 'no Element Call frame appeared');
  return new URL(frame.url()).origin;
}

test.describe.configure({ mode: 'serial' });
test.beforeAll(async ({ browser }) => {
  if (!USER_DIR) return;
  context = await browser.newContext({ viewport: { width: 1400, height: 900 }, permissions: ['camera', 'microphone'] });
  page = await context.newPage();
  // Registered only now: the Element tab above must not be counted as an aqua-meet window (the first real run read
  // one window as "2 windows are open" because the listener was already there when newPage() opened the tab).
  context.on('page', (p) => popups.push(p));
});

let aquaOrigin = null;
async function cleanup() {
  if (cleaned) return; cleaned = true;
  const c = {};
  try {
    // A failure right after a reload of Element (S2, S7) leaves the client still starting: wait for it and its first sync,
    // or the stored setting would stay on "aqua-meet" (an account data that has not synced yet reads as "not set").
    if (page && !page.isClosed() && (await page.waitForFunction(() => !!window.mxMatrixClientPeg?.get?.(), null, { timeout: 30_000 }).then(() => true, () => false))) {
      await ready().catch(() => {});
      c.settingRemoved = await clearStoredSetting().catch((e) => `error ${String(e).slice(0, 100)}`);
      c.signOut = await standingUserSignOut(page);
    } else c.signOut = 'no signed-in client on the page';
  } catch (e) { c.error = String(e).slice(0, 200); }
  R.final.cleanup = c;
  R.steps.S8 = { title: 'cleanup', status: c.error || /error/i.test(JSON.stringify(c)) ? 'FAIL' : 'PASS', saw: c };
  if (R.steps.S8.status === 'FAIL') failed.push('S8');
  console.log(`[AM1] S8 ${R.steps.S8.status}: ${JSON.stringify(c).slice(0, 400)}`);
  save();
}
test.afterAll(async () => { if (!USER_DIR) return; await cleanup(); R.finished = new Date().toISOString(); save(); });

test.describe('aqua-meet hook, Calls open in (EW-AM1)', { tag: '@ew-p17' }, () => {
test('EW-AM1 Calls open in aqua-meet: one window, a second click only brings it forward, Element call as before', async () => {
  test.skip(!USER_DIR, "needs EW_AM_USER_DIR (the standing test user's state directory) and an Element build with registry entry 17");
  test.setTimeout(15 * 60_000);
  let ROOM_ID, VIDEO_ID, hookOn = false;
  try {
    // ---------------- S0
    await step('S0', 'sign in A; served config; the stored setting cleared', async () => {
      const cfg = await (await fetch(`${ELEMENT_URL}/config.json`)).json();
      const url = cfg['io.inblock.aqua_meet']?.url;
      hookOn = typeof url === 'string' && url !== '';
      if (hookOn) aquaOrigin = new URL(url).origin;
      const user = loadStandingUser(USER_DIR);
      if (aquaOrigin) {
        // aqua-meet itself is not needed: the context answers its address with a stub, one request per (re)load of the window
        await context.route(`${aquaOrigin}/**`, (route) => {
          stubRequests += 1;
          return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>aqua-meet stub</title><script>window.__stub = Math.random().toString(36).slice(2)</script>' });
        });
      }
      await standingUserSignIn(page, user);
      ROOM_ID = await ensureRoom(user, ROOM_ID_FILE, ROOM, { initial_state: [{ type: 'm.room.encryption', state_key: '', content: { algorithm: 'm.megolm.v1.aes-sha2' } }] });
      VIDEO_ID = await ensureRoom(user, VIDEO_ID_FILE, VIDEO, { creation_content: { type: 'org.matrix.msc3417.call' } });
      const cleared = await clearStoredSetting();
      return { aquaMeet: hookOn ? aquaOrigin : null, settingClearedAtStart: cleared };
    });
    check(R.steps.S0.status === 'PASS', 'S0 failed, nothing else can run');
    const NO_HOOK = 'the served config has no io.inblock.aqua_meet.url (the hook is off by design)';

    // ---------------- S1
    await step('S1', hookOn ? 'Voice & Video: "Calls open in" is shown and starts on "Element call"' : 'Voice & Video: no "Calls open in" without the config key', async () => {
      await openVoiceSettings();
      const field = page.getByLabel('Calls open in');
      if (!hookOn) {
        await expect(field).toHaveCount(0);
        await closeDialog();
        return 'not shown, as without the patch';
      }
      await expect(field).toBeVisible({ timeout: 10_000 });
      await expect(field).toHaveValue('element-call');
      const options = await field.locator('option').allTextContents();
      check(JSON.stringify(options) === JSON.stringify(['aqua-meet', 'Element call']), `options: ${JSON.stringify(options)}`);
      await closeDialog();
      return { value: 'Element call', options };
    }, ['S0']);

    // ---------------- S2
    await step('S2', 'starting value: a click starts Element\'s call, no window', async () => {
      await openRoomById(page, ROOM_ID);
      const before = popups.length;
      const win = await clickCall();
      check(!win && popups.length === before, 'a window opened while the setting is on Element call');
      const origin = await expectBuiltInCall();
      check(stubRequests === 0, `aqua-meet was asked ${stubRequests} time(s)`);
      // a built-in lobby is not connected: a reload ends it
      await page.reload({ waitUntil: 'domcontentloaded' });
      await ready();
      return { callFrame: origin };
    }, ['S1'], hookOn ? null : NO_HOOK);

    // ---------------- S3
    await step('S3', 'choosing aqua-meet is stored for the account, without reload of Element', async () => {
      const mark = await markWindow();
      await openVoiceSettings();
      await page.getByLabel('Calls open in').selectOption('aqua-meet');
      const stored = await page.waitForFunction((k) => window.mxMatrixClientPeg.get().getAccountData('im.vector.web.settings')?.getContent()?.[k] === 'aqua-meet', SETTING, { timeout: 20_000 }).then(() => true, () => false);
      check(stored, `the setting was not stored (value: ${JSON.stringify(await storedSetting())})`);
      await closeDialog();
      check((await windowMark()) === mark, 'Element was reloaded');
      return { stored: await storedSetting() };
    }, ['S2']);

    // ---------------- S4
    let win;
    const pageOf = (u) => { const x = new URL(u); return x.origin + x.pathname + x.search; };
    await step('S4', 'first click: one aqua-meet window, the room\'s address, the name aqua-meet-call, the only window, no Element call', async () => {
      await openRoomById(page, ROOM_ID);
      stubRequests = 0;
      win = await clickCall(15_000);
      check(win, 'no window opened');
      await win.waitForURL(`${aquaOrigin}/r/**`, { timeout: 20_000 });
      const wantPage = `${aquaOrigin}/r/${encodeURIComponent(ROOM_ID)}`;
      check(pageOf(win.url()) === wantPage && /^#from=element&t=\d+$/.test(new URL(win.url()).hash), `the window is at ${win.url()}, wanted ${wantPage}#from=element&t=<time>`);
      // The link back to the Element tab is kept on purpose (issue 107): a window that was cut loose refuses the next
      // address change and is not found by name. What a person relies on is checked instead: one window of that name.
      const name = await win.evaluate(() => window.name);
      check(name === WINDOW_NAME, `the window's name is ${JSON.stringify(name)}`);
      check(popups.length === 1, `${popups.length} windows are open`);
      check(!callFrame(), 'Element started its own call as well');
      await expect(page.locator('.mx_RoomView_body, .mx_RoomView_messagePanel').first()).toBeVisible();
      check(stubRequests === 1, `aqua-meet was asked ${stubRequests} time(s)`);
      return { url: win.url(), name };
    }, ['S3'], hookOn ? null : NO_HOOK);

    // ---------------- S5
    await step('S5', 'second click: no new window, no second request, no reload of the window; only the fragment changed', async () => {
      const origin0 = await win.evaluate(() => ({ stub: window.__stub, time: performance.timeOrigin }));
      const realHref = () => win.evaluate(() => location.href);
      const url0 = await realHref();
      // What the second click does, seen from both ends: the view-room actions Element dispatched (a call click sends one
      // with view_call) and the fragment changes the window saw. Only read when the address check below fails.
      await win.evaluate(() => { window.__am1Hash = []; window.addEventListener('hashchange', (e) => window.__am1Hash.push(e.newURL)); });
      await page.evaluate(() => {
        window.__am1Views = [];
        window.__am1Token = window.mxDispatcher.register((p) => { if (p?.action === 'view_room') window.__am1Views.push({ room: p.room_id, view_call: p.view_call, trigger: p.metricsTrigger }); });
      });
      const again = await clickCall(5_000);
      check(!again, 'a second window opened');
      await sleep(1500);
      const url1 = await realHref();
      const views = await page.evaluate(() => { window.mxDispatcher.unregister(window.__am1Token); return window.__am1Views; });
      const hashes = await win.evaluate(() => window.__am1Hash);
      check(pageOf(url1) === pageOf(url0) && url1 !== url0, `the address was ${url0}, now ${url1} (Playwright reads ${win.url()}): wanted the same page and a changed fragment; Element dispatched ${JSON.stringify(views)}; the window saw hashchange ${JSON.stringify(hashes)}`);
      check(popups.length === 1, `${popups.length} windows are open`);
      check(stubRequests === 1, `aqua-meet was asked ${stubRequests} time(s): the window was reloaded`);
      const origin1 = await win.evaluate(() => ({ stub: window.__stub, time: performance.timeOrigin }));
      check(origin1.stub === origin0.stub && origin1.time === origin0.time, 'the window\'s page was replaced');
      check(!win.isClosed(), 'the window was closed');
      check(!callFrame(), 'Element started its own call');
      return { requests: stubRequests, windows: popups.length, url: win.url() };
    }, ['S4']);

    // ---------------- S5b
    await step('S5b', 'a window that left the room\'s page: the click loads the room\'s call in the same window', async () => {
      const requests0 = stubRequests;
      await win.evaluate(() => { location.href = '/host'; });
      await win.waitForURL(`${aquaOrigin}/host`, { timeout: 20_000 });
      check(stubRequests === requests0 + 1, `the window's move to /host made ${stubRequests - requests0} request(s)`);
      const again = await clickCall(5_000);
      check(!again && popups.length === 1, 'a second window opened');
      await win.waitForURL(`${aquaOrigin}/r/**`, { timeout: 20_000 });
      check(pageOf(win.url()) === `${aquaOrigin}/r/${encodeURIComponent(ROOM_ID)}`, `the window is at ${win.url()}`);
      check(stubRequests === requests0 + 2, `the click made ${stubRequests - requests0 - 1} request(s), wanted 1 (the room's page)`);
      check(!callFrame(), 'Element started its own call');
      return { url: win.url(), requests: stubRequests };
    }, ['S5']);

    // ---------------- S6
    await step('S6', 'a video room keeps Element\'s call, no window', async () => {
      const before = popups.length;
      const requests0 = stubRequests;
      await openRoomById(page, VIDEO_ID).catch(() => {}); // a video room's view is the call: the composer never shows
      const origin = await expectBuiltInCall();
      check(popups.length === before, 'a window opened for a video room');
      check(stubRequests === requests0, `aqua-meet was asked ${stubRequests - requests0} more time(s)`);
      return { callFrame: origin };
    }, ['S5b']);

    // ---------------- S7
    await step('S7', 'choosing Element call again: the next click starts Element\'s call, without reload', async () => {
      await page.reload({ waitUntil: 'domcontentloaded' });
      await ready();
      await openRoomById(page, ROOM_ID);
      const mark = await markWindow();
      await openVoiceSettings();
      await page.getByLabel('Calls open in').selectOption('element-call');
      check(await page.waitForFunction((k) => window.mxMatrixClientPeg.get().getAccountData('im.vector.web.settings')?.getContent()?.[k] === 'element-call', SETTING, { timeout: 20_000 }).then(() => true, () => false), 'the setting was not stored');
      await closeDialog();
      const before = popups.length;
      const none = await clickCall();
      check(!none && popups.length === before, 'a window opened while the setting is on Element call');
      const origin = await expectBuiltInCall();
      check((await windowMark()) === mark, 'Element was reloaded');
      return { callFrame: origin };
    }, ['S6']);
  } finally {
    await cleanup();
    R.finished = new Date().toISOString();
    save();
  }
  expect(failed, `failed steps: ${failed.join(', ')}`).toEqual([]);
});
});
