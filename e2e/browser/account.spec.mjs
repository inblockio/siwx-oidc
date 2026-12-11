// Headless browser E2E for the siwx-oidc /account flows — the literal-browser
// proof that account management works end to end with a SINGLE re-authentication.
//
//   * Wallet path: window.ethereum is a mock provider that produces REAL EIP-191
//     signatures (ethers). We assert exactly ONE personal_sign for a whole
//     session (list + sign-out).
//   * Passkey path: a CDP WebAuthn virtual authenticator. We register a passkey,
//     authenticate once, and assert exactly ONE navigator.credentials.get for the
//     whole session (list + sign-out) — the sign-out reuses the session.
//
// The stack (siwx-oidc + Synapse mock + Redis) runs externally; see e2e/up.sh.

import { test, expect } from '@playwright/test';
import { makeWallet, DEFAULT_PRIV, injectMockWallet } from './wallet-helper.mjs';
import { countCeremonies, registerPasskeyInPage } from './webauthn-helper.mjs';
import { didToMxid } from './mxid-helper.mjs';

const BASE = process.env.SIWEOIDC_HOST || 'http://localhost:18080';
const MOCK = process.env.SYNAPSE_MOCK || 'http://localhost:8090';

// A fixed throwaway test key — never used anywhere real.
const { wallet, address: ADDRESS, mxid: WALLET_MXID } = makeWallet(DEFAULT_PRIV);

// -- mock helpers (Synapse stand-in) -----------------------------------------
async function mockReset() {
  await fetch(`${MOCK}/__reset`, { method: 'POST' });
}
async function mockSeed(mxid, deviceId, extra = {}) {
  await fetch(`${MOCK}/__seed_device`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ user_id: mxid, device_id: deviceId, display_name: 'Element', ...extra }),
  });
}
async function mockDevices(mxid) {
  const s = await (await fetch(`${MOCK}/__state`)).json();
  return (s.devices[mxid] || []).map((d) => d.device_id);
}

// Count navigator.credentials ceremonies, so we can prove "exactly one".
// Thin wrapper over the shared helper, preserved as a local name so the existing
// test bodies read unchanged.
async function instrumentCeremonyCounters(page) {
  await countCeremonies(page);
}

// Inject a mock EIP-1193 wallet that signs with the real ethers key (the fixed
// DEFAULT_PRIV identity this spec asserts against). Thin wrapper over the shared
// helper so call-sites stay identical.
async function injectWallet(page) {
  await injectMockWallet(page, wallet);
}

// `registerPasskeyInPage` is imported from ./webauthn-helper.mjs (the single
// source of truth for the in-page registration ceremony).

// ---------------------------------------------------------------------------

test('wallet: one signature covers list + sign-out (the multi-reauth defect)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_browser_a');
  await mockSeed(WALLET_MXID, 'SIWX_browser_b');
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.devices_list');
  // The ONE and only signature for the whole session:
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(2);

  // Sign out device A — in-page 2-step inline confirm, via the session, NO second wallet prompt.
  await page.locator('.device-row', { hasText: 'SIWX_browser_a' })
    .getByRole('button', { name: 'Sign out' }).click();
  await page.locator('.device-row', { hasText: 'SIWX_browser_a' })
    .getByRole('button', { name: 'Confirm sign out' }).click();
  await expect(page.getByText('Session signed out')).toBeVisible();

  expect(await page.evaluate(() => window.__signCount())).toBe(1);
  const ids = await mockDevices(WALLET_MXID);
  expect(ids).not.toContain('SIWX_browser_a');
  expect(ids).toContain('SIWX_browser_b');
});

test('wallet: erase runs end-to-end after one signature', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_erase_x');
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  await page.goto('/account?action=io.inblock.account_erase');
  // Erase is gated by a confirm checkbox; then ONE signature erases.
  await page.locator('#confirm-erase').check();
  await page.click('#btn-wallet');
  await expect(page.getByText('Account erased')).toBeVisible();

  expect(await page.evaluate(() => window.__signCount())).toBe(1);
  const s = await (await fetch(`${MOCK}/__state`)).json();
  expect(s.lifecycle[WALLET_MXID]?.erased).toBe(true);
});

test('deep-link manage-session with a base64 (slash) device id resolves', async ({ page }) => {
  // REGRESSION (Element X / matrix-rust-sdk device ids are standard base64): the
  // "Manage this session" deep link carries a device_id containing '/'. It must
  // resolve to the session, not "That device is not among your active sessions".
  await mockReset();
  const dev = 'MjGFNfjj95k5VngxejhaWTG0i0/apJk84AyFCtzlVjQ';
  await mockSeed(WALLET_MXID, dev);
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  // Establish a session with one wallet signature (via the sessions list).
  await page.goto('/account?action=org.matrix.devices_list');
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(1);

  // Follow the deep link for the slash id (authenticated -> auto-runs, no new sig).
  await page.goto(`/account?action=org.matrix.device_view&device_id=${encodeURIComponent(dev)}`);
  // Success renders the device into #result-section (it would stay on the
  // auth-section with an error if the id were corrupted).
  await expect(page.locator('#result-section')).toContainText('Session details');
  await expect(page.locator('#result-section')).toContainText(dev);
  await expect(page.getByText('not among your active sessions')).toHaveCount(0);
  // The deep link reused the session: no wallet signature on this page.
  expect(await page.evaluate(() => window.__signCount())).toBe(0);
});

test('session details: View then Back returns to the list, no second signature', async ({ page }) => {
  // REGRESSION GUARD for the detail view's only non-destructive exit. Every
  // `data-act` click is handled in-page (preventDefault, no history entry), so
  // the browser's own Back button leaves /account entirely. Without the
  // "Back to your sessions" button the detail view is a dead end whose only way
  // out is signing the session out.
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_walk_a');
  await mockSeed(WALLET_MXID, 'SIWX_walk_b');
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.devices_list');
  // The ONE and only signature for the whole walk:
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(2);

  // Walk IN to the detail view for device A.
  await page.locator('.device-row', { hasText: 'SIWX_walk_a' })
    .getByRole('button', { name: 'View' }).click();
  await expect(page.locator('#result-section')).toContainText('Session details');
  await expect(page.locator('#result-section')).toContainText('SIWX_walk_a');

  // ...and back OUT of it, without ending the session.
  await page.getByRole('button', { name: 'Back to your sessions' }).click();
  await expect(page.locator('#result-section')).toContainText('Your sessions');
  await expect(page.locator('.device-row')).toHaveCount(2);
  await expect(page.locator('#result-section')).not.toContainText('Session details');

  // The round trip reused the session and destroyed nothing.
  expect(await page.evaluate(() => window.__signCount())).toBe(1);
  const ids = await mockDevices(WALLET_MXID);
  expect(ids).toContain('SIWX_walk_a');
  expect(ids).toContain('SIWX_walk_b');
});

test('passkey: one ceremony covers list + sign-out (virtual authenticator)', async ({ page }) => {
  await mockReset();
  await instrumentCeremonyCounters(page);

  // CDP WebAuthn virtual authenticator.
  const client = await page.context().newCDPSession(page);
  await client.send('WebAuthn.enable');
  await client.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    },
  });

  // A 'session' cookie lets /webauthn/register/start run (value is just a key).
  await page.context().addCookies([{ name: 'session', value: 'browsertestsession', url: BASE }]);
  await page.goto('/account?action=org.matrix.devices_list');

  // Register a passkey and discover its did:key, then seed devices for it.
  const did = await page.evaluate(registerPasskeyInPage);
  expect(did).toMatch(/^did:key:zDn/);
  const pkMxid = didToMxid(did);
  await mockSeed(pkMxid, 'SIWX_pk_a');
  await mockSeed(pkMxid, 'SIWX_pk_b');

  // Authenticate once with the passkey:
  await page.click('#btn-passkey');
  await expect(page.locator('.device-row')).toHaveCount(2);

  // Sign out — 2-step inline confirm via the session, NOT a second passkey ceremony.
  await page.locator('.device-row', { hasText: 'SIWX_pk_a' })
    .getByRole('button', { name: 'Sign out' }).click();
  await page.locator('.device-row', { hasText: 'SIWX_pk_a' })
    .getByRole('button', { name: 'Confirm sign out' }).click();
  await expect(page.getByText('Session signed out')).toBeVisible();

  const wa = await page.evaluate(() => window.__wa);
  expect(wa.create).toBe(1); // one registration
  expect(wa.get).toBe(1);    // one authentication for the whole session
  const ids = await mockDevices(pkMxid);
  expect(ids).not.toContain('SIWX_pk_a');
  expect(ids).toContain('SIWX_pk_b');
});

test('session details: cancel inline confirmation leaves session intact (list + detail)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_cancel_a', { last_seen_ts: Date.now() - 120_000 });
  await mockSeed(WALLET_MXID, 'SIWX_cancel_b', { last_seen_ts: Date.now() - 60_000 });
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.devices_list');
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(2);

  // List row: open confirm then cancel.
  const rowA = page.locator('.device-row', { hasText: 'SIWX_cancel_a' });
  await rowA.getByRole('button', { name: 'Sign out' }).click();
  await expect(rowA.getByRole('button', { name: 'Confirm sign out' })).toBeVisible();
  await rowA.getByRole('button', { name: 'Cancel' }).click();
  await expect(rowA.getByRole('button', { name: 'Confirm sign out' })).toBeHidden();
  await expect(rowA.getByRole('button', { name: 'Sign out' })).toBeVisible();

  // Detail view: open confirm then cancel.
  await rowA.getByRole('button', { name: 'View' }).click();
  await expect(page.locator('#result-section')).toContainText('Session details');
  await page.locator('#btn-device-signout-start').click();
  await expect(page.locator('#device-delete-confirm')).toBeVisible();
  await page.locator('#btn-device-signout-cancel').click();
  await expect(page.locator('#device-delete-confirm')).toBeHidden();
  await expect(page.locator('#btn-device-signout-start')).toBeVisible();

  const ids = await mockDevices(WALLET_MXID);
  expect(ids).toContain('SIWX_cancel_a');
  expect(ids).toContain('SIWX_cancel_b');
});

test('navigation: pushState, popstate Back/Forward, reload, Selected session badge & deleted-device Back guard', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_nav_a', { last_seen_ts: Date.now() - 60_000 });
  await mockSeed(WALLET_MXID, 'SIWX_nav_b', { last_seen_ts: Date.now() - 600_000 });
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  // Entry deep link selects SIWX_nav_b (older timestamp, yet sorted first when selected).
  await page.goto('/account?action=org.matrix.device_view&device_id=SIWX_nav_b');
  await page.click('#btn-wallet');
  await expect(page.locator('#result-section')).toContainText('Session details');
  await expect(page.locator('#result-section')).toContainText('Selected session');
  await expect(page.locator('#result-section')).not.toContainText('This device');
  await expect(page.locator('#acct-nav')).toContainText('Account');
  await expect(page.locator('#acct-nav')).toContainText('Your sessions');
  await expect(page.locator('#acct-nav')).toContainText('Session details');

  // Back to your sessions pushes history & sorts Selected session first.
  await page.getByRole('button', { name: 'Back to your sessions' }).click();
  await expect(page).toHaveURL(/action=org\.matrix\.devices_list/);
  await expect(page.locator('.device-row').first()).toContainText('SIWX_nav_b');
  await expect(page.locator('.device-row').first()).toContainText('Selected session');
  await expect(page.locator('#result-section')).not.toContainText('Session details');

  // Reload stays on devices_list and preserves Selected session via sessionStorage.
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page).toHaveURL(/action=org\.matrix\.devices_list/);
  await expect(page.locator('.device-row').first()).toContainText('SIWX_nav_b');
  await expect(page.locator('.device-row').first()).toContainText('Selected session');

  // Browser Back returns to device_view inside /account; Forward returns to devices_list.
  await page.goBack();
  await expect(page).toHaveURL(/action=org\.matrix\.device_view/);
  await expect(page.locator('#result-section')).toContainText('Session details');
  await expect(page.locator('#result-section')).toContainText('SIWX_nav_b');

  await page.goForward();
  await expect(page).toHaveURL(/action=org\.matrix\.devices_list/);
  await expect(page.locator('#result-section')).toContainText('Your sessions');

  // Delete SIWX_nav_b from detail view via 2-step confirm, then test Back guard.
  await page.locator('.device-row', { hasText: 'SIWX_nav_b' })
    .getByRole('button', { name: 'View' }).click();
  await expect(page.locator('#result-section')).toContainText('Session details');
  await page.locator('#btn-device-signout-start').click();
  await page.locator('#btn-device-signout-confirm').click();
  await expect(page.getByText('Session signed out')).toBeVisible();
  await expect(page.locator('#terminal-subtitle')).toContainText('SIWX_nav_b');
  await expect(page.locator('#terminal-subtitle')).not.toContainText('This device');

  await page.getByRole('button', { name: 'Back to your sessions' }).click();
  await expect(page.locator('.device-row')).toHaveCount(1);
  // Popping back onto deleted SIWX_nav_b must route cleanly to devices_list, never strand.
  await page.goBack();
  await expect(page).toHaveURL(/action=org\.matrix\.devices_list/);
  await expect(page.locator('.device-row')).toHaveCount(1);
  await expect(page.locator('#status')).toBeHidden();
});

test('401 expiry re-renders auth gate in place without reload and preserves target view', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_exp_a');
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.devices_list');
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(1);

  await page.evaluate(() => { window.__noReloadSentinel = 'alive'; });
  // Expire the account session by clearing the HttpOnly acct_session cookie.
  await page.context().clearCookies();

  // Trigger an authenticated in-page navigation -> 401 -> in-place auth gate.
  await page.locator('.device-row', { hasText: 'SIWX_exp_a' })
    .getByRole('button', { name: 'View' }).click();
  await expect(page.locator('#status')).toBeVisible();
  await expect(page.locator('#status-text')).toContainText(/expired/i);
  await expect(page.locator('#auth-section')).toBeVisible();
  await expect(page.locator('#btn-passkey')).toBeVisible();
  await expect(page.locator('#btn-wallet')).toBeVisible();
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('session_expired_401');
  expect(await page.evaluate(() => window.__noReloadSentinel)).toBe('alive');
});

test('terminals (signed_out, deactivated, reset_unconfirmed) have zero dead ends & mobile 375px fits', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_term_a');
  await instrumentCeremonyCounters(page);
  await injectWallet(page);

  // Mobile 375px check + header sign-out terminal
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/account?action=org.matrix.devices_list');
  await page.click('#btn-wallet');
  await expect(page.locator('.device-row')).toHaveCount(1);
  const noOverflowList = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  expect(noOverflowList).toBe(true);

  await page.locator('#btn-sign-out').click();
  await expect(page.locator('#terminal-title')).toHaveText('Signed out');
  await expect(page.locator('#btn-sign-out')).toBeHidden();
  await expect(page.locator('#btn-sign-in-again')).toBeVisible();
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('signed_out');

  // Deactivate terminal clears #btn-sign-out and offers Reactivate account
  await page.goto('/account?action=org.matrix.account_deactivate');
  await page.locator('#confirm-deactivate').check();
  await page.click('#btn-wallet');
  await expect(page.locator('#terminal-title')).toHaveText('Account deactivated');
  await expect(page.locator('#btn-sign-out')).toBeHidden();
  await expect(page.locator('#terminal-actions')).toContainText('Reactivate account');
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('deactivated');

  // reset_unconfirmed terminal hides #auth-section (no stuck Loading...) and offers Try again
  await page.route('**/account/wallet', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        status: 'completed',
        action: 'org.matrix.cross_signing_reset',
        kind: 'reset_unconfirmed',
        guidance: 'We could not confirm your encryption identity reset took effect.'
      }),
    });
  });
  await page.goto('/account?action=org.matrix.cross_signing_reset');
  await page.click('#btn-wallet');
  await expect(page.locator('#auth-section')).toBeHidden();
  await expect(page.locator('#terminal-section')).toBeVisible();
  await expect(page.locator('#btn-retry-reset')).toBeVisible();
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('reset_unconfirmed');
});

test('browser Back onto cross_signing_reset renders confirm gate without auto-POST or re-sending authDone (Grok F1)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_back_reset');
  await injectWallet(page);

  await page.addInitScript(() => {
    window.__openerMessages = [];
    window.opener = {
      closed: false,
      postMessage: (msg) => { window.__openerMessages.push(msg); },
      focus: () => {},
    };
  });

  await page.goto('/account?action=org.matrix.cross_signing_reset');
  await page.click('#btn-wallet');
  await expect(page.locator('#terminal-title')).toHaveText('Reset approved');
  expect(await page.evaluate(() => window.__openerMessages)).toEqual(['authDone']);

  // Navigate in-page to overview menu, then go Back onto cross_signing_reset.
  await page.click('#acct-root-link');
  await expect(page.locator('#auth-controls .menu-list')).toBeVisible();

  let actionPosts = 0;
  await page.route('**/account/action', async (route) => {
    actionPosts += 1;
    await route.continue();
  });

  await page.goBack();
  await expect(page).toHaveURL(/action=org\.matrix\.cross_signing_reset/);
  // Must render explicit confirm button instead of auto-POSTing or re-sending authDone.
  await expect(page.locator('#btn-confirm')).toBeVisible();
  await expect(page.locator('#btn-confirm')).toContainText('Reset encryption keys');
  expect(actionPosts).toBe(0);
  expect(await page.evaluate(() => window.__openerMessages)).toEqual(['authDone']);

  // Explicit click on #btn-confirm DOES execute the reset.
  await page.click('#btn-confirm');
  await expect(page.locator('#terminal-section')).toBeVisible();
  await expect(page.locator('#terminal-title')).toHaveText('Reset approved');
  expect(actionPosts).toBe(1);
  expect(await page.evaluate(() => window.__openerMessages)).toEqual(['authDone', 'authDone']);
});

test('sign-out from Menu then click #acct-root-link navigates cleanly back to Menu (Pro #4)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_menu_so');
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.profile');
  await page.click('#btn-wallet');
  await expect(page.locator('#result-section')).toContainText('Your account');

  // Go to Menu via #acct-root-link while authed.
  await page.click('#acct-root-link');
  await expect(page.locator('#auth-controls .menu-list')).toBeVisible();
  expect(await page.evaluate(() => document.body.dataset.uiView)).toBe('menu');

  // Sign out from Menu -> #acct-root-link must NOT be dead.
  await page.click('#btn-sign-out');
  await expect(page.locator('#terminal-title')).toHaveText('Signed out');
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('signed_out');

  await page.click('#acct-root-link');
  await expect(page.locator('#auth-controls .menu-list')).toBeVisible();
  expect(await page.evaluate(() => document.body.dataset.uiPhase)).toBe('menu');
});

test('reload after device_delete lands on Your sessions & stale device_view shows recovery buttons (Pro #5)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_rel_a');
  await mockSeed(WALLET_MXID, 'SIWX_rel_b');
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.device_view&device_id=SIWX_rel_a');
  await page.click('#btn-wallet');
  await expect(page.locator('#result-section')).toContainText('SIWX_rel_a');

  await page.click('#btn-device-signout-start');
  await page.click('#btn-device-signout-confirm');
  await expect(page.getByText('Session signed out')).toBeVisible();
  await expect(page).toHaveURL(/action=org\.matrix\.devices_list/);

  // Reloading from "Session signed out" lands cleanly on Your sessions, not stuck Loading...
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page.locator('#result-section')).toContainText('Your sessions (1)');
  await expect(page.locator('.device-row')).toContainText('SIWX_rel_b');
  await expect(page.locator('#status')).toBeHidden();

  // Visiting a stale device_view while acct_session is live shows actionable recovery (not stuck Loading...).
  await page.goto('/account?action=org.matrix.device_view&device_id=DOES_NOT_EXIST');
  await expect(page.locator('#status')).toBeVisible();
  await expect(page.locator('#status-text')).toContainText('not among your active sessions');
  await expect(page.locator('#auto-hint')).toHaveCount(0);
  await expect(page.locator('#auth-overview-wrap')).toBeVisible();
  await expect(page.locator('#btn-auto-retry')).toBeVisible();
  await page.locator('#auth-controls').getByRole('button', { name: 'Your sessions' }).click();
  await expect(page.locator('#result-section')).toContainText('Your sessions (1)');
  await expect(page.locator('.device-row')).toContainText('SIWX_rel_b');
});

test('device_delete busy-disables button on double-click & transient popstate error does not poison DELETED_DEVICE_IDS (Pro #6 / Grok F2)', async ({ page }) => {
  await mockReset();
  await mockSeed(WALLET_MXID, 'SIWX_busy_a', { last_seen_ts: Date.now() - 60_000 });
  await mockSeed(WALLET_MXID, 'SIWX_busy_b', { last_seen_ts: Date.now() - 120_000 });
  await injectWallet(page);

  await page.goto('/account?action=org.matrix.device_view&device_id=SIWX_busy_a');
  await page.click('#btn-wallet');
  await expect(page.locator('#result-section')).toContainText('SIWX_busy_a');

  await page.getByRole('button', { name: 'Back to your sessions' }).click();
  await expect(page.locator('.device-row')).toHaveCount(2);

  // Inject a transient 503 on device_view during Back navigation.
  let failOnce = true;
  await page.route('**/account/action', async (route) => {
    const body = JSON.parse(route.request().postData() || '{}');
    if (failOnce && body.action === 'org.matrix.device_view') {
      failOnce = false;
      await route.fulfill({ status: 503, body: 'Homeserver temporarily unavailable' });
      return;
    }
    if (body.action === 'org.matrix.device_delete') {
      await new Promise((r) => setTimeout(r, 150));
    }
    await route.continue();
  });

  // Pop back to SIWX_busy_a -> transient 503 must show status and NOT poison DELETED_DEVICE_IDS.
  await page.goBack();
  await expect(page.locator('#status')).toBeVisible();
  await expect(page.locator('#status-text')).toContainText('Homeserver temporarily unavailable');

  // Navigating back to devices_list and popping back again must still attempt device_view and succeed.
  await page.goForward();
  await expect(page.locator('.device-row')).toHaveCount(2);
  await page.goBack();
  await expect(page.locator('#result-section')).toContainText('SIWX_busy_a');

  // Double-clicking Confirm sign out must fire only ONE device_delete POST.
  let deletePosts = 0;
  page.on('request', (req) => {
    if (req.url().includes('/account/action') && req.method() === 'POST') {
      const b = JSON.parse(req.postData() || '{}');
      if (b.action === 'org.matrix.device_delete') deletePosts += 1;
    }
  });
  await page.click('#btn-device-signout-start');
  const confirmBtn = page.locator('#btn-device-signout-confirm');
  await confirmBtn.evaluate((el) => { el.click(); el.click(); });
  await expect(page.getByText('Session signed out')).toBeVisible();
  expect(deletePosts).toBe(1);
});
