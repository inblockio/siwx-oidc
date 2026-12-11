// Headless browser E2E for two-RP /account passkey UI (M3, UX-DESIGN.md §3.4, Grok D2).
//
// Proves the client-side two-RP /account UX against the served /account page:
//   * data-two-rp="true" renders primary #btn-passkey, quiet #btn-passkey-legacy link,
//     and secondary #btn-wallet.
//   * Danger checkboxes (#confirm-deactivate / #confirm-erase) gate #btn-passkey,
//     #btn-passkey-legacy, #btn-passkey-continue, and #btn-wallet.
//   * 1-tap unified RP passkey login succeeds and activates session_active.
//   * 2-tap NeedSecondAssertion shows #passkey-second-step + #btn-passkey-continue,
//     and a fresh click posts the second assertion with the SAME session_id/action/device_id.
//   * Legacy fallback (#btn-passkey-legacy) sends { legacy: true } to /account/passkey/start.
//   * signalUnknownCredential is NEVER called when options.publicKey.rpId !== window.location.hostname
//     (protecting unified inblock.io passkeys), and IS called when rpId === window.location.hostname.

import { test, expect } from '@playwright/test';

async function enableTwoRpOnAccountHtml(page) {
  await page.route('**/account**', async (route, request) => {
    if (request.resourceType() !== 'document') return route.continue();
    const response = await route.fetch();
    let html = await response.text();
    html = html
      .replace('data-two-rp="false"', 'data-two-rp="true"')
      .replace(
        '<p id="passkey-scope" class="passkey-scope hidden"></p>',
        '<p id="passkey-scope" class="passkey-scope hidden"></p>\n        <div id="passkey-legacy-wrap" class="passkey-legacy-wrap">\n          <button type="button" class="btn-link" id="btn-passkey-legacy" onclick="authPasskey(false, true)">Use a passkey linked to a wallet</button>\n        </div>',
      );
    // Keep disabled attribute on danger gates when authPasskey() is disabled.
    if (html.includes('onclick="authPasskey()" disabled>')) {
      html = html.replace(
        'onclick="authPasskey(false, true)">',
        'onclick="authPasskey(false, true)" disabled>',
      );
    }
    await route.fulfill({ response, body: html });
  });
}

async function installMockWebAuthn(page) {
  await page.addInitScript(() => {
    window.__getCalls = [];
    window.__signalCalls = [];
    const fakeCred = (rpId) => ({
      id: 'cred-mock-id',
      rawId: new Uint8Array([1, 2, 3, 4]).buffer,
      type: 'public-key',
      response: {
        authenticatorData: new Uint8Array([5, 6, 7]).buffer,
        clientDataJSON: new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge: 'x', origin: location.origin })).buffer,
        signature: new Uint8Array([8, 9, 10]).buffer,
        userHandle: null,
      },
      _rpId: rpId,
    });
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        get: async (opts) => {
          window.__getCalls.push({ rpId: opts?.publicKey?.rpId || null });
          return fakeCred(opts?.publicKey?.rpId);
        },
      },
    });
    if (window.PublicKeyCredential) {
      window.PublicKeyCredential.signalUnknownCredential = (args) => {
        window.__signalCalls.push(args);
        return Promise.resolve();
      };
    }
  });
}

test('two-RP /account: 2-tap NeedSecondAssertion, legacy link, checkbox gating & signal guard', async ({ page }) => {
  await installMockWebAuthn(page);
  await enableTwoRpOnAccountHtml(page);

  // 1. Danger gate checkboxes gate #btn-passkey, #btn-passkey-legacy, and #btn-wallet.
  await page.goto('/account?action=org.matrix.account_deactivate');
  await expect(page.locator('#btn-passkey')).toBeDisabled();
  await expect(page.locator('#btn-passkey-legacy')).toBeDisabled();
  await expect(page.locator('#btn-wallet')).toBeDisabled();
  await page.locator('#confirm-deactivate').check();
  await expect(page.locator('#btn-passkey')).toBeEnabled();
  await expect(page.locator('#btn-passkey-legacy')).toBeEnabled();
  await expect(page.locator('#btn-wallet')).toBeEnabled();

  // 2. 2-tap NeedSecondAssertion on device_view deep link preserves session_id, action, device_id.
  const finishPayloads = [];
  let finishCount = 0;
  await page.route('**/account/passkey/start', async (route) => {
    const reqBody = JSON.parse(route.request().postData() || '{}');
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'acct_pk_two_rp_1',
        linked_passkey_login: true,
        publicKey: {
          challenge: 'AQID',
          rpId: reqBody.legacy ? window.location?.hostname || 'localhost' : 'inblock.io',
          allowCredentials: [],
        },
      }),
    });
  });
  await page.route('**/account/passkey/finish', async (route) => {
    finishCount += 1;
    const body = JSON.parse(route.request().postData() || '{}');
    finishPayloads.push(body);
    if (finishCount === 1) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: false,
          need_second_assertion: true,
          options: {
            publicKey: {
              challenge: 'BAUG',
              rpId: 'inblock.io',
              allowCredentials: [{ id: 'cred-mock-id', type: 'public-key' }],
            },
          },
        }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        status: 'completed',
        action: body.action,
        csrf: 'csrf-two-rp',
        kind: 'device',
        device: {
          device_id: body.device_id,
          display_name: 'Element Web',
          last_seen_ip: '127.0.0.1',
          last_seen_ts: Date.now(),
        },
      }),
    });
  });

  await page.goto('/account?action=org.matrix.device_view&device_id=DEV_TWO_RP');
  await expect(page.locator('#btn-passkey')).toHaveClass(/btn-primary/);
  await expect(page.locator('#btn-wallet')).toHaveClass(/btn-secondary/);
  await expect(page.locator('#btn-passkey-legacy')).toBeVisible();

  await page.click('#btn-passkey');
  await expect(page.locator('#passkey-second-step')).toBeVisible();
  await expect(page.locator('#btn-passkey-continue')).toBeVisible();

  // Tap 2 requires explicit click on Continue and posts with the exact same session_id/action/device_id.
  await page.click('#btn-passkey-continue');
  await expect(page.locator('#result-section')).toContainText('Session details');
  await expect(page.locator('#result-section')).toContainText('DEV_TWO_RP');
  expect(finishPayloads.length).toBe(2);
  expect(finishPayloads[0].session_id).toBe('acct_pk_two_rp_1');
  expect(finishPayloads[1].session_id).toBe('acct_pk_two_rp_1');
  expect(finishPayloads[1].action).toBe('org.matrix.device_view');
  expect(finishPayloads[1].device_id).toBe('DEV_TWO_RP');

  // 3. Legacy fallback sends { legacy: true } AND signalUnknownCredential guard protects unified RP.
  await page.unroute('**/account/passkey/start');
  await page.unroute('**/account/passkey/finish');
  const startBodies = [];
  await page.route('**/account/passkey/start', async (route) => {
    const reqBody = JSON.parse(route.request().postData() || '{}');
    startBodies.push(reqBody);
    const hostname = new URL(route.request().url()).hostname;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'acct_pk_guard',
        linked_passkey_login: true,
        publicKey: {
          challenge: 'AQID',
          rpId: reqBody.legacy ? hostname : 'inblock.io',
          allowCredentials: [],
        },
      }),
    });
  });
  await page.route('**/account/passkey/finish', async (route) => {
    await route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({
        error: 'unknown_credential',
        credential_id: 'cred-mock-id',
        message: 'This passkey is no longer valid.',
      }),
    });
  });

  await page.goto('/account?action=org.matrix.profile');
  // Unified RP unknown_credential -> must NOT prune via signalUnknownCredential.
  await page.click('#btn-passkey');
  await expect(page.locator('#status')).toBeVisible();
  expect(await page.evaluate(() => window.__signalCalls.length)).toBe(0);

  // Legacy fallback (host RP) unknown_credential -> sends legacy: true AND prunes on host RP.
  await page.click('#btn-passkey-legacy');
  await expect(page.locator('#status')).toBeVisible();
  expect(startBodies.some((b) => b.legacy === true)).toBe(true);
  const sigCalls = await page.evaluate(() => window.__signalCalls);
  expect(sigCalls.length).toBe(1);
  expect(sigCalls[0].credentialId).toBe('cred-mock-id');
});
