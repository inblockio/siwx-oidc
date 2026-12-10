/**
 * EW-PR133 — Real Element Web cross-signing identity reset with:
 *   1. Mandatory first-device 4S setup (`OBS_CRYPTO_FIRST_DEVICE_SETUP`)
 *   2. Quantified backup key loss preview before destructive reset (`OBS_CRYPTO_RESET_LOSS_PREVIEW`)
 *   3. Synapse 401 -> MSC4312 approval card -> `/account` popup -> `postMessage('authDone')` ->
 *      automatic `POST /keys/device_signing/upload` -> 200 (no manual Retry click) and consistent
 *      rotated master key (`OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY`, `OBS_CRYPTO_CONSISTENT`)
 *   4. Popup-blocked (`window.open` returns null) and no-opener direct `/account` fallback exits
 *      without wedging `ResetIdentityBody` (`OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT`).
 */
import { test, expect } from '@playwright/test';
import { getBytes } from 'ethers';
import { requireElementStack, ELEMENT_URL, MATRIX_URL, SIWX_URL } from './helpers/element.mjs';
import { elementWalletClickLogin } from './helpers/element-login.mjs';
import { makeWallet, injectMockWallet } from '../browser/wallet-helper.mjs';
import {
  settle,
  assertExit,
  assertSingleModalUnoccluded,
  emitElementState,
} from './helpers/journey.mjs';

const SERVER_NAME = 'localhost';
const M = MATRIX_URL.replace(/\/$/, '');
const S = SIWX_URL.replace(/\/$/, '');

test.beforeAll(async () => {
  await requireElementStack();
});

async function fetchServerMasterKey(accessToken, userId) {
  const res = await fetch(`${M}/_matrix/client/v3/keys/query`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ device_keys: { [userId]: [] } }),
  });
  expect(res.status).toBe(200);
  const body = await res.json();
  const keys = body?.master_keys?.[userId]?.keys ?? {};
  const vals = Object.values(keys);
  return vals.length ? String(vals[0]) : null;
}

async function openResetIdentityInSettings(page) {
  await page.locator('.mx_UserMenu').click();
  await page.getByRole('menuitem', { name: /All settings/i }).first().click();
  const settings = page.locator('.mx_UserSettingsDialog').first();
  await settings.waitFor({ timeout: 30_000 });
  await settings.getByRole('tab', { name: /^Encryption$/i }).first().click();
  const advBtn = settings
    .locator('button, summary, [role="button"]')
    .filter({ hasText: /^Advanced$/i })
    .first();
  if (await advBtn.isVisible({ timeout: 5_000 }).catch(() => false)) {
    await advBtn.click();
  }
  await settings
    .getByRole('button', { name: /Reset (digital|cryptographic) identity|Reset all/i })
    .first()
    .click();
}

test(
  'EW-PR133-1: reset loss preview + 401 -> /account popup -> authDone auto-retry -> consistent master key',
  { tag: '@ew-p1' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      const session = await elementWalletClickLogin(page, wallet);
      expect(session.wizard, 'first device must complete mandatory 4S setup').toBe(true);
      emitElementState('OBS_CRYPTO_FIRST_DEVICE_SETUP', 'ew:pr133-reset-popup');

      const masterBefore = await fetchServerMasterKey(session.access_token, session.user_id);
      expect(masterBefore, 'initial cross-signing master key must be published').toBeTruthy();

      // Track every /keys/device_signing/upload response status observed on the wire.
      const uploadStatuses = [];
      page.on('response', (res) => {
        if (res.url().includes('/keys/device_signing/upload')) {
          uploadStatuses.push(res.status());
        }
      });

      await openResetIdentityInSettings(page);

      // Patch #1: quantified backup key loss preview must be visible before Continue.
      const lossPreview = page.getByText(/Resetting will permanently lose access to \d+ backed-up encrypted message key/i);
      await expect(lossPreview).toBeVisible({ timeout: 30_000 });
      const resetScreen = await settle(page, 'EW-PR133-1 reset card', { budgetMs: 15_000 });
      assertExit(resetScreen);
      assertSingleModalUnoccluded(resetScreen);
      emitElementState('OBS_CRYPTO_RESET_LOSS_PREVIEW', 'ew:pr133-reset-popup');

      // Start the reset; Synapse must reject the first replacement upload with 401
      // because the one-shot cross-signing reset allowance from sign-in was consumed
      // by initial first-device setup.
      await page.locator('.mx_Dialog').last().getByRole('button', { name: /^Continue$/i }).first().click();

      // Wait for Synapse 401 and the MSC4312 approval dialog in #mx_Dialog_Container.
      await expect
        .poll(() => uploadStatuses.includes(401), {
          timeout: 45_000,
          message: `Expected initial 401 on /keys/device_signing/upload, saw ${JSON.stringify(uploadStatuses)}`,
        })
        .toBe(true);

      const uiaDialog = page.locator('#mx_Dialog_Container .mx_Dialog').last();
      const confirmBtn = uiaDialog.getByRole('button', { name: /Continue|Approve|Account|Confirm|Open|Reset/i }).first();
      await expect(confirmBtn).toBeVisible({ timeout: 45_000 });
      const uiaScreen = await settle(page, 'EW-PR133-1 MSC4312 approval card', { budgetMs: 15_000 });
      assertExit(uiaScreen);
      assertSingleModalUnoccluded(uiaScreen);

      // Wire the mock wallet at the browser-context level BEFORE window.open so the
      // `/account` popup already has `window.ethereum` on initial document load.
      await context.exposeFunction('__popupEthSign', (msg) => {
        const m = typeof msg === 'string' && /^0x[0-9a-fA-F]*$/.test(msg) ? getBytes(msg) : msg;
        return wallet.wallet.signMessage(m);
      });
      await context.addInitScript((addr) => {
        if (window.ethereum) return;
        window.ethereum = {
          isMetaMask: true,
          isConnected: () => true,
          request: async ({ method, params }) => {
            if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [addr];
            if (method === 'eth_chainId') return '0x1';
            if (method === 'personal_sign') return await window.__popupEthSign(params[0]);
            throw Object.assign(new Error('unsupported ' + method), { code: 4200 });
          },
          on() {},
          removeListener() {},
        };
      }, wallet.address);

      // Click the MSC4312 approval button to open the /account popup.
      const popupPromise = context.waitForEvent('page', { timeout: 60_000 });
      await confirmBtn.click();
      const popup = await popupPromise;
      await popup.waitForURL((u) => u.origin === new URL(S).origin && u.pathname.startsWith('/account'), {
        timeout: 60_000,
      });
      await popup.waitForLoadState('domcontentloaded');

      // Approve cross-signing reset in the siwx /account popup.
      const popupCb = popup.locator('input[type="checkbox"]').first();
      if (await popupCb.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await popupCb.check();
      }
      const approveBtn = popup.locator('#btn-confirm, #btn-wallet, button:has-text("Sign with wallet"), button:has-text("Approve")').first();
      await expect(approveBtn).toBeVisible({ timeout: 30_000 });
      await approveBtn.click();

      // Wait for PR #133 postMessage('authDone') -> automatic POST /keys/device_signing/upload -> 200
      // WITHOUT clicking any manual Retry button in Element.
      await expect
        .poll(() => uploadStatuses.includes(401) && uploadStatuses.includes(200), {
          timeout: 60_000,
          message: `Expected [401, 200] on /keys/device_signing/upload, saw ${JSON.stringify(uploadStatuses)}`,
        })
        .toBe(true);

      // Verify post-reset cross-signing consistency: rotated master key matches locally & on server,
      // and exportSecretsBundle succeeds.
      await expect
        .poll(
          async () => {
            const masterAfter = await fetchServerMasterKey(session.access_token, session.user_id);
            if (!masterAfter || masterAfter === masterBefore) return null;
            return page.evaluate(async (expectedMaster) => {
              const cli = window.mxMatrixClientPeg?.get();
              const crypto = cli?.getCrypto();
              if (!crypto) return null;
              const ready = await crypto.isCrossSigningReady();
              const localMaster = await crypto.getCrossSigningKeyId();
              let bundleOk = false;
              try {
                const b = await crypto.exportSecretsBundle?.();
                bundleOk = !!b?.cross_signing?.master_key;
              } catch {
                bundleOk = false;
              }
              return ready && localMaster === expectedMaster && bundleOk
                ? { ready, localMaster, bundleOk }
                : null;
            }, masterAfter);
          },
          { timeout: 60_000, message: 'Post-reset cross-signing state did not converge consistently' },
        )
        .toBeTruthy();

      emitElementState('OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY', 'ew:pr133-reset-popup');
      emitElementState('OBS_CRYPTO_CONSISTENT', 'ew:pr133-reset-popup');
    } finally {
      await context.close().catch(() => {});
    }
  },
);

test(
  'EW-PR133-2: popup-blocked MSC4312 card keeps unoccluded in-tab exit and direct /account renders manual retry phase',
  { tag: '@ew-p1' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      await elementWalletClickLogin(page, wallet);

      // Simulate browser popup blocker (window.open returns null).
      await page.evaluate(() => {
        window.__blockedOpenCalls = 0;
        window.open = () => {
          window.__blockedOpenCalls += 1;
          return null;
        };
      });

      await openResetIdentityInSettings(page);
      await page.locator('.mx_Dialog').last().getByRole('button', { name: /^Continue$/i }).first().click();

      const uiaDialog = page.locator('#mx_Dialog_Container .mx_Dialog').last();
      const confirmBtn = uiaDialog.getByRole('button', { name: /Continue|Approve|Account|Confirm|Open|Reset/i }).first();
      await expect(confirmBtn).toBeVisible({ timeout: 45_000 });
      await confirmBtn.click();

      // Popup was blocked, yet the in-tab modal must stay usable and unoccluded.
      const openCalls = await page.evaluate(() => window.__blockedOpenCalls);
      expect(openCalls).toBeGreaterThanOrEqual(1);
      const blockedScreen = await settle(page, 'EW-PR133-2 popup blocked in-tab', { budgetMs: 15_000 });
      assertExit(blockedScreen);
      assertSingleModalUnoccluded(blockedScreen);

      // Cancel the interactive-auth dialog: ResetIdentityBody must recover via try/catch/finally
      // instead of staying wedged with Continue disabled.
      const cancelBtn = uiaDialog.getByRole('button', { name: /^(Cancel|Close|Close dialog)$/i }).first();
      if (await cancelBtn.count()) {
        await cancelBtn.click();
      } else {
        await page.keyboard.press('Escape');
      }

      await expect(page.getByText(/Identity reset was not completed/i)).toBeVisible({ timeout: 30_000 });
      await expect(page.locator('.mx_UserSettingsDialog').getByRole('button', { name: /^Continue$/i }).first()).toBeEnabled();
      await expect(page.locator('.mx_UserSettingsDialog').getByRole('button', { name: /^Go back$/i }).first()).toBeEnabled();

      // Also verify direct (no window.opener) /account cross-signing reset renders the
      // explicit manual-return fallback phase (`reset_manual_retry`).
      const directPage = await context.newPage();
      await injectMockWallet(directPage, wallet);
      await directPage.goto(`${S}/account?action=org.matrix.cross_signing_reset`, {
        waitUntil: 'domcontentloaded',
      });
      const walletBtn = directPage.locator('#btn-wallet');
      await expect(walletBtn).toBeVisible({ timeout: 30_000 });
      await walletBtn.click();
      await expect
        .poll(() => directPage.evaluate(() => document.body.dataset.uiPhase || ''), { timeout: 30_000 })
        .toBe('reset_manual_retry');

      emitElementState('OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT', 'ew:pr133-reset-popup');
    } finally {
      await context.close().catch(() => {});
    }
  },
);
