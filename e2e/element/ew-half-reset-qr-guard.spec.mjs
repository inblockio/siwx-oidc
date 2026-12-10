/**
 * EW-HALF-RESET-QR — Coverage for Patch #3 (`honest-qr-disabled-reason.patch`)
 * half-reset divergence guard (`CryptoResetQR.tla`: `NoQrOfferedWhenHalfReset` /
 * `OBS_CRYPTO_HALF_RESET_QR_BLOCKED`).
 *
 * Verifies three concrete behaviors in real Element Web:
 *   1. When `/keys/query` reports a server master key that differs from this device's
 *      local master key (`pubXs != priv4S`), "Show QR code" is disabled, the honest
 *      half-reset explanation renders (never the false provider-unsupported copy),
 *      and an enabled, unoccluded "Finish identity reset" exit is offered.
 *   2. Click-time re-check (stale-QR race caught by TLC): if Sessions opened while
 *      consistent (button enabled) and divergence occurs BEFORE the user clicks
 *      "Show QR code", clicking it refuses to enter QR mode and flips to the
 *      half-reset notice instead of creating an orphan device.
 *   3. Once consistency is restored, the half-reset block clears cleanly.
 */
import { test, expect } from '@playwright/test';
import { requireElementStack } from './helpers/element.mjs';
import { elementWalletClickLogin } from './helpers/element-login.mjs';
import { makeWallet } from '../browser/wallet-helper.mjs';
import { openSessionsTab } from './helpers/verify-sas.mjs';
import {
  settle,
  assertExit,
  assertSingleModalUnoccluded,
  emitElementState,
} from './helpers/journey.mjs';

const SERVER_NAME = 'localhost';

test.beforeAll(async () => {
  await requireElementStack();
});

test(
  'EW-HR-QR-1: half-reset master-key divergence disables QR, blocks stale click, and offers Finish identity reset',
  { tag: '@ew-p3' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      const session = await elementWalletClickLogin(page, wallet);

      let injectDivergence = false;
      await page.route('**/_matrix/client/*/keys/query*', async (route) => {
        const response = await route.fetch();
        if (!injectDivergence) {
          await route.fulfill({ response });
          return;
        }
        const json = await response.json();
        if (json?.master_keys?.[session.user_id]?.keys) {
          json.master_keys[session.user_id].keys = {
            'ed25519:STALE_SERVER_PRE_RESET_MASTER': 'STALE_SERVER_PRE_RESET_MASTER',
          };
        }
        await route.fulfill({
          response,
          contentType: 'application/json',
          body: JSON.stringify(json),
        });
      });

      // Step 1: Open Sessions tab while consistent -> "Show QR code" must be enabled.
      await openSessionsTab(page);
      const showQrBtn = page.locator('.mx_LoginWithQRSection').getByRole('button', { name: /Show QR code/i });
      await expect(showQrBtn).toBeVisible({ timeout: 30_000 });
      await expect(showQrBtn).toBeEnabled({ timeout: 30_000 });

      // Step 2: Induce half-reset divergence AFTER the button rendered (TLC stale-QR race),
      // then click the stale enabled button: click-time re-check MUST block QR mode and
      // transition to the honest half-reset reason + "Finish identity reset" exit.
      injectDivergence = true;
      await showQrBtn.click();

      const qrSection = page.locator('.mx_LoginWithQRSection');
      const reason = qrSection.getByText(/Your encryption identity reset didn.t finish/i);
      await expect(reason).toBeVisible({ timeout: 30_000 });

      const finishBtn = qrSection.getByRole('button', { name: /Finish identity reset/i });
      await expect(finishBtn).toBeVisible();
      await expect(finishBtn).toBeEnabled();
      await expect(showQrBtn).toBeDisabled();

      // Must NOT show the false "Not supported by your account provider" copy.
      await expect(qrSection).not.toContainText(
        /Not supported by your account provider/i,
      );

      // Must NOT have entered QR display mode.
      await expect(page.locator('.mx_LoginWithQR')).toHaveCount(0);

      const blockedScreen = await settle(page, 'EW-HR-QR-1 half-reset blocked', { budgetMs: 15_000 });
      assertExit(blockedScreen);
      assertSingleModalUnoccluded(blockedScreen);

      // Step 3: Clicking "Finish identity reset" opens the ResetIdentityDialog cleanly.
      await finishBtn.click();
      const topDlg = page.locator('#mx_Dialog_Container .mx_Dialog').last();
      await expect(topDlg.getByRole('button', { name: /^Continue$/i })).toBeVisible({ timeout: 15_000 });
      const goBack = topDlg.getByRole('button', { name: /^Go back$/i }).first();
      await expect(goBack).toBeEnabled();
      await goBack.click();

      // Step 4: Restore server consistency and re-open Sessions tab -> QR unlocks again.
      injectDivergence = false;
      const closeSettings = page.locator('.mx_UserSettingsDialog').getByRole('button', { name: /Close dialog/i }).first();
      if (await closeSettings.count()) {
        await closeSettings.click();
      } else {
        await page.keyboard.press('Escape');
      }
      await openSessionsTab(page);
      await expect(
        page.locator('.mx_LoginWithQRSection').getByRole('button', { name: /Show QR code/i }),
      ).toBeEnabled({ timeout: 30_000 });

      emitElementState('OBS_CRYPTO_HALF_RESET_QR_BLOCKED', 'ew:half-reset-qr-guard');
    } finally {
      await context.close().catch(() => {});
    }
  },
);
