/**
 * EW-WINDOW-OCCLUSION — Coverage for `ClientWindow.tla` and `CryptoResetQR.tla`
 * window/modal/busy-timeout/indeterminate-probe invariants in real Element Web:
 *   1. `OBS_WIN_SINGLE_MODAL_UNOCCLUDED` (I-W1, I-W2): `elementFromPoint` hit-testing
 *      confirms zero occluded controls and `modalCount <= 1` across login + wizard + shell.
 *   2. `OBS_WIN_POST_DONE_NO_REPROMPT` (Patch #1): post-Done reload stays
 *      in `.mx_MatrixChat` without re-prompting "Confirm your digital identity".
 *   3. `OBS_WIN_BUSY_TIMEOUT_EXIT` (Patch #2, I-W3): when `getCrossSigningKeyId()` stays
 *      null past the 10s poll window, `SetupEncryptionBody` exits buttonless `Phase.Busy`
 *      to `Phase.Intro` with `setup-encryption-busy-timeout` and restored actionable exits.
 *   4. `OBS_CRYPTO_INDETERMINATE_UNLOCK_ONLY` (Patch #1, U3'): an HTTP 502 on the server
 *      4S `m.secret_storage.default_key` probe NEVER takes `forceReset: true` (0 PUTs to
 *      `default_key`, 0 POSTs to `/room_keys/version`, server default key & backup unchanged).
 */
import { test, expect } from '@playwright/test';
import { requireElementStack, MATRIX_URL } from './helpers/element.mjs';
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
const M = MATRIX_URL.replace(/\/$/, '');

test.beforeAll(async () => {
  await requireElementStack();
});

async function readServer4SAndBackup(accessToken, userId) {
  const auth = { Authorization: `Bearer ${accessToken}` };
  const dkRes = await fetch(
    `${M}/_matrix/client/v3/user/${encodeURIComponent(userId)}/account_data/m.secret_storage.default_key`,
    { headers: auth },
  );
  const dkBody = await dkRes.json().catch(() => null);
  const bkRes = await fetch(`${M}/_matrix/client/v3/room_keys/version`, { headers: auth });
  const bkBody = await bkRes.json().catch(() => null);
  return {
    defaultKeyId: dkBody?.key ?? null,
    backupVersion: bkBody?.version ?? null,
    backupPublicKey: bkBody?.auth_data?.public_key ?? null,
  };
}

test(
  'EW-WIN-1: single-modal unoccluded journey and no post-Done re-prompt on reload',
  { tag: '@ew-p1' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      await elementWalletClickLogin(page, wallet);

      const shellScreen = await settle(page, 'EW-WIN-1 initial shell', { budgetMs: 30_000 });
      assertExit(shellScreen);
      assertSingleModalUnoccluded(shellScreen);
      expect(shellScreen.appShell).toBe(true);
      emitElementState('OBS_WIN_SINGLE_MODAL_UNOCCLUDED', 'ew:window-occlusion');

      // Reload the restored session (Patch #1 re-checks shouldForceVerification AFTER firstSync).
      await page.reload({ waitUntil: 'domcontentloaded' });
      const afterReload = await settle(page, 'EW-WIN-1 post-reload shell', { budgetMs: 60_000 });
      assertExit(afterReload);
      assertSingleModalUnoccluded(afterReload);
      expect(afterReload.appShell).toBe(true);

      // Hold a 3s stability window: "Confirm your digital identity" must NEVER re-pop after Done.
      await page.waitForTimeout(3_000);
      const stableScreen = await settle(page, 'EW-WIN-1 post-reload stable', { budgetMs: 10_000 });
      expect(stableScreen.appShell).toBe(true);
      expect(stableScreen.modalCount).toBe(0);
      expect(stableScreen.headings.join(' ')).not.toMatch(/Confirm your digital identity/i);
      emitElementState('OBS_WIN_POST_DONE_NO_REPROMPT', 'ew:window-occlusion');
    } finally {
      await context.close().catch(() => {});
    }
  },
);

test(
  'EW-WIN-2: Patch #2 busy-timeout exits buttonless Phase.Busy with actionable Intro controls',
  { tag: '@ew-p2' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      await elementWalletClickLogin(page, wallet);

      // Force current session unverified & keep getCrossSigningKeyId() returning null so that
      // SetupEncryptionStore enters Phase.Busy and exhausts its 10s poll window cleanly.
      await page.evaluate(() => {
        const cli = window.mxMatrixClientPeg.get();
        const crypto = cli.getCrypto();
        crypto.isCrossSigningReady = async () => false;
        crypto.getCrossSigningKeyId = async () => null;
      });

      // Open Devices/Sessions tab -> Verify device -> opens SetupEncryptionDialog backed by
      // SetupEncryptionStore.sharedInstance().
      await openSessionsTab(page);
      const verifyBtn = page.locator('.mx_LoginWithQRSection').getByRole('button', { name: /Verify (device|session)/i });
      await expect(verifyBtn).toBeVisible({ timeout: 30_000 });
      await verifyBtn.click();

      // Wait for SetupEncryptionBody Phase.Intro to mount inside the dialog.
      await expect(page.getByText(/Confirm your digital identity/i)).toBeVisible({ timeout: 30_000 });

      // Simulate post-verification Phase.Busy with getCrossSigningKeyId() stuck null
      // (triggering SetupEncryptionStore.onVerificationRequestChange -> Phase.Busy -> awaitCrossSigningReady).
      // matrix-js-sdk VerificationPhase: Unsent=1, Requested=2, Ready=3, Started=4, Cancelled=5, Done=6.
      await page.evaluate(() => {
        const store = window.mxSetupEncryptionStore;
        if (!store) throw new Error('mxSetupEncryptionStore not mounted');
        store.verificationRequest = { phase: 6, off: () => {} }; // VerificationPhase.Done = 6
        void store.onVerificationRequestChange();
      });

      // Confirm it enters Phase.Busy first (spinner visible).
      await expect
        .poll(() => page.evaluate(() => window.mxSetupEncryptionStore?.phase), { timeout: 10_000 })
        .toBe(2); // Phase.Busy

      // After the ~10s poll window expires, Patch #2 MUST exit Phase.Busy -> Phase.Intro
      // with the explicit timeout alert and restored unoccluded controls (never stuck Busy,
      // never falsely Phase.Done).
      const timeoutAlert = page.getByText(/Verification did not finish in time/i);
      await expect(timeoutAlert).toBeVisible({ timeout: 25_000 });

      const finalPhase = await page.evaluate(() => ({
        phase: window.mxSetupEncryptionStore?.phase,
        verificationTimeout: window.mxSetupEncryptionStore?.verificationTimeout,
      }));
      expect(finalPhase).toEqual({ phase: 1, verificationTimeout: true }); // Phase.Intro = 1

      const recoveredScreen = await settle(page, 'EW-WIN-2 busy timeout recovered', { budgetMs: 15_000 });
      assertExit(recoveredScreen);
      expect(recoveredScreen.occludedControls).toEqual([]);
      expect(recoveredScreen.controls.length).toBeGreaterThan(0);

      emitElementState('OBS_WIN_BUSY_TIMEOUT_EXIT', 'ew:window-occlusion');
    } finally {
      await context.close().catch(() => {});
    }
  },
);

test(
  'EW-WIN-3: indeterminate 502 on server 4S probe takes unlock-only path and never overwrites 4S or backup',
  { tag: '@ew-p1' },
  async ({ browser }) => {
    test.setTimeout(300_000);
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const wallet = makeWallet(undefined, SERVER_NAME);
      const session = await elementWalletClickLogin(page, wallet);
      const before = await readServer4SAndBackup(session.access_token, session.user_id);
      expect(before.defaultKeyId, 'initial 4S default key must exist').toBeTruthy();
      expect(before.backupVersion, 'initial key backup version must exist').toBeTruthy();

      // Count any destructive writes AND fault GET m.secret_storage.default_key with HTTP 502
      // (indeterminate server error, NOT M_NOT_FOUND).
      let defaultKeyGets502 = 0;
      let defaultKeyPuts = 0;
      let backupPosts = 0;
      await page.route('**/_matrix/client/*/user/*/account_data/m.secret_storage.default_key*', async (route) => {
        if (route.request().method() === 'GET') {
          defaultKeyGets502 += 1;
          await route.fulfill({
            status: 502,
            contentType: 'application/json',
            body: JSON.stringify({ errcode: 'M_UNKNOWN', error: 'Simulated 502 blip' }),
          });
          return;
        }
        if (route.request().method() === 'PUT') {
          defaultKeyPuts += 1;
        }
        await route.continue();
      });
      await page.route('**/_matrix/client/*/room_keys/version*', async (route) => {
        if (route.request().method() === 'POST') {
          backupPosts += 1;
        }
        await route.continue();
      });

      // Remove one non-default secret (`m.cross_signing.user_signing`) so local
      // `isSecretStorageReady()` reads false on reload while 4S default key and backup remain intact.
      const clearRes = await fetch(
        `${M}/_matrix/client/v3/user/${encodeURIComponent(session.user_id)}/account_data/m.cross_signing.user_signing`,
        {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${session.access_token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({}),
        },
      );
      expect(clearRes.status).toBe(200);

      // Reload: the 502 on default_key makes the restore gate fire (safe direction: enforce gate).
      await page.reload({ waitUntil: 'domcontentloaded' });
      const gateScreen = await settle(page, 'EW-WIN-3 502 restore gate', { budgetMs: 60_000 });
      assertExit(gateScreen);
      assertSingleModalUnoccluded(gateScreen);
      const getsBeforeDiscriminator = defaultKeyGets502;
      expect(getsBeforeDiscriminator, 'indeterminate GET probe must have fired on restore').toBeGreaterThanOrEqual(1);

      // Drive `MatrixChat.onCompleteSecurityE2eSetupFinished` directly via the mounted
      // SetupEncryptionStore's `done()` transition so the `hasExisting4S` discriminator runs
      // under HTTP 502 and MUST choose `forceReset: false` (unlock), never `forceReset: true`.
      await page.evaluate(() => {
        window.mxSetupEncryptionStore?.done();
      });

      await expect
        .poll(() => defaultKeyGets502, {
          timeout: 30_000,
          message: 'onCompleteSecurityE2eSetupFinished discriminator must re-probe default_key on the server',
        })
        .toBeGreaterThan(getsBeforeDiscriminator);

      // Allow the accessSecretStorage dialog decision to render, then verify:
      // NEVER CreateSecretStorageDialog (forceReset: true), ZERO destructive writes, server unchanged.
      await page.waitForTimeout(2_000);
      await expect(page.locator('.mx_CreateSecretStorageDialog')).toHaveCount(0);
      expect(defaultKeyPuts, 'indeterminate probe must never PUT a replacement 4S key').toBe(0);
      expect(backupPosts, 'indeterminate probe must never POST a replacement backup version').toBe(0);

      const after = await readServer4SAndBackup(session.access_token, session.user_id);
      expect(after).toEqual(before);

      emitElementState('OBS_CRYPTO_INDETERMINATE_UNLOCK_ONLY', 'ew:window-occlusion');
    } finally {
      await context.close().catch(() => {});
    }
  },
);
