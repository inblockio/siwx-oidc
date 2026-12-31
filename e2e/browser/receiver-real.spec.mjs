// The receiver with named apps and existing accounts, against the real server and
// the mock homeserver: nothing on the way to the app is stubbed. The receiver and
// its app are SIWXOIDC_RESOURCES__DIRE2E and SIWXOIDC_DEFAULT_CLIENTS__DIRE2E in
// e2e/env.sh. No server listens on the app's redirect URI, so the tests read
// where /sign_in sends the browser from its answer.
// Run: bash e2e/browser/run.sh receiver-real

import { test, expect } from '@playwright/test';
import { addVirtualAuthenticator, registerPasskey } from './webauthn-helper.mjs';
import { makeWallet, injectMockWallet } from './wallet-helper.mjs';
import { localpartFor } from './mxid-helper.mjs';

const BASE = process.env.SIWEOIDC_HOST || 'http://localhost:18080';
const MOCK = process.env.SYNAPSE_MOCK || 'http://localhost:8090';
const APP = 'Aqua Directory E2E';
const SENTENCE = `${APP} may search the directory for you and learns which Element account is yours.`;
const NO_ACCOUNT = 'This key has no Element account. Take the key you use in Element.';
const REDIRECT = 'http://localhost:0/callback';

const passkeyButton = (page) => page.getByRole('button', { name: 'Sign in with Passkey' });

async function mockState() {
  return (await fetch(`${MOCK}/__state`)).json();
}

// The calls since `before` that could write at the homeserver.
const writesSince = (before, after) =>
  after.calls
    .slice(before.calls.length)
    .filter((c) => !c.startsWith('GET ') && c !== 'POST /_matrix/client/v3/keys/query');

// Enter the page as the app sends a person there.
async function openDirectoryLogin(page) {
  const q = new URLSearchParams({
    client_id: 'dire2e',
    redirect_uri: REDIRECT,
    scope: 'directory:search offline_access',
    resource: 'http://directory.test/io.inblock/directory',
    response_type: 'code',
    state: 'st',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
  });
  await page.goto(`/authorize?${q}`);
}

// Where the server's /sign_in sends the browser.
function signInAnswer(page) {
  return page
    .waitForResponse((r) => new URL(r.url()).pathname === '/sign_in', { timeout: 15_000 })
    .then(async (r) => ({ status: r.status(), location: await r.headerValue('location') }));
}

test('a passkey without an account: the page says so, and Back brings no_account to the app', async ({ page }) => {
  // Every passkey answer of the server, so a failure says exactly what it was.
  const answers = [];
  page.on('response', async (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/webauthn/authenticate/')) {
      answers.push(`${path} ${r.status()} ${await r.text().catch(() => '')}`);
    }
  });
  await addVirtualAuthenticator(page);
  await page.context().addCookies([{ name: 'session', value: 'real-reg-sess', url: BASE }]);
  await page.goto('/account');
  const did = await registerPasskey(page);
  await page.context().clearCookies();

  const before = await mockState();
  expect(before.existing_users).not.toContain(localpartFor(did));

  await openDirectoryLogin(page);
  await expect(page.getByText(SENTENCE)).toBeVisible();
  await passkeyButton(page).click();
  try {
    await expect(page.getByText(NO_ACCOUNT)).toBeVisible();
  } catch (e) {
    throw new Error(`${e.message}\nserver answered:\n${answers.join('\n')}`);
  }

  const answer = signInAnswer(page);
  await page.getByRole('button', { name: `Back to ${APP}` }).click();
  const { status, location } = await answer;
  expect(status).toBe(303);
  expect(location.startsWith(REDIRECT)).toBeTruthy();
  const got = new URL(location).searchParams;
  expect(got.get('error'), location).toBe('no_account');
  expect(got.get('state')).toBe('st');
  expect(got.get('code')).toBeNull();

  const after = await mockState();
  expect(after.existing_users).not.toContain(localpartFor(did));
  expect(writesSince(before, after)).toEqual([]);
});

test('another try after a passkey without an account: the wallet counts and a code arrives', async ({ page }) => {
  const w = makeWallet();
  const seeded = await fetch(`${MOCK}/__seed_user`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ localpart: localpartFor(w.did), displayname: 'Has Account' }),
  });
  expect(seeded.ok).toBeTruthy();

  await addVirtualAuthenticator(page);
  await page.context().addCookies([{ name: 'session', value: 'real-again-sess', url: BASE }]);
  await page.goto('/account');
  await registerPasskey(page);
  await page.context().clearCookies();
  await injectMockWallet(page, w);

  const before = await mockState();
  await openDirectoryLogin(page);
  await passkeyButton(page).click();
  await expect(page.getByText(NO_ACCOUNT)).toBeVisible();

  // The picker of the second try is closed without a passkey.
  await page.evaluate(() => {
    navigator.credentials.get = () =>
      Promise.reject(new DOMException('cancelled', 'NotAllowedError'));
  });
  await page.getByRole('button', { name: 'Try another passkey' }).click();
  await expect(page.getByText('Passkey authentication was cancelled.')).toBeVisible();

  const answer = signInAnswer(page);
  await page.getByRole('button', { name: 'Sign in with Ethereum' }).click();
  const { status, location } = await answer;
  expect(status).toBe(303);
  const got = new URL(location).searchParams;
  expect(got.get('error'), location).toBeNull();
  expect(got.get('code'), location).toBeTruthy();

  expect(writesSince(before, await mockState())).toEqual([]);
});

test('a wallet with an account: the sentence, one signature, no linking step, a code', async ({ page }) => {
  const w = makeWallet();
  const seeded = await fetch(`${MOCK}/__seed_user`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ localpart: localpartFor(w.did), displayname: 'Has Account' }),
  });
  expect(seeded.ok).toBeTruthy();

  let signatures = 0;
  await injectMockWallet(page, {
    address: w.address,
    signMessage: (m) => {
      signatures++;
      return w.wallet.signMessage(m);
    },
  });
  const before = await mockState();
  await openDirectoryLogin(page);

  const sentence = page.getByText(SENTENCE);
  await expect(sentence).toBeVisible();
  await expect(passkeyButton(page)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Create one' })).toHaveCount(0);
  const s = await sentence.boundingBox();
  const b = await page.locator('.login-card button').first().boundingBox();
  expect(s.y + s.height).toBeLessThanOrEqual(b.y);

  const answer = signInAnswer(page);
  await page.getByRole('button', { name: 'Sign in with Ethereum' }).click();
  const { status, location } = await answer;
  expect(status).toBe(303);
  expect(location.startsWith(REDIRECT)).toBeTruthy();
  const got = new URL(location).searchParams;
  expect(got.get('error'), location).toBeNull();
  expect(got.get('code'), location).toBeTruthy();
  expect(signatures).toBe(1);

  expect(writesSince(before, await mockState())).toEqual([]);
});
