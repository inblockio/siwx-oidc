// What the sign-in page shows for a request bound to a receiver: the sentence the
// person says yes to, and the "existing account only" behaviour.
//
// `GET /sign_in/request` is answered by the test (page.route), so these are tests
// of the page against the contract; everything else is the real stack
// (e2e/up.sh). Build the page first (js/ui: npm run build).
// Run: bash e2e/browser/run.sh receiver-consent

import { test, expect } from '@playwright/test';
import { addVirtualAuthenticator, registerPasskey } from './webauthn-helper.mjs';
import { makeWallet, injectMockWallet } from './wallet-helper.mjs';

const BASE = process.env.SIWEOIDC_HOST || 'http://localhost:18080';
const APP = 'Aqua Notes';
const SENTENCE =
  'Aqua Notes may <b>read and write</b> your notes and learns which Element account is yours.';
const NO_ACCOUNT = 'This key has no Element account. Take the key you use in Element.';
const RECEIVER = { app: APP, receiver: { sentence: SENTENCE, account: 'existing' } };

// Register an app, then enter the page the way a person does: through /authorize,
// which makes the login session. `answer` is a route handler for /sign_in/request.
async function openLogin(page, answer) {
  await page.route('**/sign_in/request', answer);
  const redirectUri = `${BASE}/callback`;
  const reg = await page.request.post(`${BASE}/register`, {
    data: {
      client_name: 'Registered Name',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      response_types: ['code'],
    },
  });
  expect(reg.ok()).toBeTruthy();
  const q = new URLSearchParams({
    client_id: (await reg.json()).client_id,
    redirect_uri: redirectUri,
    scope: 'openid',
    response_type: 'code',
    state: 'st',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
  });
  await page.goto(`/authorize?${q}`);
}

const json = (body, status = 200) => (route) => route.fulfill({ status, json: body });

// Stand in for /sign_in and note that the page went there.
async function catchSignIn(page) {
  const seen = [];
  await page.route(/\/sign_in\?/, (route) => {
    seen.push(route.request().url());
    return route.fulfill({ contentType: 'text/html', body: '<p>signed in</p>' });
  });
  return seen;
}

const passkeyButton = (page) => page.getByRole('button', { name: 'Sign in with Passkey' });
const createOne = (page) => page.getByRole('button', { name: 'Create one' });

test('receiver: the sentence is above the first button, as text, at 360 and 1280 px', async ({ page }, testInfo) => {
  await openLogin(page, json(RECEIVER));
  const sentence = page.getByText(SENTENCE); // literal: the markup is not rendered
  await expect(sentence).toBeVisible();
  await expect(page.locator('.consent b')).toHaveCount(0);
  await expect(page.getByText(`Continue to ${APP}`)).toBeVisible();
  await expect(passkeyButton(page)).toHaveAccessibleDescription(SENTENCE);
  await expect(createOne(page)).toHaveCount(0);

  for (const width of [360, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    const s = await sentence.boundingBox();
    const b = await page.locator('.login-card button').first().boundingBox();
    expect(s.y + s.height).toBeLessThanOrEqual(b.y);
    expect(s.x).toBeGreaterThanOrEqual(0);
    expect(s.x + s.width).toBeLessThanOrEqual(width);
    await expect(page.locator('.login-page')).toHaveCSS('opacity', '1');
    await page.screenshot({ path: testInfo.outputPath(`sentence-${width}.png`), fullPage: true });
  }
});

test('receiver: no buttons until the answer is there', async ({ page }) => {
  let release;
  const held = new Promise((r) => (release = r));
  await openLogin(page, async (route) => {
    await held;
    await route.fulfill({ json: RECEIVER });
  });
  await expect(page.locator('.login-card')).toBeAttached();
  await expect(page.locator('.login-card button')).toHaveCount(0);
  release();
  await expect(passkeyButton(page)).toBeVisible();
});

test('existing account: a passkey without one gets the text and two buttons', async ({ page }) => {
  await addVirtualAuthenticator(page);
  await page.context().addCookies([{ name: 'session', value: 'consent-reg-sess', url: BASE }]);
  await page.goto('/account');
  await registerPasskey(page);

  const signIns = await catchSignIn(page);
  await openLogin(page, json(RECEIVER));
  await passkeyButton(page).click();
  await expect(page.getByText(NO_ACCOUNT)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Try another passkey' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Continue', exact: true })).toHaveCount(0);
  expect(signIns).toHaveLength(0);
  await page.getByRole('button', { name: `Back to ${APP}` }).click();
  await expect(page.getByText('signed in')).toBeVisible();
  expect(signIns).toHaveLength(1);
});

test('existing account: a wallet goes on without the linking step', async ({ page }) => {
  await injectMockWallet(page, makeWallet());
  const signIns = await catchSignIn(page);
  await openLogin(page, json(RECEIVER));
  await page.getByRole('button', { name: 'Sign in with Ethereum' }).click();
  await expect(page.getByText('signed in')).toBeVisible();
  expect(signIns).toHaveLength(1);
});

async function expectToday(page) {
  await expect(passkeyButton(page)).toBeVisible();
  await expect(page.getByText('Continue to Registered Name')).toBeVisible();
  await expect(createOne(page)).toBeVisible();
  await expect(page.locator('.consent')).toHaveCount(0);
}

test('a 500 from the route: the page as today', async ({ page }) => {
  await openLogin(page, json(RECEIVER, 500));
  await expectToday(page);
});

test('a 200 that cannot be read: no buttons, reload', async ({ page }) => {
  await openLogin(page, (route) => route.fulfill({ contentType: 'application/json', body: '{"app":' }));
  await expect(page.getByText('Please reload this page.')).toBeVisible();
  await expect(page.locator('.login-card button')).toHaveCount(0);
});

test('no answer from the route: the page as today after 5 seconds', async ({ page }) => {
  await openLogin(page, () => {});
  await expectToday(page);
});

test('ordinary request: nothing changes, a wallet still gets the linking step', async ({ page }) => {
  await injectMockWallet(page, makeWallet());
  await openLogin(page, json({ app: 'Registered Name', receiver: null }));
  await expectToday(page);
  await page.getByRole('button', { name: 'Sign in with Ethereum' }).click();
  await expect(page.getByRole('button', { name: 'Link a passkey' })).toBeVisible();
});
