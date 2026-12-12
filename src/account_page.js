const BASE = document.body.dataset.base || '';
const INITIAL_ACTION = document.body.dataset.action || '';
const INITIAL_DEVICE_ID = document.body.dataset.deviceId || '';
const TWO_RP = document.body.dataset.twoRp === 'true';

const SS_ENTRY_DEVICE_KEY = 'siwx_acct_entry_device_id';
const SS_RETURN_ORIGIN_KEY = 'siwx_acct_return_origin';

let CURRENT_ACTION = INITIAL_ACTION;
let CURRENT_DEVICE_ID = INITIAL_DEVICE_ID;
let AUTHED = document.body.dataset.authenticated === 'true';
let CSRF = document.body.dataset.csrf || '';
let ACTION_SEQ = 0;
let AUTO_CLOSE_TIMER = null;

function clearAutoCloseTimer() {
  if (AUTO_CLOSE_TIMER !== null) {
    clearTimeout(AUTO_CLOSE_TIMER);
    AUTO_CLOSE_TIMER = null;
  }
}

const DELETED_DEVICE_IDS = new Set();
const KNOWN_DEVICE_NAMES = Object.create(null);

const $ = (id) => document.getElementById(id);

const CHECK_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon"><path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd"/></svg>';
const WARN_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="warn-icon"><path fill-rule="evenodd" d="M9.401 3.003c1.155-2 4.043-2 5.197 0l7.355 12.748c1.154 2-.29 4.5-2.599 4.5H4.645c-2.309 0-3.752-2.5-2.598-4.5L9.4 3.003ZM12 8.25a.75.75 0 0 1 .75.75v3.75a.75.75 0 0 1-1.5 0V9a.75.75 0 0 1 .75-.75Zm0 8.25a.75.75 0 1 0 0-1.5.75.75 0 0 0 0 1.5Z" clip-rule="evenodd"/></svg>';
const PASSKEY_ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="btn-icon"><path fill-rule="evenodd" d="M15.75 1.5a6.75 6.75 0 0 0-6.651 7.906c.067.39-.032.717-.221.906l-6.5 6.499a3 3 0 0 0-.878 2.121v2.818c0 .414.336.75.75.75H6a.75.75 0 0 0 .75-.75v-1.5h1.5A.75.75 0 0 0 9 19.5V18h1.5a.75.75 0 0 0 .53-.22l2.658-2.658c.19-.189.517-.288.906-.22A6.75 6.75 0 1 0 15.75 1.5Zm0 3a.75.75 0 0 0 0 1.5A2.25 2.25 0 0 1 18 8.25a.75.75 0 0 0 1.5 0 3.75 3.75 0 0 0-3.75-3.75Z" clip-rule="evenodd"/></svg>';
const WALLET_ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" clip-rule="evenodd" fill-rule="evenodd" viewBox="170 30 220 350" class="btn-icon eth-icon"><g fill-rule="nonzero" transform="matrix(.781253 0 0 .781253 180 37.1453)"><path d="m127.961 0-2.795 9.5v275.668l2.795 2.79 127.962-75.638z" fill="#343434"/><path d="m127.962 0-127.962 212.32 127.962 75.639v-133.801z" fill="#8c8c8c"/><path d="m127.961 312.187-1.575 1.92v98.199l1.575 4.601 128.038-180.32z" fill="#3c3c3b"/><path d="m127.962 416.905v-104.72l-127.962-75.6z" fill="#8c8c8c"/><path d="m127.961 287.958 127.96-75.637-127.96-58.162z" fill="#141414"/><path d="m.001 212.321 127.96 75.637v-133.799z" fill="#393939"/></g></svg>';

function readSessionStorage(key) {
  try { return window.sessionStorage.getItem(key) || ''; } catch (_) { return ''; }
}
function writeSessionStorage(key, val) {
  try {
    if (val) window.sessionStorage.setItem(key, val);
    else window.sessionStorage.removeItem(key);
  } catch (_) {}
}

let ENTRY_DEVICE_ID = (function initEntryDeviceId() {
  if (INITIAL_DEVICE_ID) {
    writeSessionStorage(SS_ENTRY_DEVICE_KEY, INITIAL_DEVICE_ID);
    return INITIAL_DEVICE_ID;
  }
  return readSessionStorage(SS_ENTRY_DEVICE_KEY);
})();

const ALLOWED_RETURN_ORIGINS = (function parseReturnOrigins() {
  try {
    const raw = document.body.dataset.returnOrigins;
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string' && x.length > 0) : [];
  } catch (_) {
    return [];
  }
})();

const CAPTURED_RETURN_ORIGIN = (function initReturnOrigin() {
  try {
    if (document.referrer) {
      const refOrigin = new URL(document.referrer).origin;
      if (ALLOWED_RETURN_ORIGINS.indexOf(refOrigin) !== -1) {
        writeSessionStorage(SS_RETURN_ORIGIN_KEY, refOrigin);
        return refOrigin;
      }
    }
  } catch (_) {}
  const stored = readSessionStorage(SS_RETURN_ORIGIN_KEY);
  if (stored && ALLOWED_RETURN_ORIGINS.indexOf(stored) !== -1) return stored;
  if (ALLOWED_RETURN_ORIGINS.length === 1) return ALLOWED_RETURN_ORIGINS[0];
  return '';
})();

function clearSessionNavState() {
  ENTRY_DEVICE_ID = '';
  writeSessionStorage(SS_ENTRY_DEVICE_KEY, '');
}

function hasLiveOpener() {
  try { return !!(window.opener && !window.opener.closed); } catch (_) { return false; }
}

function setAccountPhase(phase) {
  document.body.dataset.uiPhase = phase;
}

function setAccountView(view) {
  document.body.dataset.uiView = view;
}

function canonicalActionName(action) {
  switch (action || '') {
    case 'org.matrix.sessions_list': return 'org.matrix.devices_list';
    case 'org.matrix.session_view': return 'org.matrix.device_view';
    case 'org.matrix.session_end': return 'org.matrix.device_delete';
    case 'org.matrix.account_erase': return 'io.inblock.account_erase';
    case 'org.matrix.account_reactivate': return 'io.inblock.account_reactivate';
    default: return action || '';
  }
}

function actionMeta(action) {
  switch (canonicalActionName(action)) {
    case 'org.matrix.cross_signing_reset':
      return {
        title: 'Reset encryption keys',
        subtitle: 'Authenticate to confirm resetting your cross-signing keys. This allows your client to set up new encryption keys.',
        view: 'cross_signing_reset'
      };
    case 'org.matrix.profile':
      return { title: 'Your account', subtitle: 'Authenticate to view your account.', view: 'profile' };
    case 'org.matrix.devices_list':
      return { title: 'Your sessions', subtitle: 'Authenticate to view and manage your signed-in devices.', view: 'devices_list' };
    case 'org.matrix.device_view':
      return { title: 'Session details', subtitle: 'Authenticate to view this device.', view: 'device_view' };
    case 'org.matrix.device_delete':
      return { title: 'Sign out device', subtitle: 'Authenticate to sign this device out.', view: 'device_delete' };
    case 'org.matrix.account_deactivate':
      return { title: 'Deactivate account', subtitle: 'Confirm to deactivate your account.', view: 'account_deactivate' };
    case 'io.inblock.account_erase':
      return { title: 'Erase account', subtitle: 'Confirm to irreversibly erase your account and all of its data.', view: 'account_erase' };
    case 'io.inblock.account_reactivate':
      return { title: 'Reactivate account', subtitle: 'Authenticate to reactivate your previously deactivated account.', view: 'reactivate' };
    case '':
      return { title: 'Account', subtitle: 'Manage your account settings.', view: 'menu' };
    default:
      return { title: 'Account action', subtitle: 'Authenticate to continue.', view: 'unknown' };
  }
}

function updateDocumentTitle(action) {
  const meta = actionMeta(action);
  let host = '';
  try { host = new URL(BASE, window.location.href).host; } catch (_) {}
  document.title = host ? meta.title + ' · ' + host : meta.title;
}

function focusHeading(id) {
  const el = $(id);
  if (!el) return;
  try { el.focus({ preventScroll: true }); } catch (_) { try { el.focus(); } catch (__) {} }
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function actionUrl(action, deviceId) {
  if (!action) return BASE + '/account';
  let u = BASE + '/account?action=' + encodeURIComponent(action);
  if (deviceId) u += '&device_id=' + encodeURIComponent(deviceId);
  return u;
}

function historyUrl(action, deviceId) {
  const full = actionUrl(action, deviceId);
  try {
    const u = new URL(full, window.location.href);
    if (u.origin === window.location.origin) return u.pathname + u.search;
  } catch (_) {}
  return full;
}

function parseUrlAction() {
  try {
    const p = new URLSearchParams(window.location.search);
    return {
      action: p.get('action') || '',
      deviceId: p.get('device_id') || ''
    };
  } catch (_) {
    return { action: INITIAL_ACTION, deviceId: INITIAL_DEVICE_ID };
  }
}

function pushViewHistory(action, deviceId) {
  const st = history.state;
  const normDev = deviceId || null;
  if (st && st.action === action && (st.deviceId || null) === normDev) return;
  try {
    history.pushState(
      { action: action, deviceId: normDev, entryDeviceId: ENTRY_DEVICE_ID || null },
      '',
      historyUrl(action, deviceId)
    );
  } catch (_) {}
}

function replaceViewHistory(action, deviceId) {
  try {
    history.replaceState(
      { action: action, deviceId: deviceId || null, entryDeviceId: ENTRY_DEVICE_ID || null },
      '',
      historyUrl(action, deviceId)
    );
  } catch (_) {}
}

// -- Return path resolution (Grok D4) ----------------------------------------

function resolveReturnTarget() {
  if (hasLiveOpener()) {
    return { kind: 'opener' };
  }
  if (CAPTURED_RETURN_ORIGIN) {
    try {
      const host = new URL(CAPTURED_RETURN_ORIGIN).hostname;
      return { kind: 'origin', origin: CAPTURED_RETURN_ORIGIN, hostname: host };
    } catch (_) {}
  }
  return { kind: 'standalone' };
}

function renderReturnButtons(opts) {
  opts = opts || {};
  const target = resolveReturnTarget();
  const parts = [];
  if (target.kind === 'opener') {
    const label = opts.openerLabel || 'Return to app';
    parts.push('<button type="button" class="btn btn-secondary" id="btn-return-app">' + esc(label) + '</button>');
    parts.push('<p class="return-hint hidden" id="opener-close-hint">You can close this window to return to your app.</p>');
  } else if (target.kind === 'origin') {
    parts.push('<a class="btn btn-secondary" id="btn-return-origin" href="' + esc(target.origin) + '">Return to ' + esc(target.hostname) + '</a>');
  }
  if (opts.includeOverview !== false && target.kind === 'standalone') {
    if (AUTHED) {
      parts.push('<button type="button" class="btn btn-secondary" data-act="">Account overview</button>');
    } else {
      parts.push('<a class="btn btn-secondary" href="' + esc(BASE + '/account') + '">Account overview</a>');
    }
    if (opts.showStandaloneHint !== false) {
      parts.push('<p class="return-hint">You can close this tab to return to your app.</p>');
    }
  }
  return parts.join('');
}

// -- Breadcrumbs & Auth Gate Rendering ---------------------------------------

function breadcrumbHtml(items) {
  const parts = items.map((item, idx) => {
    const isLast = idx === items.length - 1;
    if (isLast) return '<span class="crumb-current" aria-current="page">' + esc(item.label) + '</span>';
    return '<button type="button" class="crumb-link" data-act="' + esc(item.action) + '"' +
      (item.deviceId ? ' data-dev="' + esc(item.deviceId) + '"' : '') + '>' + esc(item.label) + '</button>';
  });
  return '<nav id="acct-nav" class="acct-nav" aria-label="Breadcrumb">' +
    parts.join('<span class="crumb-sep" aria-hidden="true">/</span>') +
    '</nav>';
}

function menuHtml() {
  const items = [
    ['org.matrix.' + 'profile', 'btn btn-secondary', 'Your account'],
    ['org.matrix.' + 'devices_list', 'btn btn-secondary', 'Your sessions'],
    ['org.matrix.' + 'account_deactivate', 'btn btn-danger', 'Deactivate account'],
    ['io.inblock.' + 'account_erase', 'btn btn-danger', 'Erase account'],
    ['io.inblock.' + 'account_reactivate', 'btn btn-secondary', 'Reactivate account']
  ];
  return '<div class="menu-list">' + items.map((it) =>
    '<a class="' + it[1] + '" href="' + esc(actionUrl(it[0])) + '">' + esc(it[2]) + '</a>'
  ).join('') + '</div>';
}

function authButtonsHtml(disabled) {
  const dis = disabled ? ' disabled' : '';
  const legacyHtml = TWO_RP
    ? '<div id="passkey-legacy-wrap" class="passkey-legacy-wrap">' +
        '<button type="button" class="btn-link" data-acct-legacy="1"' + dis + '>Use a passkey linked to a wallet</button>' +
      '</div>'
    : '';
  return '<button class="btn btn-primary" id="btn-passkey" data-acct-auth="passkey"' + dis + '>' + PASSKEY_ICON_SVG + '<span>Sign with passkey</span></button>' +
    '<div id="passkey-second-step" class="passkey-second-step hidden">' +
      '<p class="passkey-second-hint">Tap Continue to confirm your passkey.</p>' +
      '<button type="button" class="btn btn-primary" id="btn-passkey-continue"' + dis + '><span>Continue</span></button>' +
    '</div>' +
    '<p id="passkey-scope" class="passkey-scope hidden"></p>' +
    legacyHtml +
    '<div class="divider"><div class="divider-line"></div><span class="divider-text">or</span><div class="divider-line"></div></div>' +
    '<button class="btn btn-secondary" id="btn-wallet" data-acct-auth="wallet"' + dis + '>' + WALLET_ICON_SVG + '<span>Sign with wallet</span></button>';
}

function renderAuthGate(action, deviceId, statusMessage, phaseOverride) {
  ACTION_SEQ += 1;
  clearAutoCloseTimer();
  CURRENT_ACTION = action || '';
  CURRENT_DEVICE_ID = deviceId || '';
  updateDocumentTitle(CURRENT_ACTION);
  const meta = actionMeta(CURRENT_ACTION);
  const canon = canonicalActionName(CURRENT_ACTION);

  $('result-section').classList.add('hidden');
  $('terminal-section').classList.add('hidden');
  $('auth-section').classList.remove('hidden');

  $('auth-title').textContent = meta.title;
  $('auth-subtitle').textContent = meta.subtitle;

  const controls = $('auth-controls');
  if (controls) {
    if (!CURRENT_ACTION) {
      controls.innerHTML = menuHtml();
    } else if (!AUTHED) {
      if (canon === 'org.matrix.account_deactivate') {
        const cbId = 'confirm-' + 'deactivate';
        controls.innerHTML =
          '<div class="warning-box">This deactivates your Matrix account and signs you out of every session. Your account stays deactivated until you reactivate it from this page. To delete your data permanently, use Erase instead.</div>' +
          '<label class="confirm-label"><input type="checkbox" id="' + cbId + '"><span>I understand my account will be deactivated until I reactivate it</span></label>' +
          authButtonsHtml(true);
      } else if (canon === 'io.inblock.account_erase') {
        const cbId = 'confirm-' + 'erase';
        controls.innerHTML =
          '<div class="warning-box">This is irreversible. Erasing your account permanently deletes your profile, media, and room memberships, and signs you out of every session. This cannot be undone.</div>' +
          '<label class="confirm-label"><input type="checkbox" id="' + cbId + '"><span>I understand my account and all its data will be permanently erased</span></label>' +
          authButtonsHtml(true);
      } else {
        controls.innerHTML = authButtonsHtml(false);
      }
    } else {
      if (canon === 'org.matrix.account_deactivate') {
        const cbId = 'confirm-' + 'deactivate';
        controls.innerHTML =
          '<div class="warning-box">This deactivates your Matrix account and signs you out of every session. Your account stays deactivated until you reactivate it from this page. To delete your data permanently, use Erase instead.</div>' +
          '<label class="confirm-label"><input type="checkbox" id="' + cbId + '"><span>I understand my account will be deactivated until I reactivate it</span></label>' +
          '<button class="btn btn-danger" id="btn-confirm" data-acct-auth="confirm" disabled><span>Deactivate my account</span></button>';
      } else if (canon === 'io.inblock.account_erase') {
        const cbId = 'confirm-' + 'erase';
        controls.innerHTML =
          '<div class="warning-box">This is irreversible. Erasing your account permanently deletes your profile, media, and room memberships, and signs you out of every session. This cannot be undone.</div>' +
          '<label class="confirm-label"><input type="checkbox" id="' + cbId + '"><span>I understand my account and all its data will be permanently erased</span></label>' +
          '<button class="btn btn-danger" id="btn-confirm" data-acct-auth="confirm" disabled><span>Erase my account</span></button>';
      } else if (canon === 'org.matrix.device_delete') {
        controls.innerHTML =
          '<button class="btn btn-danger" id="btn-confirm" data-acct-auth="confirm"><span>Sign out this device</span></button>';
      } else if (canon === 'org.matrix.cross_signing_reset') {
        controls.innerHTML =
          '<button class="btn btn-primary" id="btn-confirm" data-acct-auth="confirm"><span>Reset encryption keys</span></button>';
      } else if (canon === 'io.inblock.account_reactivate') {
        controls.innerHTML =
          '<button class="btn btn-primary" id="btn-confirm" data-acct-auth="confirm"><span>Reactivate account</span></button>';
      } else {
        controls.innerHTML = '<p class="subtitle" id="auto-hint">Loading…</p>';
      }
    }
    const legBtn = controls.querySelector('[data-acct-legacy]');
    if (legBtn) legBtn.id = 'btn-passkey-' + 'legacy';
  }

  const overviewWrap = $('auth-overview-wrap');
  if (overviewWrap) {
    const hideOverview = !CURRENT_ACTION || AUTHED ||
      (canon === 'org.matrix.cross_signing_reset' && hasLiveOpener());
    overviewWrap.classList.toggle('hidden', hideOverview);
  }

  wireDangerGate();
  syncSignOut();

  if (phaseOverride) {
    setAccountPhase(phaseOverride);
    setAccountView('reauth_gate');
  } else if (AUTHED) {
    setAccountPhase('session_active');
    setAccountView(meta.view);
  } else {
    setAccountPhase(CURRENT_ACTION ? 'reauth_gate' : 'menu');
    setAccountView(meta.view);
  }

  if (statusMessage) showStatus(statusMessage);
  else hideStatus();

  focusHeading('auth-title');
}

// -- Navigation State Machine ------------------------------------------------

async function navigateView(action, deviceId, opts) {
  clearAutoCloseTimer();
  opts = opts || {};
  const historyMode = opts.historyMode || 'push';
  const nextAction = action || '';
  const nextDeviceId = deviceId || '';

  CURRENT_ACTION = nextAction;
  CURRENT_DEVICE_ID = nextDeviceId;
  updateDocumentTitle(CURRENT_ACTION);

  if (historyMode === 'push') pushViewHistory(CURRENT_ACTION, CURRENT_DEVICE_ID);
  else if (historyMode === 'replace') replaceViewHistory(CURRENT_ACTION, CURRENT_DEVICE_ID);

  if (!AUTHED || !CURRENT_ACTION) {
    renderAuthGate(CURRENT_ACTION, CURRENT_DEVICE_ID);
    return;
  }

  const canon = canonicalActionName(CURRENT_ACTION);
  if (
    canon === 'org.matrix.account_deactivate' ||
    canon === 'io.inblock.account_erase' ||
    canon === 'org.matrix.device_delete'
  ) {
    renderAuthGate(CURRENT_ACTION, CURRENT_DEVICE_ID);
    return;
  }

  const READ_ONLY_VIEWS = [
    'org.matrix.profile',
    'org.matrix.devices_list',
    'org.matrix.device_view'
  ];
  if (opts.fromPop && READ_ONLY_VIEWS.indexOf(canon) === -1) {
    renderAuthGate(CURRENT_ACTION, CURRENT_DEVICE_ID);
    return;
  }

  if (
    (canon === 'org.matrix.device_view') &&
    CURRENT_DEVICE_ID &&
    DELETED_DEVICE_IDS.has(CURRENT_DEVICE_ID)
  ) {
    await navigateView('org.matrix.devices_list', null, { historyMode: 'replace' });
    return;
  }

  if (opts.fromPop) {
    await accountAction(CURRENT_ACTION, CURRENT_DEVICE_ID, { fromPop: true });
  } else {
    await accountAction(CURRENT_ACTION, CURRENT_DEVICE_ID);
  }
}

window.addEventListener('popstate', (ev) => {
  const st = ev.state || parseUrlAction();
  if (st && st.entryDeviceId) {
    ENTRY_DEVICE_ID = st.entryDeviceId;
    writeSessionStorage(SS_ENTRY_DEVICE_KEY, ENTRY_DEVICE_ID);
  }
  const act = (st && st.action) || '';
  const dev = (st && st.deviceId) || '';
  const canon = canonicalActionName(act);
  if ((canon === 'org.matrix.device_view' || canon === 'org.matrix.device_delete') && dev && DELETED_DEVICE_IDS.has(dev)) {
    navigateView('org.matrix.devices_list', null, { historyMode: 'replace' });
    return;
  }
  navigateView(act, dev, { historyMode: 'none', fromPop: true });
});

// -- Session-backed action (no fresh signature) ------------------------------

function renderAutoRunRecovery(action, deviceId) {
  const controls = $('auth-controls');
  if (controls && $('auto-hint')) {
    controls.innerHTML =
      '<button type="button" class="btn btn-primary" data-act="org.matrix.devices_list">Your sessions</button>' +
      '<button type="button" class="btn btn-secondary" id="btn-auto-retry">Try again</button>';
    const retryBtn = $('btn-auto-retry');
    if (retryBtn) {
      retryBtn.onclick = () => {
        const c = $('auth-controls');
        if (c) c.innerHTML = '<p class="subtitle" id="auto-hint">Loading…</p>';
        accountAction(action, deviceId, { isAutoRun: true });
      };
    }
  }
  const overviewWrap = $('auth-overview-wrap');
  if (overviewWrap) overviewWrap.classList.remove('hidden');
}

async function accountAction(action, deviceId, opts) {
  opts = opts || {};
  const seq = ++ACTION_SEQ;
  hideStatus();
  try {
    const r = await fetch(BASE + '/account/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: action, device_id: deviceId || null, csrf: CSRF })
    });
    if (seq !== ACTION_SEQ) return false;
    if (r.ok) {
      const data = await r.json();
      if (seq !== ACTION_SEQ) return false;
      if (data.csrf) CSRF = data.csrf;
      renderOutcome(data);
      return true;
    }
    if (r.status === 401) {
      // Session expired/invalid: clear auth and render the re-auth gate in place
      // for the current view/device (no full-page reload).
      AUTHED = false;
      CSRF = '';
      syncSignOut();
      renderAuthGate(
        CURRENT_ACTION || action,
        CURRENT_DEVICE_ID || deviceId || '',
        'Your session expired — please authenticate again.',
        'session_expired_401'
      );
      return false;
    }
    const errText = await r.text();
    if (seq !== ACTION_SEQ) return false;
    if (
      opts.fromPop &&
      canonicalActionName(action) === 'org.matrix.device_view' &&
      errText.indexOf('not among your active sessions') !== -1
    ) {
      await navigateView('org.matrix.devices_list', null, { historyMode: 'replace' });
      return false;
    }
    showStatus(errText || 'Action failed.');
    if (opts.isAutoRun || $('auto-hint')) {
      renderAutoRunRecovery(action, deviceId);
    }
    return false;
  } catch (e) {
    if (seq !== ACTION_SEQ) return false;
    showStatus('Error: ' + (e.message || e));
    if (opts.isAutoRun || $('auto-hint')) {
      renderAutoRunRecovery(action, deviceId);
    }
    return false;
  }
}

// Single-click confirm button (authenticated device_delete / deactivate / erase).
function confirmAction() {
  setBusy('btn-confirm', true, 'Working...');
  accountAction(CURRENT_ACTION, CURRENT_DEVICE_ID).finally(() => setBusy('btn-confirm', false));
}

async function authWallet() {
  hideStatus();
  hideSecondAssertion();
  const cb = $('confirm-deactivate') || $('confirm-erase');
  if (cb && !cb.checked) return;
  const seq = ++ACTION_SEQ;
  setBusy('btn-wallet', true, 'Requesting signature...');
  try {
    if (!window.ethereum) { showStatus('No wallet detected. Install MetaMask or another EIP-1193 wallet.'); return; }
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    if (seq !== ACTION_SEQ) return;
    const address = accounts[0];
    const did = 'did:pkh:eip155:1:' + address;
    const domain = new URL(BASE).hostname;
    const nr = await fetch(BASE + '/account/nonce?action=' + encodeURIComponent(CURRENT_ACTION));
    if (seq !== ACTION_SEQ) return;
    if (!nr.ok) { const t = await nr.text(); if (seq === ACTION_SEQ) showStatus(t || 'Could not start the action.'); return; }
    const np = await nr.json();
    if (seq !== ACTION_SEQ) return;
    const issuedAt = new Date().toISOString();
    let message = domain + ' wants you to sign in with your Ethereum account:\n' +
      address + '\n\nConfirm account action.\n\nURI: ' + BASE + '\nVersion: 1\nChain ID: 1\n' +
      'Nonce: ' + np.nonce + '\nIssued At: ' + issuedAt + '\nExpiration Time: ' + np.expiration_time;
    if (np.resources && np.resources.length) {
      message += '\nResources:';
      for (const r of np.resources) message += '\n- ' + r;
    }
    const signature = await window.ethereum.request({ method: 'personal_sign', params: [message, address] });
    if (seq !== ACTION_SEQ) return;
    const r = await fetch(BASE + '/account/wallet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: CURRENT_ACTION,
        did: did,
        message: message,
        signature: signature,
        device_id: CURRENT_DEVICE_ID || null
      })
    });
    if (r.ok) {
      const data = await r.json();
      AUTHED = true; syncSignOut(); if (data.csrf) CSRF = data.csrf;
      if (seq !== ACTION_SEQ) return;
      renderOutcome(data);
    } else {
      if (seq !== ACTION_SEQ) return;
      const t = await r.text();
      if (seq !== ACTION_SEQ) return;
      showStatus(t || 'Action failed.');
    }
  } catch (e) {
    if (seq === ACTION_SEQ) showStatus('Wallet error: ' + (e.message || e));
  } finally {
    if (seq === ACTION_SEQ) setBusy('btn-wallet', false);
  }
}

function hideSecondAssertion() {
  const wrap = $('passkey-second-step');
  if (wrap) wrap.classList.add('hidden');
  const btn = $('btn-passkey-continue');
  if (btn) btn.onclick = null;
}

function decodeRequestOptions(raw) {
  const pk = Object.assign({}, raw.publicKey);
  pk.challenge = base64ToBuffer(pk.challenge);
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: base64ToBuffer(c.id) }));
  }
  return { publicKey: pk };
}

async function postPasskeyFinish(sessionId, credential) {
  return fetch(BASE + '/account/passkey/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action: CURRENT_ACTION,
      device_id: CURRENT_DEVICE_ID || null,
      session_id: sessionId,
      id: credential.id,
      rawId: bufferToBase64(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: bufferToBase64(credential.response.authenticatorData),
        clientDataJSON: bufferToBase64(credential.response.clientDataJSON),
        signature: bufferToBase64(credential.response.signature),
        userHandle: credential.response.userHandle ? bufferToBase64(credential.response.userHandle) : null
      }
    })
  });
}

async function handlePasskeyFinishResponse(finishR, options, sessionId, useLegacy, seq) {
  if (finishR.ok) {
    const data = await finishR.json();
    if (data && data.need_second_assertion === true && data.options) {
      if (seq !== ACTION_SEQ) return;
      const wrap = $('passkey-second-step');
      const btn = $('btn-passkey-continue');
      if (wrap && btn) {
        const cb = $('confirm-deactivate') || $('confirm-erase');
        btn.disabled = !!(cb && !cb.checked);
        btn.onclick = () => continuePasskeySecondAssertion(sessionId, data.options, useLegacy);
        wrap.classList.remove('hidden');
      }
      return;
    }
    AUTHED = true; syncSignOut(); if (data.csrf) CSRF = data.csrf;
    if (seq !== ACTION_SEQ) return;
    hideSecondAssertion();
    renderOutcome(data);
    return;
  }
  if (seq !== ACTION_SEQ) return;
  hideSecondAssertion();
  const errBody = await finishR.clone().json().catch(() => null);
  if (seq !== ACTION_SEQ) return;
  if (errBody && errBody.error === 'unknown_credential') {
    // Only on the legacy RP (the host of this page); never signal the unified RP.
    try {
      if (
        window.PublicKeyCredential &&
        typeof PublicKeyCredential.signalUnknownCredential === 'function' &&
        options.publicKey.rpId &&
        options.publicKey.rpId === window.location.hostname
      ) {
        await PublicKeyCredential.signalUnknownCredential({
          rpId: options.publicKey.rpId,
          credentialId: errBody.credential_id
        });
      }
    } catch (e) { /* best-effort prune; ignore */ }
    if (seq !== ACTION_SEQ) return;
    showStatus(errBody.message || 'This passkey is no longer valid. Remove it from your device settings or use another sign-in method.');
  } else {
    const t = await finishR.text();
    if (seq !== ACTION_SEQ) return;
    showStatus(t || 'Passkey authentication failed.');
  }
}

function handlePasskeyCatch(e) {
  if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) {
    const scopeVis = $('passkey-scope') && !$('passkey-scope').classList.contains('hidden');
    showStatus(
      scopeVis
        ? 'No passkey was used. Try "Use a different passkey" above, or sign with your wallet.'
        : 'No passkey was used. Try again or sign with your wallet.'
    );
  } else {
    showStatus('Passkey error: ' + (e.message || e));
  }
}

async function continuePasskeySecondAssertion(sessionId, rawSecondOptions, useLegacy) {
  hideStatus();
  const cb = $('confirm-deactivate') || $('confirm-erase');
  if (cb && !cb.checked) return;
  const seq = ++ACTION_SEQ;
  setBusy('btn-passkey-continue', true, 'Authenticating...');
  try {
    const options = decodeRequestOptions(rawSecondOptions);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    if (seq !== ACTION_SEQ) return;
    const finishR = await postPasskeyFinish(sessionId, credential);
    await handlePasskeyFinishResponse(finishR, options, sessionId, useLegacy, seq);
  } catch (e) {
    if (seq === ACTION_SEQ) handlePasskeyCatch(e);
  } finally {
    if (seq === ACTION_SEQ) setBusy('btn-passkey-continue', false);
  }
}

async function authPasskey(forceAll, useLegacy) {
  hideStatus();
  hideSecondAssertion();
  const cb = $('confirm-deactivate') || $('confirm-erase');
  if (cb && !cb.checked) return;
  const seq = ++ACTION_SEQ;
  const legacy = !!(useLegacy && TWO_RP);
  const busyId = legacy ? 'btn-passkey-legacy' : 'btn-passkey';
  setBusy(busyId, true, 'Authenticating...');
  try {
    const startR = await fetch(BASE + '/account/passkey/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: CURRENT_ACTION,
        device_id: CURRENT_DEVICE_ID || null,
        all: !!forceAll,
        legacy: legacy
      })
    });
    if (seq !== ACTION_SEQ) return;
    if (!startR.ok) { showStatus('Failed to start passkey authentication.'); return; }
    const startData = await startR.json();
    if (seq !== ACTION_SEQ) return;
    renderPasskeyScope(forceAll ? null : startData.detected_mxid, legacy);
    const sessionId = startData.session_id;
    const options = decodeRequestOptions(startData);
    const credential = await navigator.credentials.get({ publicKey: options.publicKey });
    if (seq !== ACTION_SEQ) return;
    const finishR = await postPasskeyFinish(sessionId, credential);
    await handlePasskeyFinishResponse(finishR, options, sessionId, legacy, seq);
  } catch (e) {
    if (seq === ACTION_SEQ) handlePasskeyCatch(e);
  } finally {
    if (seq === ACTION_SEQ) setBusy(busyId, false);
  }
}

function renderPasskeyScope(mxid, useLegacy) {
  const el = $('passkey-scope');
  if (!el) return;
  el.textContent = '';
  if (!mxid) { el.classList.add('hidden'); return; }
  el.appendChild(document.createTextNode('Showing passkeys for ' + mxid + '. '));
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn-link';
  btn.id = 'passkey-escape';
  btn.textContent = 'Use a different passkey';
  btn.onclick = () => authPasskey(true, !!useLegacy);
  el.appendChild(btn);
  el.classList.remove('hidden');
}

// -- Outcome rendering (MSC4191) ---------------------------------------------

function formatRelativeTime(ts) {
  const diffSec = Math.floor((Date.now() - ts) / 1000);
  if (diffSec < 60) return 'Just now';
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return mins + (mins === 1 ? ' minute ago' : ' minutes ago');
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + (hrs === 1 ? ' hour ago' : ' hours ago');
  const days = Math.floor(hrs / 24);
  if (days < 30) return days + (days === 1 ? ' day ago' : ' days ago');
  const months = Math.floor(days / 30);
  if (months < 12) return months + (months === 1 ? ' month ago' : ' months ago');
  const years = Math.floor(months / 12);
  return years + (years === 1 ? ' year ago' : ' years ago');
}

function formatLastSeenHtml(ts, includeExact) {
  if (ts == null) return '<span class="last-seen">Never active</span>';
  try {
    const d = new Date(Number(ts));
    if (Number.isNaN(d.getTime())) return esc(String(ts));
    const rel = formatRelativeTime(d.getTime());
    const exact = d.toLocaleString();
    const text = includeExact ? rel + ' (' + exact + ')' : rel;
    return '<time datetime="' + esc(d.toISOString()) + '" title="' + esc(exact) + '">' + esc(text) + '</time>';
  } catch (_) {
    return esc(String(ts));
  }
}

function infoRow(label, valueHtml) {
  return '<div class="info-row"><dt class="info-label">' + esc(label) +
    '</dt><dd class="info-value">' + valueHtml + '</dd></div>';
}

function sortDevices(devices) {
  return devices.slice().sort((a, b) => {
    const aSel = ENTRY_DEVICE_ID && a.device_id === ENTRY_DEVICE_ID ? 1 : 0;
    const bSel = ENTRY_DEVICE_ID && b.device_id === ENTRY_DEVICE_ID ? 1 : 0;
    if (aSel !== bSel) return bSel - aSel;
    const aTs = a.last_seen_ts;
    const bTs = b.last_seen_ts;
    if (aTs == null && bTs == null) return 0;
    if (aTs == null) return 1;
    if (bTs == null) return -1;
    return bTs - aTs;
  });
}

function renderOutcome(data) {
  switch (data && data.kind) {
    case 'completed':
      if (notifyOpenerResetApproved()) {
        setAccountPhase('reset_opener_notified');
        setAccountView('cross_signing_reset');
        showTerminal(
          'Reset approved',
          'Your app is finishing the reset of your encryption keys. You can close this page.',
          true
        );
        $('terminal-actions').innerHTML =
          '<button type="button" class="btn btn-secondary" id="btn-close-window">Close window</button>';
      } else {
        setAccountPhase('reset_manual_retry');
        setAccountView('cross_signing_reset');
        showTerminal(
          'Reset approved',
          'Return to your app to finish resetting your encryption keys. In Element, select Retry.',
          false
        );
        $('terminal-actions').innerHTML = renderReturnButtons({ includeOverview: true });
      }
      break;
    case 'reset_unconfirmed':
      setAccountPhase('reset_unconfirmed');
      setAccountView('reset_unconfirmed');
      showTerminal(
        'Encryption reset not confirmed',
        data.guidance || 'We could not confirm your encryption identity reset took effect. Please try again or contact support.',
        false,
        true
      );
      $('terminal-actions').innerHTML =
        '<button type="button" class="btn btn-primary" id="btn-retry-reset">Try again</button>' +
        renderReturnButtons({ includeOverview: true });
      break;
    case 'deleted': {
      const deletedId = data.device_id || CURRENT_DEVICE_ID || '';
      if (deletedId) DELETED_DEVICE_IDS.add(deletedId);
      const deletedName = deletedId ? KNOWN_DEVICE_NAMES[deletedId] : '';
      if (deletedId && deletedId === ENTRY_DEVICE_ID) {
        clearSessionNavState();
      }
      CURRENT_ACTION = 'org.matrix.devices_list';
      CURRENT_DEVICE_ID = '';
      replaceViewHistory('org.matrix.devices_list', null);
      const deletedLabel = deletedName && deletedId
        ? deletedName + ' (' + deletedId + ')'
        : (deletedId || 'the selected session');
      setAccountPhase('session_active');
      setAccountView('device_deleted');
      showTerminal(
        'Session signed out',
        'Session ' + deletedLabel + ' has been signed out and can no longer access your account.',
        false
      );
      $('terminal-actions').innerHTML =
        '<button type="button" class="btn btn-primary" data-act="org.matrix.devices_list">Back to your sessions</button>' +
        renderReturnButtons({ includeOverview: false });
      break;
    }
    case 'deactivated':
      AUTHED = false;
      CSRF = '';
      syncSignOut();
      clearSessionNavState();
      setAccountPhase('deactivated');
      setAccountView('deactivated');
      showTerminal(
        'Account deactivated',
        'Your account has been deactivated and you have been signed out everywhere.',
        false
      );
      $('terminal-actions').innerHTML =
        '<a class="btn btn-primary" href="' + esc(BASE + '/account?action=io.inblock.account_reactivate') + '">Reactivate account</a>' +
        renderReturnButtons({ includeOverview: true });
      break;
    case 'erased':
      AUTHED = false;
      CSRF = '';
      syncSignOut();
      clearSessionNavState();
      setAccountPhase('erased');
      setAccountView('erased');
      showTerminal(
        'Account erased',
        'Your account and all of its data have been permanently erased. This cannot be undone.',
        false
      );
      $('terminal-actions').innerHTML = renderReturnButtons({ includeOverview: true });
      break;
    case 'reactivated':
      setAccountPhase('session_active');
      setAccountView('reactivated');
      showTerminal(
        'Account reactivated',
        'Your account is active again. You can sign in as usual.',
        false
      );
      $('terminal-actions').innerHTML =
        '<button type="button" class="btn btn-primary" data-act="org.matrix.devices_list">Your sessions</button>' +
        '<button type="button" class="btn btn-secondary" data-act="org.matrix.profile">Your account</button>' +
        renderReturnButtons({ includeOverview: true });
      break;
    case 'profile':
      setAccountPhase('session_active');
      setAccountView('profile');
      showResult(
        breadcrumbHtml([{ label: 'Account', action: '' }, { label: 'Your account' }]) +
        '<div class="success-badge">' + CHECK_SVG + '</div>' +
        '<h1 class="title" id="result-title" tabindex="-1">Your account</h1>' +
        '<dl class="info-list">' +
          infoRow('Matrix ID', esc(data.user_id)) +
          infoRow('DID', '<code class="mono-id">' + esc(data.did) + '</code>') +
        '</dl>'
      );
      break;
    case 'devices':
      setAccountPhase('session_active');
      setAccountView('devices_list');
      renderDevices(data.devices || []);
      break;
    case 'device':
      setAccountPhase('session_active');
      setAccountView('device_view');
      renderDevice(data.device);
      break;
    default:
      setAccountPhase('session_active');
      setAccountView('done');
      showTerminal('Done', 'You can close this page.', true);
      $('terminal-actions').innerHTML = renderReturnButtons({ includeOverview: true });
  }
}

function notifyOpenerResetApproved() {
  if (canonicalActionName(CURRENT_ACTION) !== 'org.matrix.cross_signing_reset') return false;
  try {
    if (!window.opener || window.opener.closed) return false;
    window.opener.postMessage('authDone', '*');
    return true;
  } catch (_) {
    return false;
  }
}

function deviceRow(d) {
  if (d && d.device_id && d.display_name) KNOWN_DEVICE_NAMES[d.device_id] = d.display_name;
  const name = esc(d.display_name || d.device_id);
  const selectedBadge = (ENTRY_DEVICE_ID && d.device_id === ENTRY_DEVICE_ID)
    ? '<span class="badge-selected">Selected session</span>'
    : '';
  const ip = d.last_seen_ip ? ' &middot; ' + esc(d.last_seen_ip) : '';
  return '<div class="device-row" data-device-row="' + esc(d.device_id) + '">' +
    '<div class="device-row-main">' +
      '<div class="device-meta">' +
        '<div class="device-name-row"><span class="device-name">' + name + '</span>' + selectedBadge + '</div>' +
        '<div class="device-sub"><span class="mono-id-sm">' + esc(d.device_id) + '</span> &middot; ' + formatLastSeenHtml(d.last_seen_ts, false) + ip + '</div>' +
      '</div>' +
      '<div class="device-actions">' +
        '<button type="button" class="btn-link" data-act="org.matrix.device_view" data-dev="' + esc(d.device_id) + '">View</button>' +
        '<button type="button" class="btn-link danger btn-row-signout-start">Sign out</button>' +
      '</div>' +
    '</div>' +
    '<div class="row-confirm hidden">' +
      '<span class="row-confirm-text">Sign out this session?</span>' +
      '<div class="row-confirm-actions">' +
        '<button type="button" class="btn-link danger" data-act="org.matrix.device_delete" data-dev="' + esc(d.device_id) + '">Confirm sign out</button>' +
        '<button type="button" class="btn-link btn-row-signout-cancel">Cancel</button>' +
      '</div>' +
    '</div>' +
  '</div>';
}

function renderDevices(devices) {
  const sorted = sortDevices(devices || []);
  const body = sorted.length
    ? '<div class="device-list">' + sorted.map(deviceRow).join('') + '</div>'
    : '<p class="subtitle">No active sessions.</p>';
  showResult(
    breadcrumbHtml([{ label: 'Account', action: '' }, { label: 'Your sessions' }]) +
    '<div class="list-toolbar">' +
      '<h1 class="title" id="result-title" tabindex="-1">Your sessions (' + sorted.length + ')</h1>' +
      '<button type="button" class="btn-link" id="btn-devices-refresh" data-act="org.matrix.devices_list">Refresh</button>' +
    '</div>' +
    body
  );
}

function renderDevice(d) {
  if (!d) { showStatus('Device not found.'); return; }
  if (d.device_id && d.display_name) KNOWN_DEVICE_NAMES[d.device_id] = d.display_name;
  const selectedBadge = (ENTRY_DEVICE_ID && d.device_id === ENTRY_DEVICE_ID)
    ? '<div class="detail-selected-wrap"><span class="badge-selected">Selected session</span></div>'
    : '';
  const sessionLabel = d.display_name ? d.display_name + ' (' + d.device_id + ')' : d.device_id;
  showResult(
    breadcrumbHtml([
      { label: 'Account', action: '' },
      { label: 'Your sessions', action: 'org.matrix.devices_list' },
      { label: 'Session details' }
    ]) +
    '<h1 class="title" id="result-title" tabindex="-1">Session details</h1>' +
    selectedBadge +
    '<dl class="info-list">' +
      infoRow('Name', esc(d.display_name || '(unnamed)')) +
      infoRow(
        'Device ID',
        '<div class="info-value-row">' +
          '<code class="mono-id">' + esc(d.device_id) + '</code>' +
          '<button type="button" class="btn-copy" id="btn-copy-device-id" data-copy="' + esc(d.device_id) + '">Copy</button>' +
        '</div>' +
        '<span id="copy-feedback" class="sr-only" aria-live="polite"></span>'
      ) +
      infoRow('Last seen', formatLastSeenHtml(d.last_seen_ts, true)) +
      (d.last_seen_ip ? infoRow('Last IP', esc(d.last_seen_ip)) : '') +
    '</dl>' +
    '<button type="button" class="btn btn-danger" id="btn-device-signout-start">Sign out this session</button>' +
    '<div id="device-delete-confirm" class="confirm-strip hidden" role="region" aria-label="Confirm session sign out">' +
      '<p class="confirm-strip-text">This signs out <strong>' + esc(sessionLabel) + '</strong> and revokes its access immediately.</p>' +
      '<div class="confirm-strip-actions">' +
        '<button type="button" class="btn btn-danger" id="btn-device-signout-confirm" data-act="org.matrix.device_delete" data-dev="' + esc(d.device_id) + '">Confirm sign out</button>' +
        '<button type="button" class="btn btn-secondary" id="btn-device-signout-cancel">Cancel</button>' +
      '</div>' +
    '</div>' +
    '<button type="button" class="btn btn-secondary" data-act="org.matrix.devices_list">Back to your sessions</button>'
  );
}

function showResult(html) {
  $('auth-section').classList.add('hidden');
  $('terminal-section').classList.add('hidden');
  hideStatus();
  const el = $('result-section');
  el.innerHTML = html;
  el.classList.remove('hidden');
  focusHeading('result-title');
}

function showTerminal(title, subtitle, autoClose, isWarning) {
  clearAutoCloseTimer();
  $('auth-section').classList.add('hidden');
  $('result-section').classList.add('hidden');
  hideStatus();
  const section = $('terminal-section');
  $('terminal-badge').innerHTML = isWarning ? WARN_SVG : CHECK_SVG;
  $('terminal-title').textContent = title;
  $('terminal-subtitle').textContent = subtitle || 'You can close this page.';
  $('terminal-actions').innerHTML = '';
  section.classList.remove('hidden');
  focusHeading('terminal-title');
  if (autoClose) {
    AUTO_CLOSE_TIMER = setTimeout(() => {
      AUTO_CLOSE_TIMER = null;
      try { window.close(); } catch (_) {}
    }, 3000);
  }
}

function showStatus(msg) {
  const el = $('status');
  $('status-text').textContent = msg;
  el.classList.remove('hidden');
}

function hideStatus() { $('status').classList.add('hidden'); }

function setBusy(id, busy, label) {
  const el = $(id);
  if (!el) return;
  el.disabled = !!busy;
  const span = el.querySelector('span');
  if (!span) return;
  if (busy) {
    if (label !== undefined) {
      if (!el.dataset.origLabel) el.dataset.origLabel = span.textContent;
      span.textContent = label;
    }
  } else if (el.dataset.origLabel) {
    span.textContent = el.dataset.origLabel;
    delete el.dataset.origLabel;
  }
}

function base64ToBuffer(b64) {
  const padding = '='.repeat((4 - (b64.length % 4)) % 4);
  const s = (b64 + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(s);
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  return buf.buffer;
}

function bufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  bytes.forEach((b) => s += String.fromCharCode(b));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function wireDangerGate() {
  const cb = $('confirm-deactivate') || $('confirm-erase');
  if (!cb) return;
  const sync = () => {
    ['btn-wallet', 'btn-passkey', 'btn-passkey-legacy', 'btn-passkey-continue', 'btn-confirm'].forEach((id) => {
      const b = $(id);
      if (b) b.disabled = !cb.checked;
    });
  };
  cb.addEventListener('change', sync);
  sync();
}
wireDangerGate();

function syncSignOut() {
  const b = $('btn-sign-out');
  if (b) b.classList.toggle('hidden', !AUTHED);
}

async function signOut() {
  ACTION_SEQ += 1;
  clearAutoCloseTimer();
  hideStatus();
  try {
    const r = await fetch(BASE + '/account/sign_out', { method: 'POST' });
    if (!r.ok) { showStatus('Sign-out failed — please try again.'); return; }
    AUTHED = false;
    CSRF = '';
    syncSignOut();
    clearSessionNavState();
    setAccountPhase('signed_out');
    setAccountView('signed_out');
    showTerminal('Signed out', 'This browser is signed out of account management.', false);
    $('terminal-actions').innerHTML =
      '<button type="button" class="btn btn-primary" id="btn-sign-in-again">Sign in again</button>' +
      renderReturnButtons({ includeOverview: true });
  } catch (_) {
    showStatus('Sign-out failed — please try again.');
  }
}
syncSignOut();

function closeAllRowConfirms() {
  document.querySelectorAll('.device-row').forEach((row) => {
    const c = row.querySelector('.row-confirm');
    const a = row.querySelector('.device-actions');
    if (c) c.classList.add('hidden');
    if (a) a.classList.remove('hidden');
  });
}

document.addEventListener('click', (ev) => {
  const rootLink = ev.target.closest('#acct-root-link');
  if (rootLink) {
    if (AUTHED) {
      ev.preventDefault();
      navigateView('', null, { historyMode: 'push' });
    } else if (document.body.dataset.uiPhase === 'menu') {
      ev.preventDefault();
    }
    return;
  }

  const menuLink = ev.target.closest('.menu-list a[href]');
  if (menuLink && AUTHED) {
    try {
      const u = new URL(menuLink.href, window.location.href);
      const act = u.searchParams.get('action');
      if (act) {
        ev.preventDefault();
        navigateView(act, null, { historyMode: 'push' });
        return;
      }
    } catch (_) {}
  }

  if (ev.target.closest('#btn-return-app') || ev.target.closest('#btn-close-window')) {
    ev.preventDefault();
    try { if (window.opener) window.opener.focus(); } catch (_) {}
    try { window.close(); } catch (_) {}
    const hint = $('opener-close-hint');
    if (hint) hint.classList.remove('hidden');
    return;
  }

  if (ev.target.closest('#btn-retry-reset')) {
    ev.preventDefault();
    if (AUTHED) accountAction('org.matrix.cross_signing_reset', null);
    else renderAuthGate('org.matrix.cross_signing_reset', null);
    return;
  }

  if (ev.target.closest('#btn-sign-in-again')) {
    ev.preventDefault();
    renderAuthGate(CURRENT_ACTION || 'org.matrix.profile', CURRENT_DEVICE_ID);
    return;
  }

  if (ev.target.closest('#btn-device-signout-start')) {
    ev.preventDefault();
    const startBtn = $('btn-device-signout-start');
    const strip = $('device-delete-confirm');
    if (startBtn) startBtn.classList.add('hidden');
    if (strip) strip.classList.remove('hidden');
    const cancelBtn = $('btn-device-signout-cancel');
    if (cancelBtn) cancelBtn.focus();
    return;
  }

  if (ev.target.closest('#btn-device-signout-cancel')) {
    ev.preventDefault();
    const startBtn = $('btn-device-signout-start');
    const strip = $('device-delete-confirm');
    if (strip) strip.classList.add('hidden');
    if (startBtn) {
      startBtn.classList.remove('hidden');
      startBtn.focus();
    }
    return;
  }

  const rowStart = ev.target.closest('.btn-row-signout-start');
  if (rowStart) {
    ev.preventDefault();
    closeAllRowConfirms();
    const row = rowStart.closest('.device-row');
    if (row) {
      const c = row.querySelector('.row-confirm');
      const a = row.querySelector('.device-actions');
      if (a) a.classList.add('hidden');
      if (c) c.classList.remove('hidden');
    }
    return;
  }

  const rowCancel = ev.target.closest('.btn-row-signout-cancel');
  if (rowCancel) {
    ev.preventDefault();
    closeAllRowConfirms();
    return;
  }

  const copyBtn = ev.target.closest('#btn-copy-device-id');
  if (copyBtn) {
    ev.preventDefault();
    const val = copyBtn.getAttribute('data-copy') || '';
    const fb = $('copy-feedback');
    const finishCopy = (ok) => {
      copyBtn.textContent = ok ? 'Copied' : 'Copy failed';
      if (fb) fb.textContent = ok ? 'Device ID copied to clipboard.' : 'Could not copy device ID.';
      setTimeout(() => { copyBtn.textContent = 'Copy'; }, 2000);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(val).then(() => finishCopy(true), () => finishCopy(false));
    } else {
      finishCopy(false);
    }
    return;
  }

  if (ev.target.closest('[data-acct-legacy]')) {
    ev.preventDefault();
    authPasskey(false, true);
    return;
  }

  const acctAuth = ev.target.closest('[data-acct-auth]');
  if (acctAuth) {
    ev.preventDefault();
    const kind = acctAuth.getAttribute('data-acct-auth');
    if (kind === 'passkey') authPasskey();
    else if (kind === 'wallet') authWallet();
    else if (kind === 'confirm') confirmAction();
    return;
  }

  const actBtn = ev.target.closest('[data-act]');
  if (!actBtn) return;
  ev.preventDefault();
  const act = actBtn.getAttribute('data-act') || '';
  const dev = actBtn.getAttribute('data-dev') || null;
  const canon = canonicalActionName(act);
  if (canon === 'org.matrix.device_delete') {
    if (actBtn.disabled) return;
    actBtn.disabled = true;
    const origText = actBtn.textContent;
    actBtn.textContent = 'Signing out...';
    accountAction(act, dev).finally(() => {
      if (actBtn.isConnected) {
        actBtn.disabled = false;
        actBtn.textContent = origText;
      }
    });
    return;
  }
  const mode = actBtn.id === 'btn-devices-refresh' ? 'none' : 'push';
  navigateView(act, dev, { historyMode: mode });
});

// Initial landing state + history synchronization.
(function () {
  replaceViewHistory(CURRENT_ACTION, CURRENT_DEVICE_ID);
  const overviewWrap = $('auth-overview-wrap');
  if (overviewWrap) {
    const hideOverview = !CURRENT_ACTION || AUTHED ||
      (canonicalActionName(CURRENT_ACTION) === 'org.matrix.cross_signing_reset' && hasLiveOpener());
    overviewWrap.classList.toggle('hidden', hideOverview);
  }
  if (!AUTHED || !CURRENT_ACTION) return;
  const AUTO_RUN = [
    'org.matrix.profile',
    'org.matrix.devices_list', 'org.matrix.sessions_list',
    'org.matrix.device_view', 'org.matrix.session_view',
    // The org.matrix. name is the legacy alias, accepted for one upgrade cycle.
    'io.inblock.account_reactivate', 'org.matrix.account_reactivate',
    'org.matrix.cross_signing_reset'
  ];
  if (AUTO_RUN.indexOf(CURRENT_ACTION) !== -1) accountAction(CURRENT_ACTION, CURRENT_DEVICE_ID, { isAutoRun: true });
})();
