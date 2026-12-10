// Exhaustive unit tests for the login UI discriminated-union reducer
// (`js/ui/src/loginReducer.ts`), pinning parity with `spec/tla/AuthIdentity.tla`
// and emitting `##STATE##` coverage markers when `SIWX_EMIT_STATE_MARKERS=1`.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import ts from 'typescript';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '.build', 'loginReducer.mjs');
mkdirSync(dirname(out), { recursive: true });
const transpiled = ts.transpileModule(
	readFileSync(join(here, '..', 'src', 'loginReducer.ts'), 'utf8'),
	{
		compilerOptions: {
			module: ts.ModuleKind.ESNext,
			target: ts.ScriptTarget.ES2020,
			verbatimModuleSyntax: true,
		},
	},
);
writeFileSync(out, transpiled.outputText);

const { initialLoginState, isPasskeyBusy, reduceLoginState } = await import(
	pathToFileURL(out).href
);

function emitState(stateId) {
	if (process.env.SIWX_EMIT_STATE_MARKERS === '1') {
		console.error(
			`##STATE## ${JSON.stringify({ state: stateId, suite: 'js:loginReducer', mode: 'asserted' })}`,
		);
	}
}

test('wallet sign-in -> passkey link -> proceed redirect transitions cleanly', () => {
	let s = initialLoginState();
	assert.equal(s.kind, 'idle');
	emitState('OWNED_AUTH_IDLE');

	s = reduceLoginState(s, { type: 'WALLET_START' });
	assert.equal(s.kind, 'wallet_connecting');
	// Re-entrancy guard: passkey start cannot clobber in-flight wallet connect
	assert.equal(reduceLoginState(s, { type: 'PASSKEY_START' }).kind, 'wallet_connecting');

	s = reduceLoginState(s, { type: 'WALLET_SIGNED' });
	assert.equal(s.kind, 'wallet_signed');
	emitState('OWNED_AUTH_WALLET_SIGNED');

	s = reduceLoginState(s, { type: 'LINK_START' });
	assert.equal(s.kind, 'link_in_progress');
	emitState('OWNED_AUTH_LINK_IN_PROGRESS');

	// Link failure returns cleanly to wallet_signed so the user can still skip/continue
	const failed = reduceLoginState(s, { type: 'LINK_FAILED', error: 'Account deactivated' });
	assert.equal(failed.kind, 'wallet_signed');
	assert.equal(failed.error, 'Account deactivated');

	s = reduceLoginState(s, { type: 'LINK_SUCCEEDED', primaryDid: 'did:pkh:eip155:1:0xabc' });
	assert.equal(s.kind, 'link_done');
	assert.equal(s.primaryDid, 'did:pkh:eip155:1:0xabc');
	emitState('OWNED_AUTH_LINK_DONE');

	s = reduceLoginState(s, { type: 'PROCEED_REDIRECT' });
	assert.equal(s.kind, 'redirecting');
});

test('unified passkey two-step assertion and new-user gate cannot leak stale state', () => {
	let s = initialLoginState();
	s = reduceLoginState(s, { type: 'PASSKEY_START' });
	assert.equal(s.kind, 'passkey_step1');
	assert.equal(isPasskeyBusy(s), true);
	emitState('OWNED_AUTH_PASSKEY_STEP1');

	// Non-chained duplicate click is ignored while busy
	assert.equal(reduceLoginState(s, { type: 'PASSKEY_START' }), s);

	s = reduceLoginState(s, {
		type: 'PASSKEY_OPTIONS_RECEIVED',
		detectedMxid: '@alice:matrix.test',
		linkedPasskeyLogin: true,
	});
	assert.equal(s.detectedMxid, '@alice:matrix.test');
	assert.equal(s.linkedPasskeyLogin, true);

	// PR #48 Safari gesture: parks second assertion explicitly and clears busy
	const secondOpts = { publicKey: { challenge: 'abc' } };
	s = reduceLoginState(s, { type: 'PASSKEY_NEED_SECOND_ASSERTION', options: secondOpts });
	assert.equal(s.kind, 'need_second_assertion');
	assert.equal(isPasskeyBusy(s), false);
	assert.equal(s.secondRequest, secondOpts);
	emitState('OWNED_AUTH_NEED_SECOND_ASSERTION');

	// Continuing second assertion clears secondRequest and re-enters passkey_step1
	s = reduceLoginState(s, { type: 'PASSKEY_CONTINUE_SECOND' });
	assert.equal(s.kind, 'passkey_step1');
	assert.equal('secondRequest' in s, false);

	// First-time identity hits the explicit new-user confirmation gate
	s = reduceLoginState(s, { type: 'PASSKEY_NEW_USER_GATE', mxid: '@new:matrix.test' });
	assert.equal(s.kind, 'new_user_gate');
	assert.equal(s.mxid, '@new:matrix.test');
	emitState('OWNED_AUTH_NEW_USER_GATE');

	// Try another passkey cleanly leaves new_user_gate without stale mxid
	const retry = reduceLoginState(s, { type: 'PASSKEY_START' });
	assert.equal(retry.kind, 'passkey_step1');
	assert.equal('mxid' in retry, false);
});

test('chained passkey registration -> sign-in and 300s session expiry redirect work', () => {
	let s = initialLoginState();
	s = reduceLoginState(s, { type: 'PASSKEY_REGISTER_START' });
	assert.equal(s.kind, 'passkey_registering');
	assert.equal(isPasskeyBusy(s), true);

	// Chained passkey sign-in MUST succeed even though passkey_registering is busy
	s = reduceLoginState(s, { type: 'PASSKEY_START', chained: true });
	assert.equal(s.kind, 'passkey_step1');

	// Session timeout from any active state transitions cleanly to session_expired_redirect
	s = reduceLoginState(s, { type: 'SESSION_EXPIRED' });
	assert.equal(s.kind, 'session_expired_redirect');
	emitState('OWNED_AUTH_SESSION_EXPIRED_REDIRECT');
});
