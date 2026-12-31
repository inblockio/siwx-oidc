// What the page shows for each answer of GET /sign_in/request
// (`js/ui/src/signInRequest.ts`), and the reducer paths an "existing account
// only" sign-in takes.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import ts from 'typescript';

const here = dirname(fileURLToPath(import.meta.url));
async function load(name) {
	const out = join(here, '.build', `${name}.consent.mjs`);
	mkdirSync(dirname(out), { recursive: true });
	const source = readFileSync(join(here, '..', 'src', `${name}.ts`), 'utf8');
	const transpiled = ts.transpileModule(source, {
		compilerOptions: {
			module: ts.ModuleKind.ESNext,
			target: ts.ScriptTarget.ES2020,
			verbatimModuleSyntax: true,
		},
	});
	writeFileSync(out, transpiled.outputText);
	return import(pathToFileURL(out).href);
}

const { ORDINARY, RELOAD, viewFromAnswer, askSignInRequest } = await load('signInRequest');
const { initialLoginState, reduceLoginState } = await load('loginReducer');

const reply = (status, body) => async () => ({ status, json: async () => body });

test('an ordinary request changes only the name of the app', () => {
	assert.deepEqual(viewFromAnswer(200, { app: 'Element', receiver: null }), {
		app: 'Element',
		sentence: null,
		existingOnly: false,
		reload: false,
	});
});

test('a receiver carries its sentence and whether the account must exist', () => {
	const receiver = { sentence: '<b>Notes</b> may read', account: 'existing' };
	assert.deepEqual(viewFromAnswer(200, { app: 'Notes', receiver }), {
		app: 'Notes',
		sentence: '<b>Notes</b> may read',
		existingOnly: true,
		reload: false,
	});
	assert.deepEqual(viewFromAnswer(200, { app: 'Notes', receiver: { sentence: null, account: null } }), {
		app: 'Notes',
		sentence: null,
		existingOnly: false,
		reload: false,
	});
});

test('400, any other status and any other body leave the page as it was', () => {
	const receiver = { sentence: 'x', account: 'existing' };
	for (const [status, body] of [
		[400, { error: 'login_session_expired' }],
		[404, null],
		[500, { app: 'Notes', receiver }],
		[200, null],
		[200, 'ok'],
		[200, { receiver }],
		[200, { app: '', receiver }],
		[200, { app: 7, receiver }],
	]) {
		assert.deepEqual(viewFromAnswer(status, body), ORDINARY, `${status} ${JSON.stringify(body)}`);
	}
});

test('a failing or silent route gives the ordinary page', async () => {
	const good = { app: 'Notes', receiver: null };
	assert.equal((await askSignInRequest('/x', reply(200, good))).app, 'Notes');
	const refused = async () => {
		throw new TypeError('network');
	};
	assert.deepEqual(await askSignInRequest('/x', refused), ORDINARY);

	let signal;
	const silent = (_url, init) => {
		signal = init.signal;
		return new Promise(() => {});
	};
	assert.deepEqual(await askSignInRequest('/x', silent, 20), ORDINARY);
	assert.equal(signal.aborted, true);
});

test('a 200 whose body is late or unreadable asks for a reload', async () => {
	const unreadable = async () => ({
		status: 200,
		json: async () => {
			throw new SyntaxError('not JSON');
		},
	});
	assert.deepEqual(await askSignInRequest('/x', unreadable), RELOAD);
	const stalled = async () => ({ status: 200, json: () => new Promise(() => {}) });
	assert.deepEqual(await askSignInRequest('/x', stalled, 20), RELOAD);
});

test('existing only: a wallet sign-in goes on without the linking step', () => {
	let s = reduceLoginState(initialLoginState(), { type: 'WALLET_START' });
	s = reduceLoginState(s, { type: 'PROCEED_REDIRECT' });
	assert.equal(s.kind, 'redirecting');
});

test('existing only: from a key without an account another passkey can be tried', () => {
	let s = reduceLoginState(initialLoginState(), { type: 'PASSKEY_START' });
	s = reduceLoginState(s, { type: 'PASSKEY_NEW_USER_GATE', mxid: '@new:matrix.test' });
	assert.equal(reduceLoginState(s, { type: 'PASSKEY_START' }).kind, 'passkey_step1');
	assert.equal(reduceLoginState(s, { type: 'PROCEED_REDIRECT' }).kind, 'redirecting');
});
