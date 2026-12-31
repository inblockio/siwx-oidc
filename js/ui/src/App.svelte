<!--
  Portions of this file are derived from siwe-oidc (https://github.com/spruceid/siwe-oidc),
  Copyright Spruce Systems, Inc. and contributors, used under the Apache License 2.0.
  Modified by inblock.io assets GmbH. See NOTICE.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { signMessage, reconnect } from '@wagmi/core';
	import { createSiweMessage } from 'viem/siwe';
	import Cookies from 'js-cookie';
	import { createWalletConfig, connectWallet, SIGN_IN_CHAIN } from './wallet';
	import {
		initialLoginState,
		isPasskeyBusy,
		reduceLoginState,
		type LoginUiEvent,
		type LoginUiState,
	} from './loginReducer';
	import { askSignInRequest, type SignInView } from './signInRequest';

	export let domain: string;
	export let nonce: string;
	export let redirect: string;
	export let state: string;
	export let oidc_nonce: string;
	export let client_id: string;
	export let code_challenge: string;
	export let code_challenge_method: string;
	export let response_mode: string;

	let ui: LoginUiState = initialLoginState();
	function dispatch(ev: LoginUiEvent) {
		ui = reduceLoginState(ui, ev);
	}

	$: error = ui.error;
	$: connecting = ui.kind === 'wallet_connecting';
	$: passkeyLoading = isPasskeyBusy(ui);
	$: linkingPasskey = ui.kind === 'link_in_progress';
	$: showLinkOption =
		ui.kind === 'wallet_signed' || ui.kind === 'link_in_progress' || ui.kind === 'link_done';
	$: linkSuccess = ui.kind === 'link_done';
	$: detectedMxid = ui.detectedMxid;
	$: newUserGate = ui.kind === 'new_user_gate' ? { mxid: ui.mxid } : null;
	$: secondRequest = ui.kind === 'need_second_assertion' ? ui.secondRequest : null;
	$: linkedPasskeyLogin = ui.linkedPasskeyLogin;

	let client_metadata: any = {};
	let mounted = false;
	// null until /sign_in/request has answered (or has not, in time): the buttons
	// wait for it, so nobody signs in before the sentence is on the page.
	let view: SignInView | null = null;
	$: appName = view?.app || client_metadata.client_name || domain;
	// The operator's terms and privacy policy, read from discovery
	// (`op_tos_uri`, `op_policy_uri`), the same values the server-rendered
	// pages link. Unset means none was configured, and the footer links nothing.
	let tosUri: string | null = null;
	let policyUri: string | null = null;

	// The wallet step and what it may ask a wallet for: ./wallet.ts.
	const config = createWalletConfig();

	// /sign_in issues the code for the request /authorize bound to the session and
	// reads these values only when the session has expired, to send the user back to
	// the client with an error. They are encoded with URLSearchParams, so a redirect
	// URI with its own query or a state with `&` or `+` reaches it unaltered.
	function buildSignInUrl(): string {
		const q = new URLSearchParams({ redirect_uri: redirect, state, client_id });
		if (oidc_nonce) q.append('oidc_nonce', oidc_nonce);
		if (code_challenge) {
			q.append('code_challenge', code_challenge);
			q.append('code_challenge_method', code_challenge_method || 'S256');
		}
		if (response_mode) q.append('response_mode', response_mode);
		return `/sign_in?${q.toString()}`;
	}

	// The login session (300 s) has expired: hand over to /sign_in, which sends the
	// user back to the client with an error it can act on, instead of leaving them
	// on this page with a dead end.
	async function leaveIfSessionExpired(resp: Response): Promise<boolean> {
		if (resp.status !== 400) return false;
		const body = await resp.clone().json().catch(() => null);
		if (!body || body.error !== 'login_session_expired') return false;
		dispatch({ type: 'SESSION_EXPIRED' });
		window.location.replace(buildSignInUrl());
		return true;
	}

	onMount(async () => {
		// MSC4191/MSC4312 account-management deep links can land on the bare issuer
		// root (e.g. a homeserver whose account_management_url points here instead of
		// /account). Forward them to the account page, preserving the query, rather
		// than dead-ending on the sign-in SPA (which then fetched /client/null).
		const params = new URLSearchParams(window.location.search);
		if (params.has('action')) {
			window.location.replace(`/account${window.location.search}`);
			return;
		}

		// Not awaited: the footer must never hold up sign-in. The server accepts
		// only absolute http(s) URLs for both; anything else is ignored here too.
		const httpUrl = (v: unknown) => (typeof v === 'string' && /^https?:\/\//i.test(v) ? v : null);
		fetch(`${window.location.origin}/.well-known/openid-configuration`)
			.then((resp) => (resp.ok ? resp.json() : {}))
			.then((meta: Record<string, unknown>) => {
				tosUri = httpUrl(meta.op_tos_uri);
				policyUri = httpUrl(meta.op_policy_uri);
			})
			.catch((e) => console.error(e));

		// Asked beside the client metadata. Never rejects, gives up after 5 s.
		const asked = askSignInRequest(`${window.location.origin}/sign_in/request`);

		// Only fetch client metadata when a real client_id is present. A bare-root
		// visit carries no client_id; fetching /client/null (or /client/undefined)
		// 404s and dead-ends the page.
		if (client_id != null && client_id !== '' && client_id !== 'null' && client_id !== 'undefined') {
			try {
				const resp = await fetch(`${window.location.origin}/client/${client_id}`);
				client_metadata = await resp.json();
			} catch (e) {
				console.error(e);
			}
		}

		view = await asked;
		await reconnect(config);
		mounted = true;
	});

	async function handleConnect() {
		if (ui.kind !== 'idle') return;
		dispatch({ type: 'WALLET_START' });

		try {
			const result = await connectWallet(config);

			if (result.accounts.length > 0) {
				await performSignIn(result.accounts[0]);
			} else {
				dispatch({ type: 'WALLET_NO_ACCOUNTS' });
			}
		} catch (e: any) {
			let msg: string;
			if (e.name === 'ConnectorNotFoundError' || e.message?.includes('No injected')) {
				msg = 'No wallet detected. Please install MetaMask or another Ethereum wallet extension.';
			} else if (e.name === 'UserRejectedRequestError') {
				msg = 'Connection rejected.';
			} else {
				msg = e.shortMessage || e.message || 'Failed to connect wallet';
			}
			dispatch({ type: 'WALLET_FAILED', error: msg });
			console.error(e);
		}
	}

	async function performSignIn(address: string) {
		dispatch({ type: 'WALLET_SIGNING' });

		const expirationTime = new Date(
			new Date().getTime() + 2 * 24 * 60 * 60 * 1000, // 48h
		);

		const preparedMessage = createSiweMessage({
			domain: window.location.host,
			address: address as `0x${string}`,
			chainId: SIGN_IN_CHAIN.id,
			expirationTime,
			uri: window.location.origin,
			version: '1',
			statement: `You are signing-in to ${window.location.host}.`,
			nonce,
			resources: [redirect],
		});

		const signature = await signMessage(config, {
			message: preparedMessage,
		});

		const did = `did:pkh:eip155:1:${address}`;
		const session = {
			did,
			message: preparedMessage,
			signature,
		};
		Cookies.set('siwx', JSON.stringify(session), {
			expires: expirationTime,
			sameSite: 'Strict',
			secure: window.location.protocol === 'https:',
		});

		// An existing account only: there is no linking step.
		if (view?.existingOnly) {
			proceedToSignIn();
			return;
		}
		dispatch({ type: 'WALLET_SIGNED' });
	}

	function proceedToSignIn() {
		dispatch({ type: 'PROCEED_REDIRECT' });
		window.location.replace(buildSignInUrl());
	}

	async function handleLinkPasskey() {
		if (ui.kind !== 'wallet_signed') return;
		dispatch({ type: 'LINK_START' });

		try {
			const startResp = await fetch('/link/webauthn/start', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: '{}',
			});
			if (!startResp.ok) {
				if (await leaveIfSessionExpired(startResp)) return;
				throw new Error(await startResp.text());
			}
			const options = await startResp.json();

			options.publicKey.challenge = base64urlToBuffer(options.publicKey.challenge);
			options.publicKey.user.id = base64urlToBuffer(options.publicKey.user.id);
			if (options.publicKey.excludeCredentials) {
				for (const c of options.publicKey.excludeCredentials) {
					c.id = base64urlToBuffer(c.id);
				}
			}

			const credential = await navigator.credentials.create({ publicKey: options.publicKey });
			if (!credential) throw new Error('No credential created');

			const attestationResponse = (credential as PublicKeyCredential).response as AuthenticatorAttestationResponse;
			const finishResp = await fetch('/link/webauthn/finish', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					id: credential.id,
					rawId: bufferToBase64url(new Uint8Array((credential as PublicKeyCredential).rawId)),
					type: credential.type,
					response: {
						attestationObject: bufferToBase64url(new Uint8Array(attestationResponse.attestationObject)),
						clientDataJSON: bufferToBase64url(new Uint8Array(attestationResponse.clientDataJSON)),
					},
				}),
			});
			if (!finishResp.ok) {
				if (await leaveIfSessionExpired(finishResp)) return;
				throw new Error(await finishResp.text());
			}

			const result = await finishResp.json();
			dispatch({ type: 'LINK_SUCCEEDED', primaryDid: result.primary_did });
		} catch (e: any) {
			const msg =
				e.name === 'NotAllowedError'
					? 'Passkey linking was cancelled.'
					: e.message || 'Passkey linking failed';
			dispatch({ type: 'LINK_FAILED', error: msg });
		}
	}

	function decodeRequest(o: any) {
		o.publicKey.challenge = base64urlToBuffer(o.publicKey.challenge);
		if (o.publicKey.allowCredentials) {
			for (const c of o.publicKey.allowCredentials) {
				c.id = base64urlToBuffer(c.id);
			}
		}
		return o;
	}
	async function promptAndFinish(o: any) {
		const assertion = await navigator.credentials.get({ publicKey: o.publicKey });
		if (!assertion) throw new Error('No credential returned');
		const authResponse = (assertion as PublicKeyCredential)
			.response as AuthenticatorAssertionResponse;
		return fetch('/webauthn/authenticate/finish', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				id: assertion.id,
				rawId: bufferToBase64url(new Uint8Array((assertion as PublicKeyCredential).rawId)),
				type: assertion.type,
				response: {
					authenticatorData: bufferToBase64url(new Uint8Array(authResponse.authenticatorData)),
					clientDataJSON: bufferToBase64url(new Uint8Array(authResponse.clientDataJSON)),
					signature: bufferToBase64url(new Uint8Array(authResponse.signature)),
					userHandle: authResponse.userHandle
						? bufferToBase64url(new Uint8Array(authResponse.userHandle))
						: null,
				},
			}),
		});
	}

	// Handle the finish response of a completed login prompt (errors, new-user gate,
	// redirect). Throws on failure; the callers report it through failLogin.
	async function completeLogin(requested: any, finishResp: Response) {
		if (!finishResp.ok) {
			if (await leaveIfSessionExpired(finishResp)) return;
			const errBody = await finishResp.clone().json().catch(() => null);
			if (errBody && errBody.error === 'unknown_credential') {
				// Progressive enhancement: ask the platform to prune this stale passkey
				// from the picker. Privacy-safe (we only signal an id the client just
				// presented). Best-effort + feature-detected; unsupported browsers skip it.
				// Only for the legacy RP (the host of this page): on the unified RP the
				// same passkey may be valid for other services, so it is never signalled.
				try {
					const pkc = window.PublicKeyCredential as any;
					if (
						pkc &&
						typeof pkc.signalUnknownCredential === 'function' &&
						requested.publicKey.rpId &&
						requested.publicKey.rpId === window.location.hostname
					) {
						await pkc.signalUnknownCredential({
							rpId: requested.publicKey.rpId,
							credentialId: errBody.credential_id,
						});
					}
				} catch (_) {
					/* best-effort prune; ignore */
				}
				throw new Error(
					errBody.message ||
						'This passkey is no longer valid. Remove it from your device settings or use another sign-in method.'
				);
			}
			throw new Error(await finishResp.text());
		}

		// New-user gate: when the server reports this passkey resolves to a DID
		// with NO existing account, signing in would CREATE one. Do NOT auto-
		// redirect; show the gate and let the user confirm or pick another key.
		// Nothing is provisioned until the browser navigates to /sign_in (the
		// "Continue" action), so cancelling leaves zero Synapse state.
		const result = await finishResp.json().catch(() => ({}));
		if (result && result.new_user === true) {
			dispatch({ type: 'PASSKEY_NEW_USER_GATE', mxid: result.mxid || '' });
			return;
		}

		// Existing user: keep the current immediate redirect.
		dispatch({ type: 'PROCEED_REDIRECT' });
		window.location.replace(buildSignInUrl());
	}

	function failLogin(e: any) {
		const msg =
			e.name === 'NotAllowedError'
				? 'Passkey authentication was cancelled.'
				: e.message || 'Passkey authentication failed';
		dispatch({ type: 'PASSKEY_FAILED', error: msg });
		console.error(e);
	}

	async function handlePasskeySignIn(
		forceAll = false,
		chained = false,
		keyHintSpki: string | null = null,
		legacy = false
	) {
		if (isPasskeyBusy(ui) && !chained) return;
		dispatch({ type: 'PASSKEY_START', chained });

		try {
			const startResp = await fetch('/webauthn/authenticate/start', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(
					legacy
						? { legacy: true }
						: forceAll
							? { all: true }
							: keyHintSpki
								? { key_hint_spki_b64url: keyHintSpki }
								: {}
				),
			});
			if (!startResp.ok) {
				if (await leaveIfSessionExpired(startResp)) return;
				throw new Error(await startResp.text());
			}
			const options = await startResp.json();

			dispatch({
				type: 'PASSKEY_OPTIONS_RECEIVED',
				detectedMxid: forceAll ? null : (options.detected_mxid ?? null),
				linkedPasskeyLogin: options.linked_passkey_login === true,
			});

			let requested = decodeRequest(options);
			const finishResp = await promptAndFinish(requested);

			if (finishResp.ok) {
				const again = await finishResp.clone().json().catch(() => null);
				if (again && again.need_second_assertion === true && again.options) {
					dispatch({
						type: 'PASSKEY_NEED_SECOND_ASSERTION',
						options: decodeRequest(again.options),
					});
					return;
				}
			}
			await completeLogin(requested, finishResp);
		} catch (e: any) {
			failLogin(e);
		}
	}

	// Second assertion of a first visit, started from a fresh click.
	async function continueSecondAssertion() {
		if (ui.kind !== 'need_second_assertion') return;
		const requested = ui.secondRequest;
		dispatch({ type: 'PASSKEY_CONTINUE_SECOND' });
		try {
			await completeLogin(requested, await promptAndFinish(requested));
		} catch (e: any) {
			failLogin(e);
		}
	}

	// New-user gate actions.
	function confirmNewUser() {
		dispatch({ type: 'PROCEED_REDIRECT' });
		window.location.replace(buildSignInUrl());
	}

	function gateTryAnother() {
		handlePasskeySignIn(true);
	}

	async function handlePasskeyRegister() {
		if (isPasskeyBusy(ui)) return;
		dispatch({ type: 'PASSKEY_REGISTER_START' });

		try {
			const startResp = await fetch('/webauthn/register/start', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ display_name: null }),
			});
			if (!startResp.ok) {
				if (await leaveIfSessionExpired(startResp)) return;
				throw new Error(await startResp.text());
			}
			const options = await startResp.json();

			options.publicKey.challenge = base64urlToBuffer(options.publicKey.challenge);
			options.publicKey.user.id = base64urlToBuffer(options.publicKey.user.id);
			if (options.publicKey.excludeCredentials) {
				for (const c of options.publicKey.excludeCredentials) {
					c.id = base64urlToBuffer(c.id);
				}
			}

			const credential = await navigator.credentials.create({ publicKey: options.publicKey });
			if (!credential) throw new Error('No credential created');

			const attestationResponse = (credential as PublicKeyCredential).response as AuthenticatorAttestationResponse;

			if (options.publicKey.rp?.id && options.publicKey.rp.id !== window.location.hostname) {
				const spki = attestationResponse.getPublicKey?.();
				dispatch({ type: 'PASSKEY_REGISTER_STATUS', status: 'Passkey created. Signing in...' });
				await handlePasskeySignIn(false, true, spki ? bufferToBase64url(new Uint8Array(spki)) : null);
				return;
			}

			const finishResp = await fetch('/webauthn/register/finish', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					id: credential.id,
					rawId: bufferToBase64url(new Uint8Array((credential as PublicKeyCredential).rawId)),
					type: credential.type,
					response: {
						attestationObject: bufferToBase64url(new Uint8Array(attestationResponse.attestationObject)),
						clientDataJSON: bufferToBase64url(new Uint8Array(attestationResponse.clientDataJSON)),
					},
				}),
			});
			if (!finishResp.ok) {
				if (await leaveIfSessionExpired(finishResp)) return;
				throw new Error(await finishResp.text());
			}

			const result = await finishResp.json();
			dispatch({
				type: 'PASSKEY_REGISTER_STATUS',
				status: `Passkey registered! DID: ${result.did.substring(0, 24)}...`,
			});

			await handlePasskeySignIn(false, true);
		} catch (e: any) {
			const msg =
				e.name === 'NotAllowedError'
					? 'Passkey registration was cancelled.'
					: e.message || 'Passkey registration failed';
			dispatch({ type: 'PASSKEY_FAILED', error: msg });
			console.error(e);
		}
	}

	function base64urlToBuffer(b64: string): ArrayBuffer {
		const padding = '='.repeat((4 - (b64.length % 4)) % 4);
		const base64 = (b64 + padding).replace(/-/g, '+').replace(/_/g, '/');
		const raw = atob(base64);
		const arr = new Uint8Array(raw.length);
		for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
		return arr.buffer;
	}

	function bufferToBase64url(buf: Uint8Array): string {
		let binary = '';
		for (let i = 0; i < buf.length; i++) binary += String.fromCharCode(buf[i]);
		return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
	}
</script>

<div class="login-page" class:mounted>
	<div class="ambient-glow"></div>

	<div class="login-card" data-ui-phase={ui.kind}>
		<div class="card-inner">
			<!-- Logo area -->
			<div class="logo-area">
				{#if client_metadata.logo_uri}
					<div class="logo-pair">
						<img src="img/inblockio-logo.png" alt="inblock.io" class="logo" />
						<span class="logo-connector"></span>
						<img src={client_metadata.logo_uri} alt="Client" class="logo" />
					</div>
				{:else}
					<img src="img/inblockio-logo.png" alt="inblock.io" class="logo logo-single" />
				{/if}
			</div>

			{#if !view}
				<!-- Waiting for /sign_in/request: no buttons yet. -->
			{:else if view.reload}
				<!-- The answer began and was lost: its cookie is set, so no buttons. -->
				<div class="auth-section">
					<p class="no-account" role="alert">Please reload this page.</p>
				</div>
			{:else if newUserGate && view.existingOnly}
				<!-- === A key without an account, where none may be made === -->
				<div class="auth-section gate-section">
					<p class="no-account" role="alert">
						This key has no Element account. Take the key you use in Element.
					</p>

					<div class="link-actions">
						<button class="btn btn-primary" on:click={gateTryAnother}>
							<span>Try another passkey</span>
						</button>
						<!-- /sign_in sends the app `no_account`. -->
						<button class="btn btn-ghost" on:click={proceedToSignIn}>
							<span>Back to {appName}</span>
						</button>
					</div>
				</div>

			{:else if newUserGate}
				<!-- === New-user gate: a passkey resolving to a brand-new account === -->
				<!-- Nothing is provisioned yet; Continue navigates to /sign_in (which
				     creates the account), Try another returns to the picker. -->
				<div class="auth-section gate-section">
					<h1 class="title">Create a new account?</h1>
					<p class="subtitle">
						This passkey will create a <strong>new account</strong>{#if newUserGate.mxid}
							(<span class="gate-mxid">{newUserGate.mxid}</span>){/if}.
					</p>
					<p class="gate-note">
						You can restore your messages later with your recovery key.
					</p>

					<div class="link-actions">
						<button class="btn btn-primary" on:click={confirmNewUser}>
							<span>Continue</span>
							<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="btn-icon btn-icon-right">
								<path fill-rule="evenodd" d="M3 10a.75.75 0 0 1 .75-.75h10.638L10.23 5.29a.75.75 0 1 1 1.04-1.08l5.5 5.25a.75.75 0 0 1 0 1.08l-5.5 5.25a.75.75 0 1 1-1.04-1.08l4.158-3.96H3.75A.75.75 0 0 1 3 10Z" clip-rule="evenodd" />
							</svg>
						</button>
						<button
							class="btn btn-ghost"
							disabled={passkeyLoading}
							on:click={gateTryAnother}
						>
							<span>{#if passkeyLoading}Opening picker...{:else}Try another passkey{/if}</span>
						</button>
					</div>
				</div>

			{:else if !showLinkOption}
				<!-- === Default state: choose auth method === -->
				<div class="auth-section">
					<h1 class="title">Sign in</h1>
					<p class="subtitle">
						Continue to {appName}
					</p>

					{#if view.sentence}
						<p class="consent" id="consent-sentence">{view.sentence}</p>
					{/if}

					{#if detectedMxid}
						<!-- Detected-account affordance: the picker is scoped to this account. -->
						<div class="detected-account">
							<span class="detected-label">Signing in as</span>
							<span class="detected-mxid">{detectedMxid}</span>
						</div>
					{/if}

					<!-- Primary: Passkey sign-in (the default method) -->
					<button
						class="btn btn-primary"
						disabled={passkeyLoading}
						aria-describedby={view.sentence ? 'consent-sentence' : undefined}
						on:click={() => handlePasskeySignIn()}
					>
						<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="btn-icon">
							<path fill-rule="evenodd" d="M15.75 1.5a6.75 6.75 0 0 0-6.651 7.906c.067.39-.032.717-.221.906l-6.5 6.499a3 3 0 0 0-.878 2.121v2.818c0 .414.336.75.75.75H6a.75.75 0 0 0 .75-.75v-1.5h1.5A.75.75 0 0 0 9 19.5V18h1.5a.75.75 0 0 0 .53-.22l2.658-2.658c.19-.189.517-.288.906-.22A6.75 6.75 0 1 0 15.75 1.5Zm0 3a.75.75 0 0 0 0 1.5A2.25 2.25 0 0 1 18 8.25a.75.75 0 0 0 1.5 0 3.75 3.75 0 0 0-3.75-3.75Z" clip-rule="evenodd" />
						</svg>
						<span>{#if passkeyLoading}Authenticating...{:else}Sign in with Passkey{/if}</span>
					</button>

					{#if secondRequest}
						<!-- The server asked for one more assertion: it needs its own click. -->
						<p class="register-hint">
							<button
								class="link-btn"
								disabled={passkeyLoading}
								on:click={continueSecondAssertion}
							>
								Continue
							</button>
						</p>
					{/if}

					{#if linkedPasskeyLogin}
						<!-- Two-RP deployment: passkeys linked to a wallet live on the legacy RP,
						     which the default (unified) offer does not name. -->
						<p class="register-hint">
							<button
								class="link-btn"
								disabled={passkeyLoading}
								on:click={() => handlePasskeySignIn(false, false, null, true)}
							>
								Sign in with a passkey linked to a wallet
							</button>
						</p>
					{/if}

					{#if detectedMxid}
						<!-- Escape hatch: re-run usernameless so the picker shows ALL keys. -->
						<p class="register-hint">
							<button
								class="link-btn"
								disabled={passkeyLoading}
								on:click={() => handlePasskeySignIn(true)}
							>
								Use a different passkey
							</button>
						</p>
					{/if}

					{#if !view.existingOnly}
						<p class="register-hint">
							No passkey yet?
							<button
								class="link-btn"
								disabled={passkeyLoading}
								on:click={handlePasskeyRegister}
							>
								Create one
							</button>
						</p>
					{/if}
					<!-- Divider -->
					<div class="divider">
						<div class="divider-line"></div>
						<span class="divider-text">or</span>
						<div class="divider-line"></div>
					</div>

					<!-- Secondary: Ethereum wallet -->
					<button
						class="btn btn-secondary"
						disabled={connecting}
						on:click={handleConnect}
					>
						<svg
							xmlns="http://www.w3.org/2000/svg"
							clip-rule="evenodd"
							fill-rule="evenodd"
							stroke-linejoin="round"
							stroke-miterlimit="1.41421"
							viewBox="170 30 220 350"
							class="btn-icon eth-icon"
						>
							<g fill-rule="nonzero" transform="matrix(.781253 0 0 .781253 180 37.1453)">
								<path d="m127.961 0-2.795 9.5v275.668l2.795 2.79 127.962-75.638z" fill="#343434" />
								<path d="m127.962 0-127.962 212.32 127.962 75.639v-133.801z" fill="#8c8c8c" />
								<path d="m127.961 312.187-1.575 1.92v98.199l1.575 4.601 128.038-180.32z" fill="#3c3c3b" />
								<path d="m127.962 416.905v-104.72l-127.962-75.6z" fill="#8c8c8c" />
								<path d="m127.961 287.958 127.96-75.637-127.96-58.162z" fill="#141414" />
								<path d="m.001 212.321 127.96 75.637v-133.799z" fill="#393939" />
							</g>
						</svg>
						<span>{#if connecting}Connecting wallet...{:else}Sign in with Ethereum{/if}</span>
					</button>
				</div>

			{:else}
				<!-- === Post-Ethereum: passkey linking === -->
				<div class="auth-section link-section">
					{#if linkSuccess}
						<div class="success-badge">
							<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon">
								<path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd" />
							</svg>
						</div>
						<h1 class="title">Passkey linked</h1>
						<p class="subtitle">You can use it to sign in next time without a wallet.</p>
						<button class="btn btn-primary" on:click={proceedToSignIn}>
							<span>Continue to {appName}</span>
							<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="btn-icon btn-icon-right">
								<path fill-rule="evenodd" d="M3 10a.75.75 0 0 1 .75-.75h10.638L10.23 5.29a.75.75 0 1 1 1.04-1.08l5.5 5.25a.75.75 0 0 1 0 1.08l-5.5 5.25a.75.75 0 1 1-1.04-1.08l4.158-3.96H3.75A.75.75 0 0 1 3 10Z" clip-rule="evenodd" />
							</svg>
						</button>
					{:else}
						<div class="success-badge">
							<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="success-icon">
								<path fill-rule="evenodd" d="M2.25 12c0-5.385 4.365-9.75 9.75-9.75s9.75 4.365 9.75 9.75-4.365 9.75-9.75 9.75S2.25 17.385 2.25 12Zm13.36-1.814a.75.75 0 1 0-1.22-.872l-3.236 4.53L9.53 12.22a.75.75 0 0 0-1.06 1.06l2.25 2.25a.75.75 0 0 0 1.14-.094l3.75-5.25Z" clip-rule="evenodd" />
							</svg>
						</div>
						<h1 class="title">Wallet verified</h1>
						<p class="subtitle">
							Link a passkey so you can sign in without a wallet next time.
						</p>

						<div class="link-actions">
							<button
								class="btn btn-primary"
								disabled={linkingPasskey}
								on:click={handleLinkPasskey}
							>
								<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="btn-icon">
									<path fill-rule="evenodd" d="M15.75 1.5a6.75 6.75 0 0 0-6.651 7.906c.067.39-.032.717-.221.906l-6.5 6.499a3 3 0 0 0-.878 2.121v2.818c0 .414.336.75.75.75H6a.75.75 0 0 0 .75-.75v-1.5h1.5A.75.75 0 0 0 9 19.5V18h1.5a.75.75 0 0 0 .53-.22l2.658-2.658c.19-.189.517-.288.906-.22A6.75 6.75 0 1 0 15.75 1.5Zm0 3a.75.75 0 0 0 0 1.5A2.25 2.25 0 0 1 18 8.25a.75.75 0 0 0 1.5 0 3.75 3.75 0 0 0-3.75-3.75Z" clip-rule="evenodd" />
								</svg>
								<span>{#if linkingPasskey}Linking...{:else}Link a passkey{/if}</span>
							</button>

							<button
								class="btn btn-ghost"
								disabled={linkingPasskey}
								on:click={proceedToSignIn}
							>
								<span>Skip for now</span>
								<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="btn-icon btn-icon-right">
									<path fill-rule="evenodd" d="M3 10a.75.75 0 0 1 .75-.75h10.638L10.23 5.29a.75.75 0 1 1 1.04-1.08l5.5 5.25a.75.75 0 0 1 0 1.08l-5.5 5.25a.75.75 0 1 1-1.04-1.08l4.158-3.96H3.75A.75.75 0 0 1 3 10Z" clip-rule="evenodd" />
								</svg>
							</button>
						</div>
					{/if}
				</div>
			{/if}

			<!-- Error display -->
			{#if error}
				<div class="error-msg">
					<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="error-icon">
						<path fill-rule="evenodd" d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-8-5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-1.5 0v-4.5A.75.75 0 0 1 10 5Zm0 10a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z" clip-rule="evenodd" />
					</svg>
					<span>{error}</span>
				</div>
			{/if}

			<!-- Footer -->
			<div class="footer">
				{#if tosUri || policyUri}
					<p>
						By continuing you agree to the
						{#if tosUri}<a href={tosUri}>Terms of Use</a>{/if}{#if tosUri && policyUri}{' and '}{/if}{#if policyUri}<a href={policyUri}>Privacy Policy</a>{/if}.
					</p>
				{/if}
				{#if client_metadata.client_uri}
					<p class="client-uri">Requested by {client_metadata.client_uri}</p>
				{/if}
			</div>
		</div>
	</div>
</div>

<style lang="postcss">
	@tailwind base;
	@tailwind components;
	@tailwind utilities;

	/* ---- Page ---- */

	:global(html), :global(body) {
		margin: 0;
		padding: 0;
		width: 100%;
		height: 100%;
		background: #f5f5f5;
		overflow-x: hidden;
		font-family: 'Satoshi', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
		-webkit-font-smoothing: antialiased;
		-moz-osx-font-smoothing: grayscale;
	}

	.login-page {
		position: relative;
		display: flex;
		align-items: center;
		justify-content: center;
		min-height: 100vh;
		padding: 24px;
		background: #f5f5f5;
		opacity: 0;
		transition: opacity 0.6s ease;
	}

	.login-page.mounted {
		opacity: 1;
	}

	.ambient-glow {
		position: fixed;
		top: -30%;
		left: 50%;
		transform: translateX(-50%);
		width: 800px;
		height: 600px;
		background: radial-gradient(
			ellipse at center,
			rgba(232, 97, 26, 0.06) 0%,
			rgba(232, 97, 26, 0.02) 40%,
			transparent 70%
		);
		pointer-events: none;
		z-index: 0;
	}

	/* ---- Card ---- */

	.login-card {
		position: relative;
		z-index: 1;
		width: 100%;
		max-width: 400px;
		border-radius: 20px;
		background: #ffffff;
		border: 1px solid rgba(0, 0, 0, 0.06);
		box-shadow:
			0 1px 3px rgba(0, 0, 0, 0.04),
			0 8px 32px -8px rgba(0, 0, 0, 0.08);
	}

	.card-inner {
		padding: 40px 36px 32px;
		display: flex;
		flex-direction: column;
		gap: 0;
	}

	/* ---- Logo ---- */

	.logo-area {
		display: flex;
		justify-content: center;
		margin-bottom: 32px;
	}

	.logo {
		width: 52px;
		height: 52px;
		object-fit: contain;
		border-radius: 12px;
	}

	.logo-single {
		width: 56px;
		height: 56px;
	}

	.logo-pair {
		display: flex;
		align-items: center;
		gap: 16px;
	}

	.logo-connector {
		display: block;
		width: 24px;
		height: 1px;
		background: rgba(0, 0, 0, 0.12);
		position: relative;
	}

	.logo-connector::after {
		content: '';
		position: absolute;
		right: -2px;
		top: -2px;
		width: 5px;
		height: 5px;
		border-radius: 50%;
		background: rgba(0, 0, 0, 0.12);
	}

	/* ---- Auth section ---- */

	.auth-section {
		display: flex;
		flex-direction: column;
		align-items: center;
		text-align: center;
	}

	.title {
		font-family: 'Satoshi', sans-serif;
		font-weight: 700;
		font-size: 22px;
		line-height: 1.3;
		color: #1a1a1a;
		margin: 0 0 6px;
		letter-spacing: -0.3px;
	}

	.subtitle {
		font-size: 14px;
		line-height: 1.5;
		color: rgba(0, 0, 0, 0.4);
		margin: 0 0 28px;
	}

	/* ---- Receiver consent: the sentence the person says yes to ---- */

	.consent {
		box-sizing: border-box;
		width: 100%;
		margin: -12px 0 20px;
		padding: 12px 14px;
		border: 1px solid rgba(232, 97, 26, 0.3);
		border-radius: 10px;
		background: #fff7f2;
		color: #1a1a1a;
		font-size: 14px;
		line-height: 1.5;
		overflow-wrap: anywhere;
	}

	.no-account {
		margin: 0 0 24px;
		color: #1a1a1a;
		font-size: 15px;
		line-height: 1.5;
	}

	/* ---- Detected-account affordance + new-user gate (Task 5) ---- */

	.detected-account {
		display: flex;
		flex-direction: column;
		gap: 2px;
		padding: 10px 14px;
		margin: 0 0 16px;
		border-radius: 12px;
		background: rgba(232, 97, 26, 0.06);
		border: 1px solid rgba(232, 97, 26, 0.16);
		text-align: left;
	}

	.detected-label {
		font-size: 12px;
		color: rgba(0, 0, 0, 0.4);
	}

	.detected-mxid,
	.gate-mxid {
		font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace;
		font-size: 13px;
		font-weight: 600;
		color: rgba(0, 0, 0, 0.75);
		word-break: break-all;
	}

	.gate-note {
		font-size: 13px;
		line-height: 1.5;
		color: rgba(0, 0, 0, 0.5);
		margin: 0 0 24px;
	}

	/* ---- Buttons ---- */

	.btn {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 10px;
		height: 48px;
		padding: 0 20px;
		border-radius: 12px;
		font-family: 'Satoshi', sans-serif;
		font-weight: 600;
		font-size: 14px;
		letter-spacing: 0.1px;
		cursor: pointer;
		transition: all 0.15s ease;
		border: none;
		outline: none;
		width: 100%;
	}

	.btn:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}

	.btn-primary {
		background: linear-gradient(135deg, #EF5402 0%, #D4570F 100%);
		color: #fff;
		box-shadow:
			0 1px 2px rgba(0, 0, 0, 0.1),
			0 0 0 1px rgba(232, 97, 26, 0.12) inset;
	}

	.btn-primary:not(:disabled):hover {
		background: linear-gradient(135deg, #ff6a1a 0%, #EF5402 100%);
		box-shadow:
			0 4px 16px rgba(232, 97, 26, 0.25),
			0 0 0 1px rgba(232, 97, 26, 0.15) inset;
		transform: translateY(-1px);
	}

	.btn-primary:not(:disabled):active {
		transform: translateY(0);
		box-shadow:
			0 1px 4px rgba(232, 97, 26, 0.12),
			0 0 0 1px rgba(232, 97, 26, 0.1) inset;
	}

	.btn-secondary {
		background: rgba(0, 0, 0, 0.03);
		color: #1a1a1a;
		border: 1px solid rgba(0, 0, 0, 0.08);
	}

	.btn-secondary:not(:disabled):hover {
		background: rgba(0, 0, 0, 0.06);
		border-color: rgba(0, 0, 0, 0.12);
		transform: translateY(-1px);
	}

	.btn-secondary:not(:disabled):active {
		transform: translateY(0);
		background: rgba(0, 0, 0, 0.05);
	}

	.btn-ghost {
		background: transparent;
		color: rgba(0, 0, 0, 0.4);
		border: 1px solid rgba(0, 0, 0, 0.06);
	}

	.btn-ghost:not(:disabled):hover {
		color: rgba(0, 0, 0, 0.65);
		background: rgba(0, 0, 0, 0.02);
		border-color: rgba(0, 0, 0, 0.1);
	}

	.btn-icon {
		width: 18px;
		height: 18px;
		flex-shrink: 0;
	}

	.btn-icon-right {
		width: 16px;
		height: 16px;
		margin-left: -2px;
	}

	.eth-icon {
		width: 14px;
		height: 22px;
	}

	/* ---- Divider ---- */

	.divider {
		display: flex;
		align-items: center;
		gap: 14px;
		margin: 16px 0;
		width: 100%;
	}

	.divider-line {
		flex: 1;
		height: 1px;
		background: rgba(0, 0, 0, 0.07);
	}

	.divider-text {
		font-size: 12px;
		color: rgba(0, 0, 0, 0.25);
		text-transform: uppercase;
		letter-spacing: 1px;
		font-weight: 500;
	}

	/* ---- Register hint ---- */

	.register-hint {
		text-align: center;
		font-size: 13px;
		color: rgba(0, 0, 0, 0.35);
		margin: 12px 0 0;
	}

	.link-btn {
		background: none;
		border: none;
		padding: 0;
		margin: 0;
		color: #E8611A;
		font-size: 13px;
		font-weight: 500;
		cursor: pointer;
		font-family: inherit;
		text-decoration: none;
		transition: color 0.15s ease;
	}

	.link-btn:hover {
		color: #EF5402;
	}

	.link-btn:disabled {
		opacity: 0.4;
		cursor: not-allowed;
	}

	/* ---- Link section (post-Ethereum) ---- */

	.link-section {
		align-items: center;
		text-align: center;
	}

	.link-section .subtitle {
		max-width: 280px;
	}

	.success-badge {
		margin-bottom: 16px;
	}

	.success-icon {
		width: 40px;
		height: 40px;
		color: #E8611A;
	}

	.link-actions {
		display: flex;
		flex-direction: column;
		gap: 10px;
		width: 100%;
	}

	/* ---- Error ---- */

	.error-msg {
		display: flex;
		align-items: flex-start;
		gap: 8px;
		margin-top: 16px;
		padding: 10px 14px;
		border-radius: 10px;
		background: rgba(239, 68, 68, 0.05);
		border: 1px solid rgba(239, 68, 68, 0.12);
	}

	.error-msg span {
		font-size: 13px;
		line-height: 1.4;
		color: #dc2626;
	}

	.error-icon {
		width: 16px;
		height: 16px;
		color: #dc2626;
		flex-shrink: 0;
		margin-top: 1px;
	}

	/* ---- Footer ---- */

	.footer {
		margin-top: 28px;
		padding-top: 20px;
		border-top: 1px solid rgba(0, 0, 0, 0.05);
		text-align: center;
	}

	.footer p {
		font-size: 11px;
		line-height: 1.5;
		color: rgba(0, 0, 0, 0.3);
		margin: 0;
	}

	.footer a {
		color: rgba(0, 0, 0, 0.45);
		text-decoration: none;
		transition: color 0.15s ease;
	}

	.footer a:hover {
		color: rgba(0, 0, 0, 0.7);
	}

	.client-uri {
		margin-top: 6px !important;
		font-size: 10px !important;
		color: rgba(0, 0, 0, 0.2) !important;
	}

	/* ---- Tooltip (kept for compat) ---- */

	:global(.tooltip) {
		@apply invisible absolute;
	}

	:global(.has-tooltip:hover .tooltip) {
		@apply visible z-50;
	}

	:global(.grecaptcha-badge) {
		visibility: hidden;
	}

	/* ---- Scrollbar ---- */

	:global(::-webkit-scrollbar-track) {
		border-radius: 8px;
		background-color: #eee;
	}

	:global(::-webkit-scrollbar-thumb) {
		border-radius: 8px;
		background-color: #ccc;
	}

	:global(::-webkit-scrollbar) {
		height: 6px;
		width: 6px;
		border-radius: 8px;
		background-color: #eee;
	}
</style>
