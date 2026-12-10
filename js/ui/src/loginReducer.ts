// Pure discriminated-union state machine for the siwx-oidc login page (`App.svelte`),
// mirroring `spec/tla/AuthIdentity.tla` (`AuthUiStates`).
//
// Replacing the historical 7 independent booleans with one tagged union makes
// impossible combinations (e.g., `newUserGate` + `showLinkOption`, `connecting`
// + `passkeyLoading`, or stale `secondRequest` leaking into another view)
// unrepresentable at compile time and exhaustively testable in `npm test`.

export type LoginUiState =
	| {
			kind: 'idle';
			status: string;
			error: string | null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'wallet_connecting';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'wallet_signed';
			status: string;
			error: string | null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'link_in_progress';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'link_done';
			status: string;
			error: null;
			primaryDid: string;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'passkey_step1';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'need_second_assertion';
			status: string;
			error: null;
			secondRequest: unknown;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'new_user_gate';
			status: string;
			error: null;
			mxid: string;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'passkey_registering';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'session_expired_redirect';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  }
	| {
			kind: 'redirecting';
			status: string;
			error: null;
			detectedMxid: string | null;
			linkedPasskeyLogin: boolean;
	  };

export type LoginUiEvent =
	| { type: 'WALLET_START' }
	| { type: 'WALLET_SIGNING' }
	| { type: 'WALLET_SIGNED' }
	| { type: 'WALLET_FAILED'; error: string }
	| { type: 'WALLET_NO_ACCOUNTS' }
	| { type: 'LINK_START' }
	| { type: 'LINK_SUCCEEDED'; primaryDid: string }
	| { type: 'LINK_FAILED'; error: string }
	| { type: 'PASSKEY_START'; chained?: boolean }
	| { type: 'PASSKEY_OPTIONS_RECEIVED'; detectedMxid: string | null; linkedPasskeyLogin: boolean }
	| { type: 'PASSKEY_NEED_SECOND_ASSERTION'; options: unknown }
	| { type: 'PASSKEY_CONTINUE_SECOND' }
	| { type: 'PASSKEY_NEW_USER_GATE'; mxid: string }
	| { type: 'PASSKEY_REGISTER_START' }
	| { type: 'PASSKEY_REGISTER_STATUS'; status: string }
	| { type: 'PASSKEY_FAILED'; error: string }
	| { type: 'SESSION_EXPIRED' }
	| { type: 'PROCEED_REDIRECT' };

export function initialLoginState(): LoginUiState {
	return {
		kind: 'idle',
		status: 'Not Logged In',
		error: null,
		detectedMxid: null,
		linkedPasskeyLogin: false,
	};
}

/** True while an async ceremony owns the passkey controls (unless chained from registration). */
export function isPasskeyBusy(state: LoginUiState): boolean {
	return state.kind === 'passkey_step1' || state.kind === 'passkey_registering';
}

export function reduceLoginState(state: LoginUiState, event: LoginUiEvent): LoginUiState {
	const shared = {
		detectedMxid: state.detectedMxid,
		linkedPasskeyLogin: state.linkedPasskeyLogin,
	};

	switch (event.type) {
		case 'WALLET_START':
			if (state.kind !== 'idle') return state;
			return { ...shared, kind: 'wallet_connecting', status: 'Connecting...', error: null };

		case 'WALLET_SIGNING':
			if (state.kind !== 'wallet_connecting') return state;
			return { ...shared, kind: 'wallet_connecting', status: 'Signing message...', error: null };

		case 'WALLET_SIGNED':
			if (state.kind !== 'wallet_connecting') return state;
			return {
				...shared,
				kind: 'wallet_signed',
				status: 'Signed — link a passkey or continue',
				error: null,
			};

		case 'WALLET_NO_ACCOUNTS':
			if (state.kind !== 'wallet_connecting') return state;
			return { ...shared, kind: 'idle', status: 'Not Logged In', error: null };

		case 'WALLET_FAILED':
			return { ...shared, kind: 'idle', status: 'Not Logged In', error: event.error };

		case 'LINK_START':
			if (state.kind !== 'wallet_signed') return state;
			return {
				...shared,
				kind: 'link_in_progress',
				status: 'Linking passkey to wallet...',
				error: null,
			};

		case 'LINK_SUCCEEDED':
			if (state.kind !== 'link_in_progress') return state;
			return {
				...shared,
				kind: 'link_done',
				primaryDid: event.primaryDid,
				status: `Passkey linked to ${event.primaryDid.substring(0, 30)}...`,
				error: null,
			};

		case 'LINK_FAILED':
			if (state.kind !== 'link_in_progress') return state;
			return {
				...shared,
				kind: 'wallet_signed',
				status: 'Link failed — you can still continue',
				error: event.error,
			};

		case 'PASSKEY_START':
			if (isPasskeyBusy(state) && !event.chained) return state;
			if (state.kind === 'wallet_connecting' || state.kind === 'link_in_progress') return state;
			return {
				...shared,
				kind: 'passkey_step1',
				status: 'Authenticating with passkey...',
				error: null,
			};

		case 'PASSKEY_OPTIONS_RECEIVED':
			if (state.kind !== 'passkey_step1') return state;
			return {
				...state,
				detectedMxid: event.detectedMxid,
				linkedPasskeyLogin: event.linkedPasskeyLogin,
			};

		case 'PASSKEY_NEED_SECOND_ASSERTION':
			if (state.kind !== 'passkey_step1') return state;
			return {
				...shared,
				kind: 'need_second_assertion',
				secondRequest: event.options,
				status: 'One more step: confirm your passkey',
				error: null,
			};

		case 'PASSKEY_CONTINUE_SECOND':
			if (state.kind !== 'need_second_assertion') return state;
			return {
				...shared,
				kind: 'passkey_step1',
				status: 'Authenticating with passkey...',
				error: null,
			};

		case 'PASSKEY_NEW_USER_GATE':
			if (state.kind !== 'passkey_step1') return state;
			return {
				...shared,
				kind: 'new_user_gate',
				mxid: event.mxid,
				status: 'New account — confirm to continue',
				error: null,
			};

		case 'PASSKEY_REGISTER_START':
			if (isPasskeyBusy(state) || state.kind === 'wallet_connecting') return state;
			return {
				...shared,
				kind: 'passkey_registering',
				status: 'Registering passkey...',
				error: null,
			};

		case 'PASSKEY_REGISTER_STATUS':
			if (state.kind !== 'passkey_registering') return state;
			return { ...state, status: event.status };

		case 'PASSKEY_FAILED':
			return { ...shared, kind: 'idle', status: 'Not Logged In', error: event.error };

		case 'SESSION_EXPIRED':
			return {
				...shared,
				kind: 'session_expired_redirect',
				status: 'Sign-in timed out',
				error: null,
			};

		case 'PROCEED_REDIRECT':
			return { ...shared, kind: 'redirecting', status: 'Redirecting...', error: null };
	}
}
