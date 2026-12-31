// What the server's login session says about this sign-in (`GET /sign_in/request`),
// turned into what the page shows. Name and sentence come from here only, never
// from the address line. Whatever goes wrong, the page is the ordinary one: the
// server itself refuses to issue a code for a sentence that was never fetched.

export type SignInView = {
	/** Name of the app, or null: the page keeps the name from /client/{id}. */
	app: string | null;
	/** What the person says yes to, shown above the sign-in buttons. */
	sentence: string | null;
	/** Only a key that already has a chat account: nothing is created or linked. */
	existingOnly: boolean;
};

export const ORDINARY: SignInView = { app: null, sentence: null, existingOnly: false };

export const ANSWER_TIMEOUT_MS = 5000;

const text = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);

export function viewFromAnswer(status: number, body: unknown): SignInView {
	const answer = body as { app?: unknown; receiver?: unknown } | null;
	const app = text(answer?.app);
	if (status !== 200 || app === null) return ORDINARY;
	const receiver = answer?.receiver as { sentence?: unknown; account?: unknown } | null | undefined;
	return {
		app,
		sentence: text(receiver?.sentence),
		existingOnly: receiver?.account === 'existing',
	};
}

/** Never rejects and never takes longer than `timeoutMs`. */
export async function askSignInRequest(
	url: string,
	fetchFn: typeof fetch = fetch,
	timeoutMs: number = ANSWER_TIMEOUT_MS,
): Promise<SignInView> {
	const abort = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	const late = new Promise<SignInView>((resolve) => {
		timer = setTimeout(() => {
			// Aborting also keeps a late answer from setting its cookie.
			abort.abort();
			resolve(ORDINARY);
		}, timeoutMs);
	});
	const answer = (async () => {
		const resp = await fetchFn(url, { signal: abort.signal });
		return viewFromAnswer(resp.status, resp.status === 200 ? await resp.json() : null);
	})().catch(() => ORDINARY);
	try {
		return await Promise.race([answer, late]);
	} finally {
		clearTimeout(timer);
	}
}
