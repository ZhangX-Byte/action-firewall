import { api, ApiError } from './api';
import { isLive } from './live';
import { getStoredToken, startSession } from './session';
import { teamCallbackState } from './workspace';

// The way to the page of an identity provider and back. The gateway makes state and verifier,
// this tab keeps them: an answer that was not asked for here counts for nothing.
interface Departure { provider: string; state: string; verifier: string; redirect: string; back: string }

const PATH = '/sign-in';
const DEPARTURE = 'af_console_sign_in';
const SIGNED_OUT = 'af_console_signed_out'; // for all tabs: on a shared computer the next person is somebody else

let answer: { query: URLSearchParams; from: Departure | null } | undefined;
let session: Promise<string> | undefined;

// Before the pages read the address: takes the answer of the provider out of it.
export function takeAnswer(): void {
  answer = session = undefined;
  if (isLive || location.pathname !== PATH) return;
  const query = new URLSearchParams(location.search);
  let from: Departure | null = null;
  try {
    from = JSON.parse(sessionStorage.getItem(DEPARTURE) || 'null') as Departure | null;
    sessionStorage.removeItem(DEPARTURE);
  } catch { /* the answer is refused below */ }
  history.replaceState(from ? teamCallbackState() : null, '', from?.back || '/');
  // A link with an answer that nobody here has asked for does not disturb who is signed in.
  if ((query.has('code') || query.has('error')) && (from || !getStoredToken())) answer = { query, from };
}

export const hasAnswer = (): boolean => answer !== undefined;

// The token of the new session. A code counts once, so everybody gets the same promise.
export function finishSignIn(): Promise<string> {
  return (session ??= finish());
}

async function finish(): Promise<string> {
  const { query, from } = answer!;
  if (!from || !from.state || query.get('state') !== from.state) throw new ApiError(401, 'sign_in_failed', { error: 'sign_in_failed' });
  if (!query.get('code')) {
    const code = query.get('error') === 'access_denied' ? 'sign_in_cancelled' : 'sign_in_failed';
    throw new ApiError(401, code, { error: code });
  }
  const grant = await api.finishSignIn({
    provider: from.provider, code: query.get('code')!, verifier: from.verifier, redirect_uri: from.redirect, iss: query.get('iss') || '',
  });
  try { localStorage.removeItem(SIGNED_OUT); } catch { /* it was not there either */ }
  return startSession(from.provider, grant);
}

export async function startSignIn(provider: string): Promise<void> {
  let again = false;
  try { again = localStorage.getItem(SIGNED_OUT) !== null; } catch { /* as if nobody had signed out */ }
  const redirect = location.origin + PATH;
  const { url, state, verifier } = await api.startSignIn({ provider, redirect_uri: redirect, again });
  sessionStorage.setItem(DEPARTURE, JSON.stringify({ provider, state, verifier, redirect, back: location.href } satisfies Departure));
  location.assign(url);
}

// The provider still knows the browser. Without this one click would sign the last person in again.
export function noteSignedOut(): void {
  if (isLive) return;
  answer = session = undefined;
  try { sessionStorage.removeItem(DEPARTURE); } catch { /* not persisted */ }
  try { localStorage.setItem(SIGNED_OUT, '1'); } catch { /* the provider decides */ }
}
