import { isLive } from './live';

// What the gateway answers after a sign-in with an identity provider, and after each renewal.
export interface Grant { token: string; expires_in: number; refresh_token?: string }

interface Session { provider: string; refresh: string; renewAt: number; until: number }

const TOKEN = 'af_console_bearer_token';
const SESSION = 'af_console_session';

// Everything is kept for this tab only.
function read(key: string): string {
  try { return sessionStorage.getItem(key) || ''; } catch { return ''; }
}
function write(key: string, value: string): void {
  try {
    if (value) sessionStorage.setItem(key, value);
    else sessionStorage.removeItem(key);
  } catch { /* it lasts until the page is loaded again */ }
}

// Pages know the session by the token that it began with. So they keep what they show and
// what somebody is typing when the token is replaced.
let name = '';
let token = '';
let session: Session | null = null;
let renewal: Promise<void> | undefined;

// The sign-in probe must be able to check a candidate. Once the console is
// mounted, every other authenticated operation belongs to the active account,
// even a callback that starts after its old component was unmounted.
let scoped = false;
export function enableConsoleSessions() { scoped = true; }
export function isCurrentAccount(known: string) { return !!known && name === known; }
export function checkSession(known: string) {
  if (scoped && !isCurrentAccount(known)) throw new DOMException('Account changed', 'AbortError');
}

export function getStoredToken(): string {
  if (isLive) return token;
  name = token = read(TOKEN);
  session = null;
  try {
    const kept = JSON.parse(read(SESSION) || 'null') as Session | null;
    if (token && kept?.refresh) session = kept;
  } catch { /* the token still counts until it expires */ }
  return token;
}

export function setStoredToken(value: string): void {
  if (value && value === name && session) return; // the pages only know the first token
  name = token = value;
  session = null;
  renewal = undefined;
  if (isLive) return;
  write(TOKEN, value);
  write(SESSION, '');
}

function keep(provider: string, grant: Grant): void {
  token = grant.token;
  const ms = Math.max(0, grant.expires_in) * 1000;
  session = grant.refresh_token
    ? { provider, refresh: grant.refresh_token, renewAt: Date.now() + ms - Math.min(30_000, ms / 4), until: Date.now() + ms }
    : null;
  write(TOKEN, token);
  write(SESSION, session ? JSON.stringify(session) : '');
}

export function startSession(provider: string, grant: Grant): string {
  setStoredToken('');
  keep(provider, grant);
  name = token;
  return name;
}

// The token to send for the one that a page knows. Shortly before it expires it is renewed,
// once for all requests that wait. final tells whether an error ends the session.
export async function present(
  known: string,
  renew: (provider: string, refresh: string) => Promise<Grant>,
  final: (e: unknown) => boolean,
): Promise<string> {
  if (!known || known !== name) return known;
  if (session && Date.now() >= session.renewAt) {
    if (!renewal) {
      const pending = next(session, renew, final).finally(() => { if (renewal === pending) renewal = undefined; });
      renewal = pending;
    }
    await renewal;
  }
  return known === name ? token : known;
}

async function next(old: Session, renew: (provider: string, refresh: string) => Promise<Grant>, final: (e: unknown) => boolean): Promise<void> {
  try {
    const grant = await renew(old.provider, old.refresh);
    if (session === old) keep(old.provider, grant); // nobody has signed out meanwhile
  } catch (e) {
    if (session !== old) return;
    // While the provider is down the present token goes on until its end.
    if (final(e) || Date.now() >= old.until) throw e;
    session = { ...old, renewAt: Date.now() + 10_000 };
  }
}
