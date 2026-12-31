// One lifetime per signed-in UI. Transport cancellation alone is insufficient:
// a token renewal, a cached response or a WASM message may already be in flight.
let lifetime = new AbortController();

export function endWorkspace() {
  const old = lifetime;
  lifetime = new AbortController();
  old.abort();
}

export function workspaceSignal(signal?: AbortSignal | null) {
  return signal ? AbortSignal.any([signal, lifetime.signal]) : lifetime.signal;
}

export function checkWorkspace(signal: AbortSignal) {
  if (signal.aborted) throw new DOMException('Workspace changed', 'AbortError');
}

// Navigation, never a cross-origin API client. No referrer, callback URL, token
// or personal address is sent to a team. Cookies are scoped to hosts, not ports.
export function teamLink(raw: string, localHost: string): string | undefined {
  try {
    const u = new URL(raw);
    if (u.origin !== raw || u.hostname === localHost || u.username || u.password ||
      !(u.protocol === 'https:' || u.protocol === 'http:' && /^(127\.\d+\.\d+\.\d+|\[::1\])$/.test(u.hostname))) return;
    return u.origin + '/actions#team-sign-in';
  } catch { return; }
}

const marker = 'af_team_visit';
export function beginTeamVisit(): boolean {
  if (location.pathname !== '/actions' || location.hash !== '#team-sign-in') return false;
  // Start this visit at router index zero. history.length includes entries
  // ahead of the cursor after Back, and is not a position.
  history.replaceState({ idx: 0 }, '', '/actions');
  try { sessionStorage.setItem(marker, String(history.length)); } catch { /* manual return */ }
  return true;
}

export function visitingTeam() {
  try { return Number(sessionStorage.getItem(marker)) > 0; } catch { return false; }
}

// An OIDC round trip starts another document, outside React Router. Only
// re-establish its index on the requested callback, never from a URL parameter.
export function teamCallbackState() {
  if (!visitingTeam()) return null;
  const entry = Number(sessionStorage.getItem(marker));
  return { idx: Math.max(0, history.length - entry) };
}

export function returnFromTeam() {
  try {
    const entry = Number(sessionStorage.getItem(marker));
    sessionStorage.removeItem(marker);
    const index = history.state?.idx;
    if (entry > 1 && Number.isSafeInteger(index) && index >= 0 && index + 1 < history.length) {
      history.go(-index - 1);
    }
  } catch { /* already signed out */ }
}

// A reload keeps the current tab's identity. All other departures, including
// BFCache and browsers that cannot positively identify a reload, sign out.
export function guardTeamVisit(target: Window, clear: () => void) {
  let reloading = false;
  target.addEventListener('pageswap', event => {
    reloading = event.activation?.navigationType === 'reload';
  });
  target.addEventListener('pagehide', event => {
    if (visitingTeam() && (!reloading || event.persisted)) clear();
    reloading = false;
  });
}
