import test from 'node:test';
import assert from 'node:assert/strict';
import { api } from '../src/api';
import { handoffFile, parseHandoff, portableReminder } from '../src/handoff';
import { beginTeamVisit, endWorkspace, guardTeamVisit, returnFromTeam, teamCallbackState, teamLink, visitingTeam } from '../src/workspace';
import { workspaceCopy } from '../src/i18n/workspace';
import { enableConsoleSessions, setStoredToken } from '../src/session';

test('handoff is a closed projection; client paths, names and identities stay local', () => {
  const item = portableReminder({ name:'PRIVATE', id:'PRIVATE', project_id:'PRIVATE', path_pattern:'PRIVATE',
    enabled:true, desktop_notify:true });
  const doc = handoffFile([item]);
  assert.deepEqual(parseHandoff(doc), [{kind:'watch', condition:'path', notify:true}]);
  assert.doesNotMatch(doc, /PRIVATE/);
  for (const change of ['"kind":"watch","kind":"deny"', '"kind":"watch","name":"private"', '"kind":" watch"', '"kind":"shell"', '"kind":"allow"']) {
    assert.throws(() => parseHandoff(doc.replace('"kind": "watch"', change)));
  }
  assert.throws(() => parseHandoff(' '.repeat(16384)+doc));
  for (const row of Object.values(workspaceCopy)) assert.ok(row.length === 4 && row.every(v => v.trim()));
});

test('a late answer cannot populate the new workspace even if transport ignores abort', async () => {
  const previous = globalThis.fetch;
  let current: AbortSignal | undefined;
  const response = Promise.withResolvers<Response>();
  try {
    globalThis.fetch = async (_, init) => { current = init?.signal ?? undefined; return response.promise; };
    const page = new AbortController();
    const pending = api.overview('', page.signal);
    endWorkspace();
    assert.ok(current?.aborted && !page.signal.aborted);
    response.resolve(Response.json({items:[{id:'old'}]}));
    await assert.rejects(pending, {name:'AbortError'});
    globalThis.fetch = async () => Response.json({items:[]});
    assert.deepEqual((await api.overview('', page.signal)).items, []);
  } finally { globalThis.fetch = previous; }
});

test('bookmarks cannot send local cookies, paths, credentials or insecure remote links', () => {
  for (const u of ['https://u:p@test.dev', 'https://test.dev/a', 'https://test.dev?q', 'https://test.dev#x',
    'http://team.local', 'http://127.0.0.1:9999', 'javascript:alert(1)']) assert.equal(teamLink(u,'127.0.0.1'), undefined);
  assert.equal(teamLink('https://team.test','127.0.0.1'), 'https://team.test/actions#team-sign-in');
});

test('team visit: reload, history traversal, OIDC return and disconnect', () => {
  const world = globalThis as unknown as Record<string, unknown>;
  const tab = new Map<string,string>();
  const steps: number[] = [];
  const h = { length: 4, state: {idx: 99}, replaceState(state: {idx:number}) { this.state = state; }, go(n: number) { steps.push(n); } };
  const target = new EventTarget();
  let clears = 0;
  const leave = (type?: string, persisted = false) => {
    if (type) target.dispatchEvent(Object.assign(new Event('pageswap'), { activation: { navigationType: type } }));
    target.dispatchEvent(Object.assign(new Event('pagehide'), { persisted }));
  };
  try {
    world.location = { pathname: '/actions', hash: '#team-sign-in' };
    world.history = h;
    world.sessionStorage = { getItem: (k: string) => tab.get(k) ?? null, setItem: (k: string,v: string) => tab.set(k,v), removeItem: (k: string) => tab.delete(k) };
    guardTeamVisit(target as Window, () => clears++);
    leave('push');
    assert.equal(clears, 0);
    assert.ok(beginTeamVisit());
    assert.equal(h.state.idx, 0);
    leave('reload');
    assert.equal(clears, 0);
    leave('traverse', true);
    leave('push');
    leave();
    assert.equal(clears, 3);
    h.length = 6;
    assert.deepEqual(teamCallbackState(), {idx: 2});
    h.length = 9;
    h.state.idx = 1; // user went back several entries; 9 is no longer the cursor
    returnFromTeam();
    assert.deepEqual(steps, [-2]);
    assert.equal(visitingTeam(), false);
    returnFromTeam();
    assert.equal(steps.length, 1);
  } finally {
    for (const k of ['location','history','sessionStorage']) delete world[k];
  }
});

test('a callback from a previous sign-in cannot start a write or export after the switch', async () => {
  const previous = globalThis.fetch;
  let calls = 0;
  try {
    globalThis.fetch = async () => { calls++; return Response.json({}); };
    enableConsoleSessions();
    setStoredToken('a');
    const late = () => api.markAlertRead('a', 'old');
    endWorkspace();
    setStoredToken('b');
    await assert.rejects(late(), { name: 'AbortError' });
    await assert.rejects(api.exportAudit('a', 'csv'), { name: 'AbortError' });
    assert.equal(calls, 0);
    await api.markAlertRead('b', 'current');
    setStoredToken('');
    await assert.rejects(api.markAlertRead('b', 'current'), { name: 'AbortError' });
    assert.equal(calls, 1);
  } finally {
    setStoredToken('');
    globalThis.fetch = previous;
  }
});
