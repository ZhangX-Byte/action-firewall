import assert from 'node:assert/strict';
import { afterEach, beforeEach, test } from 'node:test';
import { api, ApiError, onTokenRefused } from '../src/api';
import { explainSignIn } from '../src/AuthContext';
import { en } from '../src/i18n/en';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import { getStoredToken, setStoredToken, startSession } from '../src/session';
import * as page from '../src/signin';

// A browser tab and a gateway, as far as a sign-in needs them.
const storage = () => {
  const items = new Map<string, string>();
  return {
    items,
    getItem: (k: string) => items.get(k) ?? null,
    setItem: (k: string, v: string) => void items.set(k, v),
    removeItem: (k: string) => void items.delete(k),
  };
};
const world = globalThis as unknown as Record<string, unknown>;
const real = { fetch: globalThis.fetch, now: Date.now };
let tab = storage();
let everyTab = storage();
let now = 0;
let sent: { path: string; auth: string | null; body: Record<string, unknown> }[] = [];
let answers: Record<string, () => Response | Promise<Response>> = {};
let opened = '';
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

function visit(address: string): void {
  const u = new URL(address, 'https://firewall.example');
  world.location = { origin: u.origin, pathname: u.pathname, search: u.search, href: u.href, assign: (to: string) => { opened = to; } };
}

beforeEach(() => {
  tab = storage();
  everyTab = storage();
  now = 1_800_000_000_000;
  sent = [];
  opened = '';
  answers = { '/api/v1/meta': () => json(200, {}) };
  world.sessionStorage = tab;
  world.localStorage = everyTab;
  world.history = { replaceState: (_: unknown, __: string, to: string) => visit(to) };
  Date.now = () => now;
  globalThis.fetch = (async (path: string, init: RequestInit) => {
    sent.push({ path, auth: new Headers(init.headers).get('Authorization'), body: init.body ? JSON.parse(String(init.body)) : {} });
    return answers[path]();
  }) as typeof fetch;
  setStoredToken('');
});
afterEach(() => {
  globalThis.fetch = real.fetch;
  Date.now = real.now;
  for (const name of ['sessionStorage', 'localStorage', 'location', 'history']) delete world[name];
  onTokenRefused(() => {});
});

const renewals = () => sent.filter((r) => r.path.endsWith('/renew'));
const auths = () => sent.filter((r) => r.path.endsWith('/meta')).map((r) => r.auth);

test('a session is renewed shortly before its end, once, and pages keep their token', async () => {
  answers['/api/v1/sign-in/renew'] = () => json(200, { token: 'second', expires_in: 300, refresh_token: 'r2' });
  const known = startSession('Company', { token: 'first', expires_in: 300, refresh_token: 'r1' });
  await api.meta(known);
  now += 269_000;
  await api.meta(known);
  assert.equal(renewals().length, 0);
  now += 1_000;
  await Promise.all([api.meta(known), api.meta(known), api.meta(known)]);
  assert.deepEqual(renewals().map((r) => r.body), [{ provider: 'Company', refresh_token: 'r1' }]);
  assert.equal(renewals()[0].auth, null);
  assert.deepEqual(auths(), ['Bearer first', 'Bearer first', 'Bearer second', 'Bearer second', 'Bearer second']);
  // The page reads the profile again with the token that it knows. That must not bring the old one back.
  setStoredToken(known);
  await api.meta(known);
  assert.equal(auths().at(-1), 'Bearer second');
  // After a reload the present token counts, and it is renewed with the present refresh token.
  assert.equal(getStoredToken(), 'second');
  now += 280_000;
  await api.meta('second');
  assert.equal(renewals()[1].body.refresh_token, 'r2');
});

test('the provider ends the session, and a failure of the network does not', async () => {
  const ended: string[] = [];
  onTokenRefused((token) => ended.push(token));
  const known = startSession('Company', { token: 'first', expires_in: 300, refresh_token: 'r1' });
  answers['/api/v1/sign-in/renew'] = () => json(502, { error: 'sign_in_unavailable' });
  now += 280_000;
  await api.meta(known);
  await api.meta(known);
  assert.deepEqual([auths(), renewals().length, ended], [['Bearer first', 'Bearer first'], 1, []]); // not with every request
  now += 20_000;
  await assert.rejects(api.meta(known), (e: ApiError) => e.code === 'sign_in_unavailable');
  assert.deepEqual([auths().length, ended], [2, []]);
  answers['/api/v1/sign-in/renew'] = () => json(200, { token: 'second', expires_in: 300, refresh_token: 'r2' });
  await api.meta(known);
  assert.equal(auths().at(-1), 'Bearer second');
  answers['/api/v1/sign-in/renew'] = () => json(401, { error: 'sign_in_failed' });
  now += 280_000;
  await assert.rejects(api.meta(known), (e: ApiError) => e.status === 401 && e.code === 'unauthorized');
  assert.deepEqual(ended, ['first']);
});

test('a renewal that comes back after somebody has signed out counts for nothing', async () => {
  let answer: (r: Response) => void = () => {};
  answers['/api/v1/sign-in/renew'] = () => new Promise((resolve) => { answer = resolve; });
  const known = startSession('Company', { token: 'first', expires_in: 300, refresh_token: 'r1' });
  now += 280_000;
  const late = api.meta(known);
  await new Promise((resolve) => setImmediate(resolve));
  setStoredToken('');
  answer(json(200, { token: 'second', expires_in: 300, refresh_token: 'r2' }));
  await late;
  assert.equal(getStoredToken(), '');
  assert.equal(tab.items.size, 0);
});

test('a pasted token has no session', async () => {
  startSession('Company', { token: 'first', expires_in: 300, refresh_token: 'r1' });
  setStoredToken('pasted');
  now += 999_000;
  await api.meta('pasted');
  assert.deepEqual([auths(), renewals().length, [...tab.items.values()]], [['Bearer pasted'], 0, ['pasted']]);
});

test('the way to the provider and back', async () => {
  answers['/api/v1/sign-in/start'] = () => json(200, { url: 'https://login.example/authorize?x=1', state: 'st', verifier: 'ver' });
  answers['/api/v1/sign-in/finish'] = () => json(200, { token: 'first', expires_in: 300, refresh_token: 'r1' });
  visit('/audit?action_id=act_1');
  page.noteSignedOut();
  await page.startSignIn('Company');
  assert.deepEqual(sent[0].body, { provider: 'Company', redirect_uri: 'https://firewall.example/sign-in', again: true });
  assert.equal(opened, 'https://login.example/authorize?x=1');

  visit('/sign-in?code=c1&state=st&iss=https%3A%2F%2Flogin.example');
  page.takeAnswer();
  assert.equal((world.location as Location).href, 'https://firewall.example/audit?action_id=act_1');
  assert.equal(page.hasAnswer(), true);
  assert.deepEqual(await Promise.all([page.finishSignIn(), page.finishSignIn()]), ['first', 'first']);
  assert.deepEqual(sent.slice(1).map((r) => r.body), [{ provider: 'Company', code: 'c1', verifier: 'ver', redirect_uri: 'https://firewall.example/sign-in', iss: 'https://login.example' }]);
  assert.equal(everyTab.items.size, 0);
  assert.ok(!JSON.stringify([...tab.items]).includes('ver'));
});

test('an answer that this tab has not asked for is refused', async () => {
  const departure = JSON.stringify({ provider: 'Company', state: 'st', verifier: 'ver', redirect: 'r', back: 'https://firewall.example/' });
  for (const [address, kept, code] of [
    ['/sign-in?code=c1&state=other', departure, 'sign_in_failed'],
    ['/sign-in?code=c1', departure, 'sign_in_failed'],
    ['/sign-in?code=c1&state=st', '', 'sign_in_failed'],
    ['/sign-in?error=access_denied&state=st', departure, 'sign_in_cancelled'],
    ['/sign-in?error=server_error&state=st', departure, 'sign_in_failed'],
  ]) {
    tab.items.clear();
    if (kept) tab.setItem('af_console_sign_in', kept);
    visit(address);
    page.takeAnswer();
    await assert.rejects(page.finishSignIn(), (e: ApiError) => e.code === code, address);
    assert.equal(tab.items.size, 0, address);
    assert.ok(!(world.location as Location).href.includes('c1'), address);
  }
  assert.equal(sent.length, 0);
  // Whoever is signed in stays signed in, and other pages have no answer.
  for (const address of ['/sign-in?code=c1&state=x', '/sign-in', '/inbox?code=c1&state=st']) {
    tab.setItem('af_console_bearer_token', 'mine');
    visit(address);
    page.takeAnswer();
    assert.equal(page.hasAnswer(), false, address);
  }
});

test('every failure of a sign-in is explained in every language', () => {
  const codes = ['no_access', 'second_factor_required', 'sign_in_unavailable', 'too_many_sign_ins', 'sign_in_cancelled', 'sign_in_failed'];
  for (const t of [en, zh, ja, ko]) {
    const texts = codes.map((code) => explainSignIn(new ApiError(400, code, { error: code }), t));
    assert.equal(new Set(texts).size, codes.length);
    texts.forEach((text, i) => assert.ok(!text.includes(codes[i])));
    assert.equal(explainSignIn(new ApiError(401, 'unauthorized', { error: 'unauthorized' }), t), t.login.refused);
    assert.equal(explainSignIn(new Error('x'), t), t.login.unreachable);
    assert.ok(t.login.signInWith.includes('{name}'));
  }
});
