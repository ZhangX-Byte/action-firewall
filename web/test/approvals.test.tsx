import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { api, ApiError, endsSession, onTokenRefused } from '../src/api';
import { approvalBy, firstWay, keepWay, localInput, marksOf, rejectWith, routesOf, splitDelegations, waysOf } from '../src/approvals';
import { Timeline } from '../src/components/ActionRecord';
import { AccountFacts, Marks, PersonField, RouteState } from '../src/components/People';
import { I18nProvider, type Lang } from '../src/i18n';
import { en } from '../src/i18n/en';
import { explainError } from '../src/i18n/explain';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { PEOPLE } from '../src/i18n/people';
import { zh } from '../src/i18n/zh';
import { DelegationCard } from '../src/pages/Delegations';
import type { DelegationView, GrantView, IntentDetailResponse, IntentSummary, RouteView } from '../src/types';

const lent = { delegation_id: 'dlg_1', delegator: 'bob', ends_at: '2026-12-30T00:00:00Z' };
const view = (over: Partial<RouteView> = {}): RouteView => ({ route_id: 'finance', status: 'open', may_approve: true, own_right: true, may_reassign: true, delegations: [], ...over });
const intent = (over: Partial<IntentSummary> = {}) => ({
  action_id: 'act_1', actor_id: 'alice', tool_name: 'refund_order', state: 'PENDING_APPROVAL', required_routes: ['finance'], approval_round: 2, version: 4,
  action_hash: 'h', policy_version: 'p', ...over,
}) as IntentSummary;
const detail = (over: Partial<IntentDetailResponse> = {}): IntentDetailResponse => ({ intent: intent(), approval_grants: [], ...over });
const delegation = (over: Partial<DelegationView> = {}): DelegationView => ({
  delegation_id: 'dlg_1', route_id: 'finance', delegator: 'bob', delegate: 'carol', reason: 'holiday', created_at: '2026-12-22T00:00:00Z', ends_at: '2026-12-30T00:00:00Z',
  active: true, usable: true, may_end: true, ...over,
});

function render(node: React.ReactNode, lang: Lang = 'en'): string {
  Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
  return renderToStaticMarkup(<MemoryRouter><I18nProvider>{node}</I18nProvider></MemoryRouter>);
}
const words = (html: string) => html.replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/\s+/g, ' ');

test('a route can be approved with the own right or with a lent one', () => {
  const both = waysOf([view({ delegations: [lent] })]);
  assert.deepEqual(both.map((w) => w.key), ['finance|', 'finance|dlg_1']);
  assert.equal(firstWay([...both].reverse()), 'finance|', 'the own right comes first');
  assert.deepEqual(waysOf([view({ own_right: false, delegations: [lent] })]).map((w) => w.key), ['finance|dlg_1']);
  assert.deepEqual(waysOf([view({ may_approve: false, own_right: false }), view({ status: 'granted' })]), []);
  assert.deepEqual(waysOf(undefined), []);
});

test('a refresh never makes somebody act for another person', () => {
  const both = waysOf([view({ delegations: [lent] })]);
  const onlyLent = waysOf([view({ own_right: false, delegations: [lent] })]);
  assert.equal(keepWay('finance|dlg_1', both, both), 'finance|dlg_1');
  assert.equal(keepWay('finance|', both, onlyLent), '', 'the person has to choose again');
  assert.equal(keepWay('', [], onlyLent), 'finance|dlg_1');
});

test('rejecting names a delegation only if there is no own route', () => {
  const d = detail({ routes: [view({ own_right: false, delegations: [lent] })] });
  assert.equal(rejectWith(d, () => true), undefined);
  assert.equal(rejectWith(d, () => false), 'dlg_1');
  assert.equal(rejectWith(detail({ routes: [view({ may_approve: false })] }), () => false), undefined);
});

test('a server without routes offers own rights only', () => {
  const grant = { route_id: 'risk', round: 2, action_hash: 'h', policy_version: 'p', approved_by: 'dave' } as GrantView;
  const d = detail({ intent: intent({ required_routes: ['finance', 'risk'] }), approval_grants: [grant], manual_actions: ['approve'] });
  assert.deepEqual(routesOf(d, () => true).map((r) => [r.route_id, r.status, r.may_approve]), [['finance', 'open', true], ['risk', 'granted', false]]);
  assert.deepEqual(waysOf(routesOf({ ...d, manual_actions: [] }, () => true)), []);
  assert.deepEqual(waysOf(routesOf(d, () => false)), []);
});

test('the inbox marks what is late, handed over or only possible for somebody else', () => {
  const marks = (over: Partial<IntentSummary>, me = 'carol') => marksOf(intent(over), me);
  assert.deepEqual(marks({}), []);
  assert.deepEqual(marks({ escalated_at: '2026-12-23T10:15:00Z', routes: [view()] }), [{ kind: 'overdue' }]);
  assert.deepEqual(marks({ routes: [view({ assigned_to: 'carol' })] }), [{ kind: 'toMe' }]);
  assert.deepEqual(marks({ routes: [view({ assigned_to: 'dave', may_approve: false })] }), [{ kind: 'to', person: 'dave' }]);
  assert.deepEqual(marks({ routes: [view({ assigned_to: 'bob', own_right: false, delegations: [lent] })] }), [{ kind: 'for', person: 'bob' }]);
  assert.deepEqual(marks({ routes: [view({ delegations: [lent] })] }), [], 'the own right is enough');
  assert.deepEqual(marks({ state: 'EXPIRED', escalated_at: '2026-12-23T10:15:00Z' }), []);
  assert.match(words(render(<Marks marks={[{ kind: 'overdue' }, { kind: 'for', person: 'bob' }]} />)), /Overdue.*for bob/);
});

test('an approval for somebody else names both people', () => {
  const text = words(render(<RouteState route={view({ status: 'granted', granted_by: 'carol', granted_on_behalf_of: 'bob' })} />));
  assert.ok(text.includes('carol for bob'), text);
  const handed = { route_id: 'finance', round: 2, assigned_to: 'bob', assigned_by: 'ann', reason: 'on leave', assigned_at: '2026-12-23T10:00:00Z' };
  const open = words(render(<RouteState route={view({ assigned_to: 'bob' })} handed={handed} />));
  for (const part of ['waits for bob', 'ann handed this to bob', 'on leave']) assert.ok(open.includes(part), `${part} is missing in: ${open}`);
  const trail = words(render(<Timeline data={{ chain: { verified: true }, events: [
    { event_type: 'approval.granted', occurred_at: '2026-12-23T10:00:00Z', tenant_id: 't', action_id: 'act_1', actor_id: 'carol', details: { on_behalf_of: 'bob' } },
    { event_type: 'approval.reassigned', occurred_at: '2026-12-23T10:00:00Z', tenant_id: 't', action_id: 'act_1', actor_id: 'ann', details: { assigned_to: 'bob' } },
  ] }} />));
  assert.ok(trail.includes('carol for bob') && trail.includes('ann → bob') && trail.includes('Handed over'), trail);
});

test('who is signed in, with what rights and by whom', () => {
  const who = { approver_id: 'ann@example.com', tenant_id: 'acme', allowed_routes: ['finance'], policy_admin: true };
  const text = words(render(<AccountFacts who={{ ...who, issuer: 'https://idp.example.com' }} />));
  for (const part of ['ann@example.com', 'acme', 'Policy admin', 'https://idp.example.com']) assert.ok(text.includes(part), `${part} is missing in: ${text}`);
  const fixed = words(render(<AccountFacts who={{ ...who, allowed_routes: ['*'], policy_admin: false }} />));
  assert.ok(words(render(<AccountFacts who={{ ...who, allowed_routes: null }} />)).includes('nothing'));
  assert.ok(fixed.includes('fixed token') && fixed.includes('every route') && !fixed.includes('Policy admin'), fixed);
});

test('a name can be typed only if the gateway does not know everybody', () => {
  const field = (known?: { approvers: string[]; complete: boolean }) => render(<PersonField id="p" known={known} exclude={['Ann', undefined]} value="" onChange={() => {}} />);
  assert.match(field(), /<select[^>]*disabled/);
  const closed = field({ approvers: ['ann', 'bob'], complete: true });
  assert.ok(closed.includes('<select') && closed.includes('bob') && !closed.includes('ann'), closed);
  assert.match(field({ approvers: ['bob'], complete: false }), /<input[^>]*list="p-names"/);
  assert.ok(words(field({ approvers: ['ann'], complete: true })).includes('Nobody else'));
});

test('delegations are sorted by the role of the reader', () => {
  const items = [delegation(), delegation({ delegation_id: 'b', delegator: 'carol', delegate: 'dave' }), delegation({ delegation_id: 'c', delegate: 'erin' }), delegation({ delegation_id: 'd', active: false })];
  const { given, received, others, over } = splitDelegations(items, 'carol');
  assert.deepEqual([given, received, others, over].map((l) => l.map((d) => d.delegation_id)), [['b'], ['dlg_1'], ['c'], ['d']]);
});

test('a delegation tells its people, its end and whether it works', () => {
  const card = (over: Partial<DelegationView>) => words(render(<DelegationCard item={delegation(over)} busy={false} onEnd={() => {}} />));
  const active = card({});
  for (const part of ['carol for bob', 'holiday', 'Active', 'End']) assert.ok(active.includes(part), `${part} is missing in: ${active}`);
  assert.ok(card({ usable: false }).includes('bob may no longer approve this'));
  const over = card({ active: false, usable: false, may_end: false, ended_by: 'bob', ended_at: '2026-12-23T00:00:00Z' });
  assert.ok(over.includes('ended by bob') && !over.includes('may no longer') && !over.includes('Active'), over);
});

test('the time of a form is that of this computer', () => {
  const at = Date.parse('2026-12-23T10:30:00Z');
  assert.equal(new Date(localInput(at)).getTime(), at);
});

test('the requests have the fields of the API, and a refused token is reported once', async () => {
  const calls: [string, unknown][] = [];
  let status = 200;
  const before = globalThis.fetch;
  globalThis.fetch = (async (path: string, init: RequestInit) => {
    calls.push([`${init.method || 'GET'} ${path}`, init.body && JSON.parse(String(init.body))]);
    return new Response(status === 200 ? '{}' : '{"error":"unauthorized"}', { status });
  }) as typeof fetch;
  try {
    await api.inbox('t');
    await api.approve('t', intent(), { route_id: 'finance', delegation_id: 'dlg_1' });
    await api.reject('t', 'act_1', 'no');
    await api.reassign('t', intent(), { route_id: 'finance', assign_to: 'bob', reason: 'r' });
    await api.createDelegation('t', { route_id: 'finance', delegate: 'carol', ends_at: '2026-12-30T00:00:00Z', reason: 'r' });
    await api.endDelegation('t', 'dlg_1');
    await api.auditChain('t', 'policy:refund_order', 'installation');
    assert.deepEqual(calls, [
      ['GET /api/v1/inbox?limit=50&include=action', undefined],
      ['POST /api/v1/intents/act_1/approve', { route_id: 'finance', delegation_id: 'dlg_1', expected_round: 2 }],
      ['POST /api/v1/intents/act_1/reject', { reason: 'no' }],
      ['POST /api/v1/intents/act_1/reassign', { route_id: 'finance', assign_to: 'bob', reason: 'r', expected_round: 2 }],
      ['POST /api/v1/delegations', { route_id: 'finance', delegate: 'carol', ends_at: '2026-12-30T00:00:00Z', reason: 'r' }],
      ['POST /api/v1/delegations/dlg_1/end', {}],
      ['GET /api/v1/audit/chain?action_id=policy%3Arefund_order&scope=installation', undefined],
    ]);
    status = 401;
    const refused: string[] = [];
    onTokenRefused((token) => refused.push(token));
    await assert.rejects(api.inbox('t'), (e) => e instanceof ApiError && e.status === 401);
    await assert.rejects(api.demoBootstrap());
    assert.deepEqual(refused, ['t'], 'a request without a token ends no session');
  } finally {
    onTokenRefused(() => {});
    globalThis.fetch = before;
  }
});

test('an approval for somebody else names the delegation', () => {
  assert.deepEqual(approvalBy({ key: 'finance|dlg_1', route: 'finance', delegation: lent }, 'ok'), { route_id: 'finance', comment: 'ok', delegation_id: 'dlg_1' });
  assert.deepEqual(approvalBy({ key: 'finance|', route: 'finance' }, ''), { route_id: 'finance', comment: '', delegation_id: undefined });
});

test('only the refusal of the present token ends the session', () => {
  assert.equal(endsSession('new', 'new'), true);
  assert.equal(endsSession('new', 'old'), false);
  assert.equal(endsSession('', ''), false);
});

test('every new error code is explained in every language', () => {
  const codes = ['reason_too_long', 'same_person', 'unknown_approver', 'approver_lacks_route', 'invalid_delegation_period', 'invalid_approval_route', 'forbidden',
    'policy_admin_required', 'delegation_invalid', 'delegation_ended', 'route_reassigned', 'token_reused', 'not_found', 'unauthorized'];
  for (const t of [en, zh, ja, ko]) {
    const texts = codes.map((code) => explainError(new ApiError(400, code, { error: code }), t, ''));
    texts.forEach((text, i) => assert.ok(text.endsWith(`(${codes[i]})`) && text.length > codes[i].length + 10, `${codes[i]}: ${text}`));
    assert.equal(new Set(texts).size, codes.length);
  }
});

test('the four languages use the same placeholders', () => {
  const holes = (value: unknown, path = ''): string[] => (typeof value === 'string'
    ? [`${path} ${[...value.matchAll(/\{\w+\}/g)].map((m) => m[0]).sort().join('')}`]
    : Object.entries(value as object).flatMap(([k, v]) => holes(v, `${path}.${k}`)));
  for (const lang of ['zh', 'ja', 'ko'] as const) assert.deepEqual(holes(PEOPLE[lang]), holes(PEOPLE.en), lang);
});
