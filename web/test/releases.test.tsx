import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { api, ApiError } from '../src/api';
import { ReevaluationNote } from '../src/components/ActionRecord';
import { PolicySource } from '../src/components/PolicySource';
import { ReportView, ShadowView } from '../src/components/ReleaseReport';
import { RuleDiff } from '../src/components/RuleDiff';
import { ActivationHistory, ReleaseSteps } from '../src/components/Releases';
import { I18nProvider, type Lang } from '../src/i18n';
import { en } from '../src/i18n/en';
import { explainReleaseError } from '../src/i18n/explain';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import { bySeverity, nextSteps, obstacle, pairsOf, reasonRequired, reevaluations, samePerson, shadowSummary, sharedWithOthers, untested, validationTooOld } from '../src/releases';
import type { ActivePolicy, AuditEvent, IntentSummary, PolicyRelease, ReleaseReport, ReleaseState, ReportExample, RuleChange } from '../src/types';

const policy = (over: Partial<ActivePolicy> = {}): ActivePolicy => ({
  tool: 'refund_order', tool_version: '1', target_type: 'order', policy_path: 'p', policy_version: 'v2-active', rule_count: 1, rules: [], yaml: '',
  source: 'file', seq: 0, policy_scope: 'shared', ...over,
});
const none = { total: 0 };
const report = (over: Partial<ReleaseReport> = {}): ReleaseReport => ({
  at: '2026-12-22T10:00:00Z', policy_version: 'v2-new', active_version: 'v2-active', replayed: 0, loosened: none, tightened: none, relabeled: none, ...over,
});
const release = (over: Partial<PolicyRelease> = {}): PolicyRelease => ({
  tool: 'refund_order', release_id: 'rel_1', revision: 3, state: 'VALIDATED', policy_version: 'v2-new', report_hash: 'hash-1', author: 'nina',
  created_at: '2026-12-22T09:00:00Z', updated_at: '2026-12-22T10:00:00Z', validated_at: '2026-12-22T10:00:00Z', report: report(), findings: [], ...over,
});
const example = (over: Partial<ReportExample> = {}): ReportExample => ({
  tenant_id: 'acme', action_id: 'act_1', before: { decision: 'deny', reason_code: 'TOO_LARGE', rules: ['large'] },
  after: { decision: 'allow', reason_code: 'SMALL', rules: ['small'] }, loosened: ['decision'], ...over,
});

function render(node: React.ReactNode, lang: Lang = 'en'): string {
  Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
  return renderToStaticMarkup(<MemoryRouter><I18nProvider>{node}</I18nProvider></MemoryRouter>);
}
const words = (html: string) => html.replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/\s+/g, ' ');
const has = (text: string, ...parts: string[]) => parts.forEach((part) => assert.ok(text.includes(part), `"${part}" is missing in: ${text}`));
const hasNot = (text: string, ...parts: string[]) => parts.forEach((part) => assert.ok(!text.includes(part), `"${part}" should not be in: ${text}`));

test('a release offers only the steps that the server accepts in its state', () => {
  const states: Record<ReleaseState, string> = {
    DRAFT: 'validate reject', VALIDATED: 'shadow approve validate reject', SHADOW: 'approve validate reject', APPROVED: 'activate validate reject',
    ACTIVE: '', RETIRED: 'rollback', REJECTED: '',
  };
  for (const [state, steps] of Object.entries(states)) assert.equal(nextSteps({ state: state as ReleaseState }).join(' '), steps, state);
  assert.deepEqual(nextSteps({ state: 'PARKED' as never }), []);
});

test('people are compared as on the server', () => {
  assert.ok(samePerson(' Nina', 'nina '));
  assert.ok(!samePerson('nina', 'omar') && !samePerson('', '') && !samePerson(undefined, undefined));
});

test('what stands in the way of a step', () => {
  const r = release();
  assert.equal(obstacle('approve', r, policy(), 'NINA'), 'sameAuthor');
  assert.equal(obstacle('approve', r, policy(), 'omar'), undefined);
  assert.equal(obstacle('approve', r, policy({ policy_version: 'v2-other' }), 'omar'), 'policyMoved');
  assert.equal(obstacle('activate', release({ state: 'APPROVED' }), policy({ policy_version: 'v2-other' }), 'nina'), 'policyMoved');
  assert.equal(obstacle('activate', release({ state: 'APPROVED' }), policy(), 'nina'), undefined, 'the author may activate');
  assert.equal(obstacle('validate', r, policy({ policy_version: 'v2-other' }), 'nina'), undefined);
  assert.equal(obstacle('shadow', r, policy(), 'nina', 'rel_2'), 'shadowTaken');
  assert.equal(obstacle('shadow', r, policy(), 'nina', 'rel_1'), undefined);
  for (const step of ['validate', 'shadow', 'approve', 'activate'] as const) assert.equal(obstacle(step, r, policy({ unavailable: true }), 'omar'), 'unavailable', step);
  for (const step of ['reject', 'rollback'] as const) assert.equal(obstacle(step, r, policy({ unavailable: true, policy_version: 'x' }), 'nina'), undefined, step);
});

test('when a reason is required, and when a validation is probably too old', () => {
  assert.ok(reasonRequired('reject', 'DRAFT') && reasonRequired('rollback', 'RETIRED') && reasonRequired('approve', 'VALIDATED'));
  assert.ok(!reasonRequired('approve', 'SHADOW') && !reasonRequired('activate', 'APPROVED'));
  const at = Date.parse('2026-12-22T10:00:00Z');
  assert.ok(!validationTooOld(release(), at + 23 * 3600_000) && validationTooOld(release(), at + 24 * 3600_000));
  assert.ok(!validationTooOld(release({ validated_at: undefined }), at));
});

test('changes are sorted by what they permit, and untested decisions are found', () => {
  const pairs = { 'quarantine to approve': 9, 'approve to allow': 4, 'deny to allow': 1, 'deny to approve': 2 };
  assert.deepEqual(pairsOf({ total: 16, pairs }).map((p) => `${p.before}>${p.after}:${p.count}`),
    ['deny>allow:1', 'approve>allow:4', 'deny>approve:2', 'quarantine>approve:9']);
  assert.deepEqual(untested(report({ unchanged: { allow: 3 }, loosened: { total: 1, pairs: { 'deny to approve': 1 } } })), ['quarantine']);
  assert.deepEqual(untested(report()), ['allow', 'approve', 'quarantine', 'deny']);
});

test('changes of rules that permit more come first', () => {
  const change = (rule_id: string, kind: RuleChange['kind'], fields: RuleChange['fields']): RuleChange => ({ rule_id, kind, fields, text: '' });
  const rules = [
    change('label', 'changed', [{ field: 'reason_code', before: 'A', after: 'B' }]),
    change('stricter', 'changed', [{ field: 'decision', before: 'allow', after: 'deny' }]),
    change('condition', 'changed', [{ field: 'condition', before: 'a', after: 'b' }]),
    change('self', 'changed', [{ field: 'disallow_self_approval', before: 'true', after: 'false' }]),
    change('gone', 'removed', [{ field: 'decision', before: 'deny' }]),
    change('new', 'added', [{ field: 'decision', after: 'allow' }]),
  ];
  assert.deepEqual(bySeverity(rules).map((r) => r.rule_id), ['self', 'gone', 'new', 'condition', 'stricter', 'label']);
});

test('shadow statistics are summed up over the hours', () => {
  const row = (active_decision: string, shadow_decision: string, evaluations: number, hour = '1') => ({ hour, active_decision, shadow_decision, evaluations });
  const sum = shadowSummary([row('allow', 'allow', 5), row('allow', 'allow', 2, '2'), row('deny', 'allow', 1), row('allow', 'approve', 3)]);
  assert.equal(sum.total, 11);
  assert.equal(sum.same, 7);
  assert.deepEqual(sum.weaker, [{ before: 'deny', after: 'allow', count: 1 }]);
  assert.deepEqual(sum.stricter, [{ before: 'allow', after: 'approve', count: 3 }]);
});

test('only server scope distinguishes identical redacted access lists', () => {
  const access = { tenants: ['acme'], callers: ['*'] };
  assert.ok(sharedWithOthers(policy({ policy_scope:'shared', access })));
  assert.ok(!sharedWithOthers(policy({ policy_scope:'workspace', access })));
  assert.ok(!sharedWithOthers(policy({ policy_scope:undefined, access })));
});

test('source diff includes comments, inherited defaults, additions and final newline', () => {
  const text = words(render(<RuleDiff before={'# old\ndisallow_self_approval: true\n'} after={'# new\ndisallow_self_approval: false\nnotify: [ops]'}/>));
  has(text, '- # old', '- disallow_self_approval: true', '+ # new', '+ disallow_self_approval: false', '+ notify: [ops]', 'No final newline');
});

test('requests name what was shown', async () => {
  const sent: { url: string; body: unknown }[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    sent.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return new Response(JSON.stringify({ total: 2, items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  try {
    const shown = release({ tool: 'a/b' });
    await api.changeRelease('t', shown, 'validate');
    await api.changeRelease('t', shown, 'approve', { reason: 'ok', acknowledged_report: 'hash-1' });
    await api.activateRelease('t', shown, 'rollback', 7, { reason: 'too many refusals' });
    await api.createRelease('t', { tool: 'a/b', yaml: 'x' });
    await api.releases('t', { tool: 'a/b', limit: 5 });
    assert.deepEqual(await api.waiting('t', 'a/b'), { pending: 2, permitted: 4, quarantined: 2 });
  } finally {
    globalThis.fetch = original;
  }
  assert.deepEqual(sent.slice(0, 5), [
    { url: '/api/v1/policies/releases/a%2Fb/rel_1/validate', body: { expected_revision: 3 } },
    { url: '/api/v1/policies/releases/a%2Fb/rel_1/approve', body: { expected_revision: 3, reason: 'ok', acknowledged_report: 'hash-1' } },
    { url: '/api/v1/policies/releases/a%2Fb/rel_1/rollback', body: { replaces_seq: 7, reason: 'too many refusals' } },
    { url: '/api/v1/policies/releases', body: { tool: 'a/b', yaml: 'x' } },
    { url: '/api/v1/policies/releases?tool=a%2Fb&limit=5', body: undefined },
  ]);
});

test('everybody is told where the policy comes from', () => {
  const source = (over: Partial<ActivePolicy>, admin = false) => words(render(<PolicySource policy={policy(over)} admin={admin} />));
  assert.equal(render(<PolicySource policy={policy({ source: undefined })} admin={false} />), '', 'a server before v0.6 does not say');
  has(source({}), 'The policy file of the deployment');
  hasNot(source({}), 'Activation');
  has(source({ source: 'console', seq: 4, release_id: 'rel_9', file_ignored: true }), 'rel_9', 'Activation 4', 'It is ignored');
  hasNot(source({ source: 'console', seq: 4, release_id: 'rel_9' }), 'It is ignored');
  has(source({ source: 'console', seq: 4, release_id: 'rel_9', unavailable: true }), 'This tool cannot be used');
  hasNot(source({ source: 'console', unavailable: true }), 'use-file');
  has(source({ source: 'console', unavailable: true }, true), 'policy use-file refund_order');
});

test('a report shows first and in words what is permitted now', () => {
  const html = render(<ReportView tenant="acme" report={report({
    replayed: 12, from: '2026-12-20T00:00:00Z', to: '2026-12-22T00:00:00Z', skipped: { FACTS_MISSING: 2, NEW_REASON: 1 }, unchanged: { allow: 7, deny: 1 },
    loosened: { total: 3, pairs: { 'deny to allow': 2, 'approve to approve': 1 }, examples: [example(), example({ tenant_id: 'other', action_id: 'act_2' }),
      example({ action_id: 'act_3', before: { decision: 'approve' }, after: { decision: 'approve' }, loosened: ['route:security', 'self_approval:finance'] })] },
    tightened: { total: 1, pairs: { 'allow to deny': 1 }, examples: [example({ action_id: 'act_4', before: { decision: 'allow' }, after: { decision: 'deny' }, loosened: undefined })] },
    rules: [{ rule_id: 'large', kind: 'changed', fields: [{ field: 'condition', before: 'amount > 500', after: 'amount > 900' }], constants: [{ before: '500', after: '900' }], text: 'x' }],
  })} />);
  const text = words(html);
  has(text, '12 actions', 'now denied, with this release permitted without approval', 'TOO_LARGE', 'SMALL', 'Route security no longer has to approve', 'On route finance',
    'Not put to the test: quarantined', 'The facts are not stored', 'NEW_REASON', 'says 900 instead of 500');
  assert.ok(text.indexOf('Permits more than now') < text.indexOf('Permits less than now'));
  assert.ok(text.indexOf('Permits less than now') < text.indexOf('Not replayed (3)') || text.includes('Not replayed'));
  has(html, '/audit?action_id=act_1');
  hasNot(html, '/audit?action_id=act_2');
  has(text, 'Tenant other: only its own approvers');
});

test('an action of another tenant is shown without what the server leaves out', () => {
  const foreign = { before: { decision: 'approve' }, after: { decision: 'allow' }, loosened: ['decision', 'route', 'self_approval', 'quarantine_rule', 'later'] };
  const html = render(<ReportView tenant="acme" report={report({ replayed: 3, loosened: { total: 3, pairs: { 'approve to allow': 3 }, examples: [example(), foreign, foreign] } })} />);
  const text = words(html);
  has(text, 'An action of another tenant', 'A route no longer has to approve', 'on one route', 'A rule no longer quarantines it', 'later');
  assert.equal(text.match(/Rules: /g)?.length, 2, 'only the own action has rules');
  assert.equal(html.match(/<a /g)?.length, 1);
  hasNot(text, 'undefined', 'Tenant :');
});

test('a report says how much of the recent actions it covers', () => {
  const former = { deny: { found: 40, replayed: 0 }, allow: { found: 12_000, replayed: 1_500 }, later: { found: 2, replayed: 2 } };
  const text = words(render(<ReportView tenant="acme" report={report({ replayed: 1502, former, out_of_time: true, skipped: { OUT_OF_TIME: 7 } })} />));
  has(text, 'time was up', 'answer they got back then', '1,500 of 12,000', '0 of 40', 'later', 'It was not its turn');
  assert.ok(text.indexOf('0 of 40') < text.indexOf('1,500 of 12,000'), 'the least covered comes first');
  hasNot(words(render(<ReportView tenant="acme" report={report({ replayed: 1 })} />)), 'time was up', 'answer they got back then');
});

test('a change of the rules that may permit more is marked and comes first', () => {
  const rules: RuleChange[] = [{ rule_id: 'large', kind: 'removed', text: '' }, { rule_id: 'limit', kind: 'changed', loosens: true, fields: [{ field: 'notify', after: 'ops' }], text: '' }];
  assert.deepEqual(bySeverity(rules).map((r) => r.rule_id), ['limit', 'large']);
  assert.equal(words(render(<ReportView tenant="acme" report={report({ rules })} />)).match(/May permit more/g)?.length, 1);
});

test('a change of a rule that this console does not know is shown in the words of the server', () => {
  has(words(render(<ReportView tenant="acme" report={report({ rules: [{ rule_id: 'r', kind: 'renamed' as never, text: 'It has another name.' }] })} />)), 'renamed', 'It has another name.');
});

test('a report without a replayed action says that it proves nothing', () => {
  const text = words(render(<ReportView tenant="acme" report={report({ skipped: { COUNTERS_MISSING: 4 } })} />));
  has(text, 'Not a single action could be replayed', 'The rules mean the same as those in use');
  hasNot(text, 'No replayed action gets a weaker answer');
});

test('shadow statistics in words, and the absence of any', () => {
  const stats = [{ hour: '2026-12-22T10:00:00Z', active_decision: 'deny', shadow_decision: 'allow', evaluations: 2 },
    { hour: '2026-12-22T10:00:00Z', active_decision: 'allow', shadow_decision: 'allow', evaluations: 1240 }];
  has(words(render(<ShadowView stats={stats} since="2026-12-22T10:00:00Z" />)), '1,242', '1,240', 'Would permit more', 'now denied');
  has(words(render(<ShadowView stats={[]} since="2026-12-22T10:00:00Z" />)), 'proves nothing');
});

const steps = (over: Partial<React.ComponentProps<typeof ReleaseSteps>> = {}, lang: Lang = 'en') => render(
  <ReleaseSteps release={release()} policy={policy()} me="omar" waiting={{ pending: 3, permitted: 2, quarantined: 1 }} busy={false} onStep={() => undefined} {...over} />, lang);
const button = (html: string, label: string) => {
  const found = html.match(new RegExp(`<button[^>]*>(?:(?!</button>).)*${label}(?:(?!</button>).)*</button>`))?.[0];
  assert.ok(found, `no button ${label}`);
  return found;
};

test('an author sees why somebody else has to approve', () => {
  const own = steps({ me: 'Nina' });
  has(words(own), 'You wrote this release, so another policy admin has to approve it', 'Copy link');
  assert.match(button(own, 'Approve'), / disabled=""/);
  assert.doesNotMatch(button(own, 'Start shadow'), / disabled=""/);
  assert.doesNotMatch(button(steps(), 'Approve'), / disabled=""/);
});

test('each step says what happens to how many waiting actions', () => {
  const activate = words(steps({ release: release({ state: 'APPROVED', reviewer: 'omar' }) }));
  has(activate, 'From then on these rules decide about refund_order', 'that this affects: 6', 'Waiting for approval: 3', 'Permitted but not sent yet: 2', 'In quarantine: 1',
    'Other tenants may use this tool too', 'this one is taken back');
  const back = words(steps({ release: release({ state: 'RETIRED' }), policy: policy({ policy_scope:'workspace', access: { tenants: ['acme'], callers: ['*'] } }), waiting: { pending: 0, permitted: 0, quarantined: 0 } }));
  has(back, 'No second person is needed', 'nothing has to be evaluated again');
  hasNot(back, 'Other tenants may use');
  has(words(steps()), 'Waiting actions of your tenant: 6. None of them changes.');
  has(words(steps({ release: release({ state: 'RETIRED', policy_version: 'v2-active' }) })), 'the same as those in use');
  has(words(steps({ release: release({ state: 'RETIRED' }), waiting: undefined })), 'could not be loaded');
});

test('what is no longer true is said before the server refuses', () => {
  has(words(steps({ policy: policy({ policy_version: 'v2-other' }) })), 'The policy in use has changed since the validation');
  has(words(steps({ shadowing: 'rel_7' })), 'is in shadow already: rel_7');
  has(words(steps({ now: Date.parse('2026-12-24T00:00:00Z') })), 'more than 24 hours old');
  hasNot(words(steps({ now: Date.parse('2026-12-22T12:00:00Z') })), 'more than 24 hours old');
});

test('an approval needs the acknowledgement of each finding, and a reason without shadow', () => {
  const findings = ['LOOSENED', 'NOTHING_REPLAYED'];
  const form = (over: Partial<PolicyRelease>) => steps({ initial: 'approve', release: release({ findings, report: report({ loosened: { total: 14 } }), ...over }) });
  const direct = form({});
  assert.equal(direct.match(/type="checkbox"/g)?.length, 2);
  has(words(direct), 'with a weaker answer: 14', 'the report proves nothing', 'This release was not in shadow', 'Reason (required)');
  assert.match(button(direct, 'Approve'), / disabled=""/);
  const clean = form({ state: 'SHADOW', findings: [] });
  hasNot(clean, 'type="checkbox"', 'This release was not in shadow');
  has(words(clean), 'Reason (optional)');
  assert.doesNotMatch(button(clean, 'Approve'), / disabled=""/);
});

test('every finding has to be acknowledged, also one that this console does not know', () => {
  const html = steps({ initial: 'approve', release: release({ state: 'SHADOW', findings: ['RULES_LOOSENED', 'PARTIAL', 'BRAND_NEW'] }) });
  assert.equal(html.match(/type="checkbox"/g)?.length, 3);
  has(words(html), 'the rules themselves permit more', 'only a part of the recent actions', 'BRAND_NEW');
  assert.match(button(html, 'Approve'), / disabled=""/);
});

test('the history of activations names files and releases', () => {
  const text = words(render(<ActivationHistory onSelect={() => undefined} policy={policy({ seq: 3 })} items={[
    { seq: 3, source: 'file', activated_by: 'ops', reason: 'outage', activated_at: '2026-12-22T10:00:00Z' },
    { seq: 2, source: 'console', release_id: 'rel_2', activated_by: 'nina', activated_at: '2026-12-21T10:00:00Z' }]} />));
  has(text, 'Policy file', 'in use', 'outage', 'rel_2', 'nina');
});

test('the errors of the server are explained for releases', () => {
  const say = (status: number, body: Record<string, unknown>) => explainReleaseError(new ApiError(status, String(body.detail || body.error), body), en, 'x');
  has(say(409, { error: 'policy_changed', current_seq: 4 }), 'Another activation came first', 'policy_changed');
  has(say(422, { error: 'policy_invalid', detail: 'rule "a": undeclared reference' }), 'undeclared reference');
  has(say(503, { error: 'policy_unavailable', trace_id: 'tr_1' }), 'tr_1');
  has(say(409, { error: 'validation_running' }), 'Another validation is running', 'validation_running');
  has(say(503, { error: 'policy_busy' }), 'Nothing was changed', 'in a few seconds');
  has(say(503, { error: 'temporarily_unavailable', trace_id: 'tr_2' }), 'Check the current state', 'tr_2');
  assert.equal(explainReleaseError(new Error(''), en, 'fallback'), 'fallback');
});

const event = (details: Record<string, unknown>, over: Partial<AuditEvent> = {}): AuditEvent => ({
  occurred_at: '2026-12-22T10:00:00Z', event_type: 'policy.reevaluated', tenant_id: 'acme', action_id: 'act_1', state: 'PENDING_APPROVAL', decision: 'approve',
  reason_code: 'LARGE', details, ...over,
});

test('an action shows both versions of the policy when it was evaluated again', () => {
  const events = [event({ from_version: 'v2-old', to_version: 'v2-mid', policy_seq: 1 }), event({}, { event_type: 'intent.created' }),
    event({ from_version: 'v2-mid', to_version: 'v2-new', policy_seq: 2, release_id: 'rel_5' })];
  assert.deepEqual(reevaluations(events).map((r) => [r.from, r.to, r.seq, r.releaseId]), [['v2-old', 'v2-mid', 1, ''], ['v2-mid', 'v2-new', 2, 'rel_5']]);
  const note = (state: string) => words(render(<ReevaluationNote events={events} intent={{ state } as IntentSummary} />));
  has(note('PENDING_APPROVAL'), 'v2-mid', 'v2-new', 'rel_5', 'LARGE', 'no longer count');
  hasNot(note('PENDING_APPROVAL'), 'v2-old');
  hasNot(note('SUCCEEDED'), 'no longer count');
  assert.equal(render(<ReevaluationNote events={[]} intent={{ state: 'SUCCEEDED' } as IntentSummary} />), '');
});

const leaves = (node: unknown, path = ''): [string, string][] => (typeof node === 'string' ? [[path, node]]
  : Object.entries(node as object).flatMap(([key, value]) => leaves(value, `${path}.${key}`)));

test('every language fills in the same values', () => {
  const names = (text: string) => [...new Set(text.match(/\{\w+\}/g) || [])].sort().join();
  const english = new Map(leaves(en));
  for (const [lang, dictionary] of Object.entries({ zh, ja, ko })) {
    for (const [path, text] of leaves(dictionary)) assert.equal(names(text), names(english.get(path) || ''), `${lang}${path}`);
  }
});

test('nothing about releases is left to fill in, in any language', () => {
  const rules: RuleChange[] = [
    { rule_id: 'a', kind: 'added', fields: [{ field: 'decision', after: 'approve' }, { field: 'approval_route', after: 'finance' }], reads: ['x'], text: '' },
    { rule_id: 'b', kind: 'added', fields: [{ field: 'decision', after: 'deny' }], text: '' },
    { rule_id: 'c', kind: 'removed', fields: [{ field: 'decision', before: 'quarantine' }], text: '' },
    { rule_id: 'd', kind: 'changed', fields: [{ field: 'decision', before: 'allow', after: 'deny' }, { field: 'condition', before: 'a', after: 'b' }, { field: 'require', after: 'f' }], reads: ['x'], read_before: ['y'], text: '' },
    { rule_id: 'e', kind: 'changed', fields: [{ field: 'approval_route', before: 'a', after: 'b' }, { field: 'disallow_self_approval', before: 'false', after: 'true' },
      { field: 'reason_code', before: 'A', after: 'B' }, { field: 'notify', before: 'x' }], text: '' },
    { kind: 'reordered', text: '' },
  ];
  const change = { total: 2, pairs: { 'deny to allow': 2 }, examples: [example({ loosened: ['quarantine_rule:q', 'odd:thing'] })] };
  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    const states = (['DRAFT', 'VALIDATED', 'SHADOW', 'APPROVED', 'RETIRED'] as const).flatMap((state) => [undefined, ...nextSteps({ state })].map((initial) =>
      steps({ release: release({ state, findings: ['LOOSENED'] }), initial }, lang)));
    const html = states.join('') + render(<>
      <PolicySource policy={policy({ source: 'console', seq: 2, release_id: 'rel_1', unavailable: true, file_ignored: true })} admin />
      <ReportView tenant="acme" report={report({ replayed: 9, from: '2026-12-20T00:00:00Z', to: '2026-12-22T00:00:00Z', loosened: change, tightened: change, relabeled: change, unchanged: { deny: 3 }, skipped: { TIMEOUT: 1 }, rules })} />
      <ShadowView stats={[{ hour: '', active_decision: 'deny', shadow_decision: 'allow', evaluations: 2 }]} since="2026-12-20T00:00:00Z" />
      <ReevaluationNote events={[event({ from_version: 'a', to_version: 'b', policy_seq: 2 })]} intent={{ state: 'PENDING_APPROVAL' } as IntentSummary} />
    </>, lang);
    assert.doesNotMatch(html, /\{\w+\}|undefined|NaN/, lang);
  }
});
