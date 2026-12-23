import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { findings, together } from '../src/checks';
import { ActionChecks, BundleSettings } from '../src/components/Checks';
import { I18nProvider, type Lang } from '../src/i18n';
import { en } from '../src/i18n/en';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import type { ActivePolicy, Inspection, IntentDetailResponse, IntentSummary, LimitUse } from '../src/types';

const report = (over: Partial<Inspection> = {}): Inspection => ({
  statement: 'UPDATE', has_where: true, where_is_constant: false, has_limit: false, has_subquery: false, locks_rows: false,
  tables: ['orders'], functions: [], bound_columns: ['id'], ...over,
});
const use = (over: Partial<LimitUse> = {}): LimitUse => ({
  name: 'actor_day_amount', dimension: 'actor', window: 'day', principal: 'user/alice', window_start: '2026-12-21T16:00:00Z',
  amount: 680, before: 499, state: 'held', ...over,
});
const detail = (over: Partial<IntentDetailResponse>): IntentDetailResponse => ({ intent: {} as IntentSummary, approval_grants: [], ...over });
const policy = (over: Partial<ActivePolicy>): ActivePolicy => ({
  tool: 'refund_order', tool_version: '1', target_type: 'order', policy_path: 'p', policy_version: 'v2-1', rule_count: 1, rules: [], yaml: '', ...over,
});

function render(node: React.ReactNode, lang: Lang = 'en'): string {
  Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
  return renderToStaticMarkup(<I18nProvider>{node}</I18nProvider>);
}
const words = (html: string) => html.replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"').replace(/\s+/g, ' ');

const keys = (over: Partial<Inspection>) => findings(report(over)).map(f => f.key);

test('the findings say which rows a statement can touch', () => {
  assert.deepEqual(keys({}), ['rowsNamed']);
  assert.deepEqual(keys({ bound_columns: [] }), ['rowsOpen']);
  assert.deepEqual(keys({ has_where: false, bound_columns: [], has_limit: true }), ['noWhere', 'limited']);
  assert.deepEqual(keys({ where_is_constant: true, bound_columns: [], statement: 'DELETE' }), ['whereConstant']);
  assert.deepEqual(keys({ bound_columns: [], has_subquery: true, locks_rows: true, statement: 'SELECT' }), ['rowsOpen', 'otherQuery', 'locksRows']);
});

test('an INSERT or a definition has no WHERE that could be missing', () => {
  for (const statement of ['INSERT', 'REPLACE', 'CREATE_TABLE', 'TRUNCATE_TABLE']) {
    assert.deepEqual(keys({ statement, has_where: false, bound_columns: [], tables: [] }), [], statement);
  }
  assert.deepEqual(keys({ statement: 'INSERT', has_where: false, bound_columns: [], has_subquery: true }), ['otherQuery']);
});

test('sums that JavaScript cannot represent are marked', () => {
  assert.equal(together(use()), '1,179');
  assert.equal(together(use({ before: 9007199254740991, amount: 2 })), '≈ 9,007,199,254,740,992');
});

test('an action without limits and inspection shows nothing new', () => {
  assert.equal(render(<ActionChecks detail={detail({})} />), '');
  assert.equal(render(<ActionChecks detail={detail({ limits: [] })} />), '');
  assert.equal(render(<BundleSettings policy={policy({})} />), '');
});

test('the limits of an action: earlier sum, amount, window and state', () => {
  const text = words(render(<ActionChecks detail={detail({ limits: [use()] })} />));
  for (const part of ['actor_day_amount', 'user/alice', '499', '680', '1,179', 'Reserved', 'One day']) {
    assert.ok(text.includes(part), `${part} is missing in: ${text}`);
  }
  assert.ok(!text.includes('SQL'));
  assert.ok(words(render(<ActionChecks detail={detail({ limits: [use({ state: 'released' })] })} />)).includes('Not counted'));
});

test('values of a newer server are shown as they are', () => {
  const odd = detail({ limits: [use({ state: 'parked' as never, window: 'week' as never, dimension: 'team' as never })],
    inspection: { ...report({ statement: 'MERGE' }), tables: null, functions: undefined, bound_columns: null } as never });
  const text = words(render(<ActionChecks detail={odd} />));
  for (const part of ['parked', 'week', 'team', 'MERGE']) assert.ok(text.includes(part), `${part} is missing in: ${text}`);
});

test('the inspection is told in words', () => {
  const text = words(render(<ActionChecks detail={detail({ inspection: report({ has_where: false, bound_columns: [], functions: ['lower'] }) })} />));
  for (const part of ['UPDATE', 'orders', 'lower', 'no WHERE clause']) assert.ok(text.includes(part), `${part} is missing in: ${text}`);
});

test('the settings of a bundle', () => {
  const text = words(render(<BundleSettings policy={policy({
    limits: [{ name: 'actor_day_amount', dimension: 'actor', window: 'day', sum: 'arguments.amount', timezone: 'Asia/Shanghai' },
      { name: 'tenant_hour', dimension: 'tenant', window: 'hour' }],
    inspect: { kind: 'sql/mysql', argument: 'sql', allow_statements: ['DELETE', 'UPDATE'], allow_tables: ['orders'] },
    access: { tenants: ['*'], callers: ['support-agent'] }, facts_protocol: 'facts/v2', executor_protocol: 'exec/v2',
  })} />));
  for (const part of ['Tenants all', 'support-agent', 'usage["actor_day_amount"]', 'amount', 'Asia/Shanghai', 'usage["tenant_hour"]', 'UTC', 'DELETE', 'orders',
    'facts/v2', 'exec/v2']) {
    assert.ok(text.includes(part), `${part} is missing in: ${text}`);
  }
});

test('callers of a shared tool are only counted, and the approval rules are told', () => {
  const settings = (over: Partial<ActivePolicy>) => words(render(<BundleSettings policy={policy(over)} />));
  const strict = settings({ access: { tenants: ['t1'], caller_count: 3 }, approval: { distinct_approvers: true, allow_self_approval: false } });
  for (const part of ['3, not named', 'No one may approve their own action', 'Each route needs a different person']) assert.ok(strict.includes(part), `${part} is missing in: ${strict}`);
  const loose = settings({ access: { tenants: ['t1'], callers: ['bot'] }, approval: { distinct_approvers: false, allow_self_approval: true } });
  assert.ok(loose.includes('The rules decide whether') && !loose.includes('different person') && !loose.includes('not named'), loose);
});

test('an invalidated permit is explained in every language', () => {
  for (const lang of [en, zh, ja, ko]) {
    const { PERMIT_INVALIDATED: permit, APPROVAL_INVALIDATED: approval, QUARANTINE_RELEASE_INVALIDATED: release } = lang.execution.reasons;
    assert.equal(new Set([permit, approval, release]).size, 3);
  }
});

test('nothing is left to fill in, in any language', () => {
  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    const html = render(<>
      <ActionChecks detail={detail({ limits: [use(), use({ window: 'hour', state: 'settled' })], inspection: report({ has_subquery: true }) })} />
      <BundleSettings policy={policy({ limits: [{ name: 'a', dimension: 'actor', window: 'day', sum: 'arguments.amount' }, { name: 'b', dimension: 'target', window: 'hour' }],
        inspect: { kind: 'sql/mysql', argument: 'sql', allow_statements: ['SELECT'] }, access: { tenants: ['t1'], caller_count: 2 }, approval: { distinct_approvers: true, allow_self_approval: false } })} />
    </>, lang);
    assert.doesNotMatch(html, /\{\w+\}|undefined/, lang);
    assert.ok(html.includes('usage['), lang);
  }
});
