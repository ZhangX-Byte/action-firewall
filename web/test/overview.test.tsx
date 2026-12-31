import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { api } from '../src/api';
import { AuthProvider } from '../src/AuthContext';
import { localizeScenarioTitle, NewAction } from '../src/components/GateForm';
import { HandOver } from '../src/components/People';
import { I18nProvider, type Lang } from '../src/i18n';
import { useCatalog } from '../src/i18n/catalog';
import { GOVERNANCE } from '../src/i18n/governance';
import { buildScenarioBuckets, canReviewerActNow, inboxLinkForIntent } from '../src/pages/Overview';
import { scenarioTitlesForTool, ungroupedActionsOf } from '../src/pages/Scenarios';
import { queueTotal } from '../src/queue';
import type { ActionSummary, ApproverIdentity, IntentSummary, RouteView, Scenario } from '../src/types';

const sampleActions: ActionSummary[] = [
  { tool: 'execute_sql', tool_version: '1', target_type: 'database', loaded: true, rule_count: 7, watch_count: 3 },
  { tool: 'merge_pull_request', tool_version: '1', target_type: 'pull_request', loaded: true, rule_count: 6, watch_count: 2 },
  { tool: 'refund_order', tool_version: '1', target_type: 'order', loaded: true, rule_count: 7, watch_count: 2 },
];

const labels = {
  engineering: '研发与运维',
  payments: '交易与财务',
  other: '未归入场景的动作',
  allLoaded: '已接入的业务动作',
};

test('overview and combined Inbox tabs use the same pending and exception counts', () => {
  const counts = { actionable_by_me: 3, waiting_others: 5, quarantined: 2, unknown: 1, all: 65 };
  assert.equal(queueTotal(counts, 'attention'), 11);
  assert.equal(queueTotal(counts, 'exceptions'), 3);
  assert.equal(queueTotal(counts, 'all'), 65);
  assert.equal(queueTotal(counts, 'actionable_by_me'), 3);
  assert.equal(queueTotal({ ...counts, quarantined: 0, unknown: 0 }, 'attention'), 8);
});

test('overview requests pending records directly and Inbox sends scenario with search and page offset', async () => {
  const previous = globalThis.fetch;
  const requests: URL[] = [];
  const signals: AbortSignal[] = [];
  const ctrl = new AbortController();
  globalThis.fetch = async (path, options) => {
    assert.ok(options?.signal && !options.signal.aborted);
    signals.push(options.signal);
    requests.push(new URL(String(path), 'https://console.test'));
    return Response.json({ items: [] });
  };
  try {
    await api.overview('', ctrl.signal);
    await api.queue('', 'attention', 'order 2', '', 40, ctrl.signal, '', 'sc_finance');
    await api.queue('', 'exceptions', '', '', 0, ctrl.signal, '', '__unassigned__');
    await api.queue('', 'all', '', 'refund_order', 0, ctrl.signal);
    assert.equal(requests.length, 4);
    ctrl.abort();
    assert.ok(signals.every(s => s.aborted && s.reason === ctrl.signal.reason));
    assert.ok(requests.every((url) => url.pathname === '/api/v1/intents'));
    const [overview, scenario, standalone, tool] = requests.map((url) => url.searchParams);
    assert.equal(overview.get('view'), 'attention');
    assert.equal(overview.get('overview'), '1');
    assert.equal(overview.get('include'), 'action');
    assert.equal(scenario.get('scenario_id'), 'sc_finance');
    assert.equal(scenario.get('q'), 'order 2');
    assert.equal(scenario.get('offset'), '40');
    assert.equal(scenario.has('overview'), false);
    assert.equal(standalone.get('view'), 'exceptions');
    assert.equal(standalone.get('scenario_id'), '__unassigned__');
    assert.equal(tool.has('scenario_id'), false);
    assert.equal(tool.get('tool_name'), 'refund_order');
  } finally {
    globalThis.fetch = previous;
  }
});

test('buildScenarioBuckets groups actions by scenario and places unassigned actions in fallback group', () => {
  const scenarios: Scenario[] = [
    { id: 'sc_demo_eng_123', name: 'Engineering & Operations', description: '', tools: ['execute_sql', 'merge_pull_request'] },
  ];
  const buckets = buildScenarioBuckets(scenarios, sampleActions, true, labels);
  assert.equal(buckets.length, 2);
  assert.equal(buckets[0].title, '研发与运维');
  assert.deepEqual(buckets[0].tools, ['execute_sql', 'merge_pull_request']);
  assert.equal(buckets[1].title, '未归入场景的动作');
  assert.deepEqual(buckets[1].tools, ['refund_order']);
});

test('buildScenarioBuckets falls back cleanly to all registered actions when zero scenarios are configured', () => {
  const buckets = buildScenarioBuckets([], sampleActions, false, labels);
  assert.equal(buckets.length, 1);
  assert.equal(buckets[0].title, '已接入的业务动作');
  assert.deepEqual(buckets[0].tools, ['execute_sql', 'merge_pull_request', 'refund_order']);
});

test('canReviewerActNow and inboxLinkForIntent respect role rights, four-eyes, and queue tabs', () => {
  const bob: ApproverIdentity = {
    approver_id: 'user_bob',
    tenant_id: 'tenant_company',
    allowed_routes: ['tech_lead'],
    can_manage: true,
  };
  const alice: ApproverIdentity = {
    approver_id: 'user_alice',
    tenant_id: 'tenant_company',
    allowed_routes: ['tech_lead'],
    can_manage: true,
  };

  const pendingSql = {
    action_id: 'act_sql_1',
    actor_id: 'user_alice',
    tool_name: 'execute_sql',
    state: 'PENDING_APPROVAL',
    required_routes: ['tech_lead'],
    routes: [{ route_id: 'tech_lead', status: 'open', may_approve: true, own_right: true, may_reassign: true }],
  } as unknown as IntentSummary;

  assert.equal(canReviewerActNow(pendingSql, bob), true);
  assert.equal(canReviewerActNow({ ...pendingSql, routes: [] }, bob), false);
  assert.equal(inboxLinkForIntent(pendingSql, true), '/inbox?view=actionable_by_me&action_id=act_sql_1');
  assert.equal(inboxLinkForIntent(pendingSql, false), '/inbox?view=waiting_others&action_id=act_sql_1');

  const unknownOrder = {
    action_id: 'act_unk_1',
    actor_id: 'user_alice',
    tool_name: 'refund_order',
    state: 'UNKNOWN',
    required_routes: [],
  } as unknown as IntentSummary;

  assert.equal(canReviewerActNow(unknownOrder, bob), true);
  assert.equal(canReviewerActNow(unknownOrder, { ...bob, can_manage: false }), false);
  // Four-eyes: requester cannot reconcile their own UNKNOWN intent
  assert.equal(canReviewerActNow(unknownOrder, alice), false);
  assert.equal(inboxLinkForIntent(unknownOrder, true), '/inbox?view=unknown&action_id=act_unk_1');

  const quarantinedSql = {
    action_id: 'act_quar_1',
    actor_id: 'user_alice',
    tool_name: 'execute_sql',
    state: 'QUARANTINED',
    required_routes: [],
  } as unknown as IntentSummary;

  assert.equal(canReviewerActNow(quarantinedSql, bob), true);
  assert.equal(canReviewerActNow(quarantinedSql, alice), false);
  assert.equal(inboxLinkForIntent(quarantinedSql, true), '/inbox?view=quarantined&action_id=act_quar_1');
});

test('ungroupedActionsOf and scenarioTitlesForTool support optional scenarios and standalone actions', () => {
  const scenarios: Scenario[] = [
    { id: 'sc_demo_eng_abc', name: 'Engineering & Operations', description: '', tools: ['execute_sql'] },
    { id: 'sc_custom_1', name: 'Core Ops', description: '', tools: ['execute_sql', 'merge_pull_request'] },
  ];

  // refund_order is standalone (not in any scenario)
  assert.deepEqual(
    ungroupedActionsOf(scenarios, sampleActions).map((a) => a.tool),
    ['refund_order'],
  );
  // Zero scenarios: all registered actions work standalone and appear in ungrouped list
  assert.deepEqual(
    ungroupedActionsOf([], sampleActions).map((a) => a.tool),
    ['execute_sql', 'merge_pull_request', 'refund_order'],
  );

  function Probe({ lang, demoMode }: { lang: Lang; demoMode: boolean }) {
    const cat = useCatalog();
    return (
      <span>
        {localizeScenarioTitle(scenarios[0], demoMode, cat)}|
        {scenarioTitlesForTool('execute_sql', scenarios, demoMode, cat).join(',')}|
        {scenarioTitlesForTool('refund_order', scenarios, demoMode, cat).join(',')}
      </span>
    );
  }

  const renderProbe = (lang: Lang, demoMode: boolean) => {
    Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
    return renderToStaticMarkup(
      <I18nProvider>
        <Probe lang={lang} demoMode={demoMode} />
      </I18nProvider>,
    ).replace(/<[^>]+>/g, '');
  };

  assert.equal(renderProbe('zh', true), '研发与运维|研发与运维,Core Ops|');
  assert.equal(renderProbe('ja', true), '開発・運用|開発・運用,Core Ops|');
  assert.equal(renderProbe('ko', true), '개발 및 운영|개발 및 운영,Core Ops|');
  // Outside demo mode, exact user-authored English scenario name is preserved verbatim
  assert.equal(renderProbe('zh', false), 'Engineering &amp; Operations|Engineering &amp; Operations,Core Ops|');
});

test('HandOver bare mode and NewAction optional scenario selector render across all 4 locales', () => {
  const sampleIntent = {
    action_id: 'act_hand_1',
    actor_id: 'user_alice',
    tool_name: 'refund_order',
    state: 'PENDING_APPROVAL',
    expires_at: '2026-12-30T10:00:00Z',
    required_routes: ['finance'],
  } as unknown as IntentSummary;
  const routes: RouteView[] = [
    { route_id: 'finance', status: 'open', may_approve: true, own_right: true, may_reassign: true },
  ];

  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    Object.assign(globalThis, {
      localStorage: { getItem: () => lang, setItem: () => undefined },
      sessionStorage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined },
    });
    const html = renderToStaticMarkup(
      <MemoryRouter>
        <I18nProvider>
          <AuthProvider>
            <HandOver intent={sampleIntent} routes={routes} disabled={false} bare onSend={() => undefined} />
            <NewAction quiet scenarios={[]} onCreated={() => undefined} />
          </AuthProvider>
        </I18nProvider>
      </MemoryRouter>,
    );
    assert.ok(!html.includes('<details'), `bare HandOver should not wrap in <details> (${lang})`);
    assert.ok(html.includes('panel'), `bare HandOver should render panel container (${lang})`);
    assert.ok(html.includes('<dialog'), `NewAction should render dialog (${lang})`);
    assert.ok(GOVERNANCE[lang].scenarioUx.standaloneBadge.length > 0);
  }
});
