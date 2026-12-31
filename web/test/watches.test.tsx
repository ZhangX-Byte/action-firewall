import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { api, ApiError } from '../src/api';
import { NotificationPreviewCard } from '../src/components/NotificationPreview';
import { AlertDeliveryBadge, WatchSeverityBadge, watchDraft } from '../src/components/WatchBuilder';
import {
  applyAlertReadTransition,
  openAlertRequest,
  shouldAcceptAlertsPoll,
  type AlertNavigationGuard,
  type AlertsListState,
} from '../src/pages/Alerts';
import { fill, I18nProvider, type Lang } from '../src/i18n';
import { en } from '../src/i18n/en';
import { explainError } from '../src/i18n/explain';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import type { AlertNotifyStatus, StepNotificationGroup, TenantWatchView, WatchSeverity } from '../src/types';
import { editableWatches, serializeWatchesYAML, slugifyWatchId } from '../src/watches';
import { mergeRuleYAML } from '../src/ruleYaml';
import { parse } from 'yaml';

test('unsafe mandatory watch extraction is read-only, preserves source and recovers on reload', () => {
  const source = `tool: {name: credit, version: "1"}
watches:
  - {id: platform, mandatory: true, severity: high, condition: &expr 'true', name: Platform}
  - {id: local, name: Local, severity: warning, condition: *expr} # retain
`;
  const rules = parse(source).watches;
  const view = {tool:'credit', tool_version:'1', source:'file', rules, mandatory_rules:[rules[0]], watches_yaml:source} as TenantWatchView;
  const safe = source.replace('&expr ', '').replace('*expr', "'true'");
  for (const text of [source, safe.replace('id: local', 'id: another')]) {
    const draft = watchDraft({...view, watches_yaml:text});
    assert.equal(draft.readOnly, true);
    assert.equal(draft.text, text);
    assert.deepEqual(draft.rules.map(r => r.id), ['local']);
  }
  const fixed = watchDraft({...view, watches_yaml:safe});
  assert.equal(fixed.readOnly, false);
  assert.deepEqual(parse(fixed.text).watches, [rules[1]]);
  assert.match(fixed.text, /# retain/);
  assert.equal(view.rules.length, 2);
});

test('watch edits preserve unrelated comments, notification settings and raw CEL, excluding inherited rules', () => {
  const source = `tool: {name: credit, version: "1"}
watches:
  - {id: platform, mandatory: true, severity: high, condition: 'true', name: Platform}
  - id: old # retain
    name: Original
    severity: warning
    condition: 'facts["risk"] == true'
    notify: [{channel: ops, include_summary: true}]
`;
  const rows = parse(source).watches;
  const serialize = (rules: typeof rows) => serializeWatchesYAML({toolName:'credit',toolVersion:'1',rules});
  const ordinary = editableWatches(rows);
  const draft = mergeRuleYAML(source,'watches',rows,ordinary,serialize);
  const next = [{...ordinary[0],id:'new',name:'Added'},...ordinary];
  const edited = mergeRuleYAML(draft,'watches',ordinary,next,serialize);
  assert.ok(edited.includes('# retain'));
  assert.ok(!edited.includes('platform'));
  assert.deepEqual(parse(edited).watches[1],rows[1]);
});

function render(node: React.ReactNode, lang: Lang = 'en'): string {
  Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
  return renderToStaticMarkup(
    <MemoryRouter>
      <I18nProvider>{node}</I18nProvider>
    </MemoryRouter>,
  );
}

test('Visual Watch Builder retains server-compiled CEL, targets and keywords but never edits inherited rules', () => {
  const condition = `facts["environment"] == "prod" &&
  action.arguments["sql"] != "SELECT 'a:b' #1"`;
  const rules = editableWatches([
    { id: 'platform', name: 'Locked', mandatory: true, severity: 'critical' },
    {
      id: 'tenant-prod-hotfix', name: 'Urgent Prod Hotfix', severity: 'high',
      fields: ['action.arguments.sql', 'action.intent_summary'],
      match_mode: 'word', keyword_operator: 'all', keywords: ['hotfix', 'urgent'], condition,
      notify: [{channel: 'team-db-alerts', include_summary: true}, {channel: 'security-team', include_summary: false}],
    },
    { id: 'info-audit-note', name: 'Info Console Marker', severity: 'info', fields: ['action.intent_summary'], keywords: ['backfill', 'migration'] },
  ]);
  assert.equal(rules.length, 2);
  const yaml = serializeWatchesYAML({toolName: 'execute_sql', toolVersion: '1.0', rules});
  assert.ok(!yaml.includes('platform'));
  assert.ok(!yaml.includes('mandatory: true'));
  assert.ok(yaml.includes('match_mode: word'));
  assert.ok(yaml.includes('keyword_operator: all'));
  assert.ok(yaml.includes('- "migration"'));
  assert.ok(yaml.includes('channel: team-db-alerts\n        include_summary: true'));
  assert.ok(yaml.includes('channel: security-team\n        include_summary: false'));
  assert.equal(JSON.parse(yaml.split('    condition: ')[1].split('\n')[0]), condition);
});

test('Incomplete keyword filters remain visible to the strict compiler instead of becoming a broader CEL-only rule', () => {
  for (const filter of [{fields: ['action.intent_summary']}, {keywords: ['urgent']}]) {
    const yaml = serializeWatchesYAML({toolName:'refund_order', toolVersion:'1', rules:[
      {id:'w', name:'Test', severity:'high', condition:'true', ...filter},
    ]});
    assert.ok(yaml.includes('fields' in filter ? 'action.intent_summary' : 'urgent'));
  }
});

test('info severity never serializes external notify channels, and slugifyWatchId produces valid IDs', () => {
  const yaml = serializeWatchesYAML({
    toolName: 'refund_order',
    toolVersion: '1.0',
    rules: [
      {
        id: slugifyWatchId('VIP Chargeback Escalation!', 1),
        name: 'VIP Chargeback Escalation!',
        severity: 'info',
        fields: ['action.intent_summary'],
        keywords: ['chargeback'],
        notify: [{ channel: 'finance-ops-alerts', include_summary: true }],
      },
    ],
  });
  assert.ok(yaml.includes('id: vip-chargeback-escalation'));
  assert.ok(!yaml.includes('finance-ops-alerts'), 'info severity must strip notify targets');
  assert.equal(slugifyWatchId('纯中文标题', 3), 'watch-rule-3');
});

test('Watch API endpoints encode tool names and Replay/Publish payloads accurately', async () => {
  const sent: Array<{ url: string; method: string; body: unknown }> = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    sent.push({
      url,
      method: init?.method || 'GET',
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    return new Response(JSON.stringify({ ok: true, counts: { total: 0, unread_total: 0, unread_high_critical: 0 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;
  try {
    await api.alerts('tok', { severity: 'high', notify_status: 'PREVIEW', unread_only: true, q: 'hotfix', limit: 20, offset: 0 });
    await api.markAlertRead('tok', 'walt_123');
    await api.markAlertsRead('tok', { all: true });
    await api.watch('tok', 'db/sql');
    await api.validateWatch('tok', 'db/sql', 'version: v1\n');
    await api.replayWatch('tok', 'db/sql', { watches_yaml: 'version: v1\n', source: 'history' });
    await api.useWatchFile('tok', 'db/sql', { expected_seq: 2, reason: 'revert' });
  } finally {
    globalThis.fetch = original;
  }

  assert.equal(sent[0].url, '/api/v1/alerts?severity=high&notify_status=PREVIEW&unread_only=1&q=hotfix&limit=20');
  assert.equal(sent[1].url, '/api/v1/alerts/walt_123/read');
  assert.equal(sent[1].method, 'POST');
  assert.deepEqual(sent[2], { url: '/api/v1/alerts/read', method: 'POST', body: { all: true } });
  assert.equal(sent[3].url, '/api/v1/watches/db%2Fsql');
  assert.equal(sent[4].url, '/api/v1/watches/db%2Fsql/validate');
  assert.deepEqual(sent[5], {
    url: '/api/v1/watches/db%2Fsql/replay',
    method: 'POST',
    body: { watches_yaml: 'version: v1\n', source: 'history' },
  });
  assert.deepEqual(sent[6], {
    url: '/api/v1/watches/db%2Fsql/use-file',
    method: 'POST',
    body: { expected_seq: 2, reason: 'revert' },
  });
});

test('Watch badges, preview titles, and error codes render cleanly across all 4 languages', () => {
  const severities: WatchSeverity[] = ['critical', 'high', 'warning', 'info'];
  const statuses: AlertNotifyStatus[] = ['NONE', 'PENDING', 'NOTIFIED', 'PARTIAL', 'FAILED', 'SUPPRESSED', 'PREVIEW'];
  const sampleGroup: StepNotificationGroup = {
    channel_id: 'security-team',
    previews: [
      {
        platform: 'feishu',
        title: '[Action Firewall Watch · HIGH] execute_sql -> PENDING_APPROVAL',
        markdown:
          '### [Action Firewall Watch · HIGH] execute_sql -> PENDING_APPROVAL\n- **Action ID**: `act_1`\n- **At submitted**: `APPROVE` -> `PENDING_APPROVAL`\n- **Matched Watches**: `Prod Delete Watch (high)`\n',
        payload: { msg_type: 'interactive' },
      },
    ],
  };

  const dicts = { en, zh, ja, ko } as const;
  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    const d = dicts[lang];
    const html = render(
      <div>
        {severities.map((s) => (
          <WatchSeverityBadge key={s} severity={s} />
        ))}
        {statuses.map((st) => (
          <AlertDeliveryBadge key={st} status={st} />
        ))}
        <NotificationPreviewCard title={d.watches.watchPreviewTitle} groups={[sampleGroup]} />
      </div>,
      lang,
    );
    assert.ok(html.includes(d.watches.watchPreviewTitle), `missing watchPreviewTitle in ${lang}`);
    assert.doesNotMatch(html, /\{\w+\}|undefined|NaN/, `unfilled template in ${lang}`);

    for (const code of ['watch_admin_required', 'watch_head_moved', 'report_mismatch', 'interference_detected'] as const) {
      const msg = explainError(new ApiError(403, code, { error: code }), d, 'fallback');
      assert.ok(msg.includes(code), `${lang} ${code}: ${msg}`);
    }
    const diag = explainError(
      new ApiError(422, 'watch rule "r1": unknown field', { error: 'watch_invalid', detail: 'watch rule "r1": unknown field' }),
      d,
      'fallback',
    );
    assert.ok(diag.includes('watch rule "r1": unknown field') && diag.includes('watch_invalid'), diag);
  }
});

test('P2-3 openAlertRequest auto-marks unread alerts, deduplicates clicks, ignores stale account switches, and still opens on error', async () => {
  const sampleCounts = {
    total: 4,
    unread_total: 2,
    unread_high_critical: 1,
    by_severity: { critical: 1, high: 1, warning: 1, info: 1 },
    unread_by_severity: { critical: 0, high: 1, warning: 1, info: 0 },
  };

  // 1. Happy path: unread alert triggers POST /read, updates counts & badge, and navigates.
  let markedCalls = 0;
  let badgeRefreshes = 0;
  let markedCounts: typeof sampleCounts | null = null;
  const navigated: string[] = [];
  const inFlight = new Set<string>();
  await openAlertRequest({
    token: 'bob-tok',
    alert: { alert_id: 'walt_1', action_id: 'act_1', read: false },
    inFlight,
    isCurrent: () => true,
    onMarked: (c) => { markedCounts = c; },
    refreshBadge: () => { badgeRefreshes++; },
    navigate: (to) => { navigated.push(to); },
    markFn: async () => {
      markedCalls++;
      return { counts: sampleCounts };
    },
  });
  assert.equal(markedCalls, 1);
  assert.equal(badgeRefreshes, 1);
  assert.deepEqual(markedCounts, sampleCounts);
  assert.deepEqual(navigated, ['/inbox?view=all&action_id=act_1']);

  // 2. API failure: MUST NOT falsely update counts or badge, MUST STILL navigate to request.
  let failMarked = 0;
  let failBadge = 0;
  const failNav: string[] = [];
  await openAlertRequest({
    token: 'bob-tok',
    alert: { alert_id: 'walt_2', action_id: 'act_2', read: false },
    inFlight: new Set<string>(),
    isCurrent: () => true,
    onMarked: () => { failMarked++; },
    refreshBadge: () => { failBadge++; },
    navigate: (to) => { failNav.push(to); },
    markFn: async () => {
      throw new ApiError(503, 'temporarily_unavailable');
    },
  });
  assert.equal(failMarked, 0, 'must not mark read on API failure');
  assert.equal(failBadge, 0, 'must not decrement badge on API failure');
  assert.deepEqual(failNav, ['/inbox?view=all&action_id=act_2']);

  // 3. Stale account switch: navigation fires immediately for active click,
  //    then response arriving after identity switch updates NOTHING (no mark, no badge, no second nav).
  let staleMarked = 0;
  let staleBadge = 0;
  const staleNav: string[] = [];
  let current = true;
  await openAlertRequest({
    token: 'bob-tok',
    alert: { alert_id: 'walt_3', action_id: 'act_3', read: false },
    inFlight: new Set<string>(),
    isCurrent: () => current,
    onMarked: () => { staleMarked++; },
    refreshBadge: () => { staleBadge++; },
    navigate: (to) => { staleNav.push(to); },
    markFn: async () => {
      current = false; // User switched to Alice before response arrived.
      return { counts: sampleCounts };
    },
  });
  assert.equal(staleMarked, 0);
  assert.equal(staleBadge, 0);
  assert.deepEqual(staleNav, ['/inbox?view=all&action_id=act_3']);

  // 4. Rapid double-click deduplication: second call while inFlight does not send duplicate POST or duplicate navigation.
  let dupCalls = 0;
  const dupNav: string[] = [];
  let release!: () => void;
  const barrier = new Promise<void>((r) => { release = r; });
  const sharedFlight = new Set<string>();
  const navGuard: AlertNavigationGuard = { lastTarget: '' };
  const p1 = openAlertRequest({
    token: 'bob-tok',
    alert: { alert_id: 'walt_4', action_id: 'act_4', read: false },
    inFlight: sharedFlight,
    isCurrent: () => true,
    navGuard,
    onMarked: () => undefined,
    refreshBadge: () => undefined,
    navigate: (to) => { dupNav.push(to); },
    markFn: async () => {
      dupCalls++;
      await barrier;
      return { counts: sampleCounts };
    },
  });
  const p2 = openAlertRequest({
    token: 'bob-tok',
    alert: { alert_id: 'walt_4', action_id: 'act_4', read: false },
    inFlight: sharedFlight,
    isCurrent: () => true,
    navGuard,
    onMarked: () => undefined,
    refreshBadge: () => undefined,
    navigate: (to) => { dupNav.push(to); },
    markFn: async () => {
      dupCalls++;
      return { counts: sampleCounts };
    },
  });
  release();
  await Promise.all([p1, p2]);
  assert.equal(dupCalls, 1, 'rapid double-click must deduplicate markAlertRead');
  assert.equal(dupNav.length, 1, 'rapid double-click must deduplicate navigation');
});

test('P2-1 rapid click A->B (both return orders), double-click C, hanging/500 API, switch/unmount, poll race, pagination, and StrictMode', async () => {
  const sampleCounts = {
    total: 3,
    unread_total: 2,
    unread_high_critical: 1,
    by_severity: { critical: 0, high: 1, warning: 2, info: 0 },
    unread_by_severity: { critical: 0, high: 1, warning: 1, info: 0 },
  };

  // 1. Click A -> B, B returns BEFORE A -> final navigation target MUST remain B (never jump back to A).
  {
    let resolveA!: () => void;
    let resolveB!: () => void;
    const barrierA = new Promise<void>((r) => { resolveA = r; });
    const barrierB = new Promise<void>((r) => { resolveB = r; });
    const navOrder: string[] = [];
    const inFlight = new Set<string>();
    const navGuard: AlertNavigationGuard = { lastTarget: '' };
    const pA = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_A', action_id: 'request_A', read: false },
      inFlight,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navOrder.push(to); },
      markFn: async () => { await barrierA; return { counts: sampleCounts }; },
    });
    const pB = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_B', action_id: 'request_B', read: false },
      inFlight,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navOrder.push(to); },
      markFn: async () => { await barrierB; return { counts: sampleCounts }; },
    });
    // Navigation already happened synchronously in user click order A -> B!
    assert.deepEqual(navOrder, ['/inbox?view=all&action_id=request_A', '/inbox?view=all&action_id=request_B']);
    resolveB();
    await pB;
    resolveA();
    await pA;
    assert.deepEqual(navOrder, ['/inbox?view=all&action_id=request_A', '/inbox?view=all&action_id=request_B']);
    assert.equal(navOrder[navOrder.length - 1], '/inbox?view=all&action_id=request_B');
  }

  // 2. Click A -> B, A returns BEFORE B -> final navigation target MUST remain B.
  {
    let resolveA!: () => void;
    let resolveB!: () => void;
    const barrierA = new Promise<void>((r) => { resolveA = r; });
    const barrierB = new Promise<void>((r) => { resolveB = r; });
    const navOrder: string[] = [];
    const inFlight = new Set<string>();
    const navGuard: AlertNavigationGuard = { lastTarget: '' };
    const pA = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_A2', action_id: 'request_A', read: false },
      inFlight,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navOrder.push(to); },
      markFn: async () => { await barrierA; return { counts: sampleCounts }; },
    });
    const pB = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_B2', action_id: 'request_B', read: false },
      inFlight,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navOrder.push(to); },
      markFn: async () => { await barrierB; return { counts: sampleCounts }; },
    });
    resolveA();
    await pA;
    resolveB();
    await pB;
    assert.deepEqual(navOrder, ['/inbox?view=all&action_id=request_A', '/inbox?view=all&action_id=request_B']);
  }

  // 3. Rapid double-click C -> POST count == 1 AND navigation count == 1.
  {
    let postC = 0;
    const navC: string[] = [];
    let releaseC!: () => void;
    const barrierC = new Promise<void>((r) => { releaseC = r; });
    const flightC = new Set<string>();
    const navGuard: AlertNavigationGuard = { lastTarget: '' };
    const c1 = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_C', action_id: 'request_C', read: false },
      inFlight: flightC,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navC.push(to); },
      markFn: async () => { postC++; await barrierC; return { counts: sampleCounts }; },
    });
    const c2 = openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_C', action_id: 'request_C', read: false },
      inFlight: flightC,
      isCurrent: () => true,
      navGuard,
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navC.push(to); },
      markFn: async () => { postC++; return { counts: sampleCounts }; },
    });
    releaseC();
    await Promise.all([c1, c2]);
    assert.equal(postC, 1, 'POST count for double-click C must be 1');
    assert.equal(navC.length, 1, `navigation count for double-click C must be 1, got ${navC.length}`);
  }

  // 4. Hanging read API (never resolves): navigation STILL happens immediately without blocking!
  {
    const navHang: string[] = [];
    const never = new Promise<{ counts: typeof sampleCounts }>(() => undefined);
    void openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_hang', action_id: 'request_hang', read: false },
      inFlight: new Set<string>(),
      isCurrent: () => true,
      navGuard: { lastTarget: '' },
      onMarked: () => undefined,
      refreshBadge: () => undefined,
      navigate: (to) => { navHang.push(to); },
      markFn: () => never,
    });
    assert.deepEqual(navHang, ['/inbox?view=all&action_id=request_hang'], 'must navigate immediately even if read API hangs');
  }

  // 5. Read API returns 500 -> navigation succeeds once, unread count is NOT falsely decremented.
  {
    const nav500: string[] = [];
    let marked500 = 0;
    let badge500 = 0;
    await openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_500', action_id: 'request_500', read: false },
      inFlight: new Set<string>(),
      isCurrent: () => true,
      navGuard: { lastTarget: '' },
      onMarked: () => { marked500++; },
      refreshBadge: () => { badge500++; },
      navigate: (to) => { nav500.push(to); },
      markFn: async () => { throw new ApiError(500, 'internal_error'); },
    });
    assert.deepEqual(nav500, ['/inbox?view=all&action_id=request_500']);
    assert.equal(marked500, 0);
    assert.equal(badge500, 0);
  }

  // 6 & 7. Account switch & tenant switch while read is in-flight -> stale response updates neither state nor badge.
  for (const label of ['account_switch', 'tenant_switch']) {
    let activeIdentity = 'tenant_engineering:user_bob';
    const captured = activeIdentity;
    let marked = 0;
    let badge = 0;
    const nav: string[] = [];
    await openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: `walt_${label}`, action_id: `req_${label}`, read: false },
      inFlight: new Set<string>(),
      isCurrent: () => activeIdentity === captured,
      navGuard: { lastTarget: '' },
      onMarked: () => { marked++; },
      refreshBadge: () => { badge++; },
      navigate: (to) => { nav.push(to); },
      markFn: async () => {
        activeIdentity = label === 'account_switch' ? 'tenant_engineering:user_alice' : 'tenant_commerce:finance_reviewer';
        return { counts: sampleCounts };
      },
    });
    assert.equal(marked, 0, `${label} must not mutate state`);
    assert.equal(badge, 0, `${label} must not refresh badge`);
    assert.equal(nav.length, 1, `${label} must not trigger post-await navigation`);
  }

  // 8. Component unmounts while read is in-flight -> no unmounted state update and no extra navigation,
  //    while global badge still refreshes for the same active identity.
  {
    let mounted = true;
    let marked = 0;
    let badge = 0;
    const nav: string[] = [];
    await openAlertRequest({
      token: 'bob-tok',
      alert: { alert_id: 'walt_unmount', action_id: 'req_unmount', read: false },
      inFlight: new Set<string>(),
      isCurrent: () => true,
      isMounted: () => mounted,
      navGuard: { lastTarget: '' },
      onMarked: () => { marked++; },
      refreshBadge: () => { badge++; },
      navigate: (to) => { nav.push(to); },
      markFn: async () => {
        mounted = false; // Alerts unmounted after immediate navigation to /inbox
        return { counts: sampleCounts };
      },
    });
    assert.equal(nav.length, 1, 'no extra navigation after unmount');
    assert.equal(marked, 0, 'must not call setState on unmounted Alerts');
    assert.equal(badge, 1, 'same-identity global nav badge should still refresh');
  }

  // 9. Stale poll response started BEFORE a read succeeded must NOT overwrite read alerts back to unread!
  {
    const stalePoll = shouldAcceptAlertsPoll({
      aborted: false,
      pollSeq: 3,
      currentSeq: 3,
      pollIdentitySeq: 1,
      currentIdentitySeq: 1,
      pollReadEpoch: 2,
      currentReadEpoch: 3, // a mark-read succeeded while poll #3 was in flight
    });
    assert.deepEqual(stalePoll, { accept: false, refetch: true });

    const freshPoll = shouldAcceptAlertsPoll({
      aborted: false,
      pollSeq: 4,
      currentSeq: 4,
      pollIdentitySeq: 1,
      currentIdentitySeq: 1,
      pollReadEpoch: 3,
      currentReadEpoch: 3,
    });
    assert.deepEqual(freshPoll, { accept: true, refetch: false });
  }

  // 10 & 11. Unread filter pagination (refill when next page has items, step back when last item on page 2 is read)
  //          AND React StrictMode double-invocation idempotency (zero double decrement!).
  {
    const mkAlert = (id: string) => ({
      alert_id: id,
      tenant_id: 'tenant_engineering',
      action_id: 'act_' + id,
      tool_name: 'execute_sql',
      target_type: 'database',
      target_id: 'prod_db',
      actor_id: 'user_alice',
      watch_id: 'w1',
      watch_name: 'Prod write',
      watch_version: 'w1-abc',
      severity: 'high' as WatchSeverity,
      stage: 'submitted' as const,
      matched_fields: ['condition'],
      decision_at_alert: 'approve',
      state_at_alert: 'PENDING_APPROVAL',
      notify_status: 'NONE' as AlertNotifyStatus,
      read: false,
      created_at: '2026-12-25T00:00:00Z',
    });

    // Page 2 has 1 remaining unread item (offset=40, total=41): marking it read steps offset back to 0!
    const page2: AlertsListState = { items: [mkAlert('a41')], counts: sampleCounts, total: 41, offset: 40 };
    const tBack1 = applyAlertReadTransition(page2, 'a41', sampleCounts, true, 40);
    // Simulate React StrictMode invoking the updater a second time with the exact same `prev`!
    const tBack2 = applyAlertReadTransition(page2, 'a41', sampleCounts, true, 40);
    assert.deepEqual(tBack1, tBack2, 'StrictMode double invocation must be 100% pure and identical');
    assert.equal(tBack1.next.items.length, 0);
    assert.equal(tBack1.next.total, 40);
    assert.equal(tBack1.next.offset, 0);

    // Page 1 has 2 items displayed out of total 5 (pageSize=2): marking 1 read requests refill from next page!
    const page1: AlertsListState = { items: [mkAlert('a1'), mkAlert('a2')], counts: sampleCounts, total: 5, offset: 0 };
    const tRefill = applyAlertReadTransition(page1, 'a1', sampleCounts, true, 2);
    assert.equal(tRefill.next.items.length, 1);
    assert.equal(tRefill.next.total, 4);
    assert.equal(tRefill.next.offset, 0);
    assert.equal(tRefill.needsRefill, true, 'must refill when subsequent pages still have unread alerts');
  }
});

test('P2-4 all 4 languages localize Watch history, replay window, delivery errors, and eval errors with no English fallback', () => {
  const dicts = { en, zh, ja, ko } as const;
  for (const [lang, d] of Object.entries(dicts)) {
    const W = d.watches;
    // Check 7-day history provenance string fills cleanly.
    const hist = fill(W.replayWindowHistory, { days: 7, count: 126 });
    assert.ok(hist.includes('7') && hist.includes('126'), `${lang} replayWindowHistory: ${hist}`);
    assert.doesNotMatch(hist, /\{\w+\}/, lang);

    // Non-English locales must genuinely translate history table headers & states (not copy English!).
    if (lang !== 'en') {
      for (const [k, enVal] of [
        ['colReleaseState', en.watches.colReleaseState],
        ['colAuthor', en.watches.colAuthor],
        ['colReason', en.watches.colReason],
        ['colSeq', en.watches.colSeq],
        ['colSource', en.watches.colSource],
        ['colBy', en.watches.colBy],
        ['colActivatedAt', en.watches.colActivatedAt],
      ] as const) {
        const val = W[k];
        assert.notEqual(val, enVal, `${lang}.watches.${k} must be translated, not copied from English`);
      }
      assert.notEqual(W.releaseState.ACTIVE, en.watches.releaseState.ACTIVE, `${lang} ACTIVE`);
      assert.notEqual(W.releaseState.RETIRED, en.watches.releaseState.RETIRED, `${lang} RETIRED`);
      assert.notEqual(W.deliveryErrors.channel_unauthorized, en.watches.deliveryErrors.channel_unauthorized, `${lang} deliveryError`);
      assert.notEqual(W.evalErrorReasons.WATCH_TIMEOUT, en.watches.evalErrorReasons.WATCH_TIMEOUT, `${lang} evalError`);
      assert.notEqual(W.skipReasons.FACTS_MISSING, en.watches.skipReasons.FACTS_MISSING, `${lang} skipReason`);
    }
  }
});
