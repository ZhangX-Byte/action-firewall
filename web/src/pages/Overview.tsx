import { ArrowRight, ArrowUpRight, Bell, Blocks, CheckCircle2, Layers, RefreshCw, ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { waysOf } from '../approvals';
import { useAuth } from '../AuthContext';
import { LiveState } from '../components/ActionRecord';
import { ToolTile } from '../components/art';
import { useMemberLabels } from '../components/MemberApprovals';
import { formatTime, Note } from '../components/ui';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { explainError } from '../i18n/explain';
import { useGovernance } from '../i18n/governance';
import { useWords } from '../i18n/words';
import { samePerson } from '../releases';
import { queueTotal } from '../queue';
import type { ActionSummary, AlertCounts, ApproverIdentity, IntentSummary, QueueOverview, Scenario } from '../types';

export interface ScenarioBucket {
  id: string;
  title: string;
  description?: string;
  tools: string[];
}

export function buildScenarioBuckets(
  scenarios: Scenario[],
  actions: ActionSummary[],
  demoMode: boolean,
  labels: { engineering: string; payments: string; other: string; allLoaded: string },
): ScenarioBucket[] {
  const localizeScenarioName = (item: Scenario): string => {
    if (demoMode && item.id?.startsWith('sc_demo_eng_') && item.name === 'Engineering & Operations') return labels.engineering;
    if (demoMode && item.id?.startsWith('sc_demo_pay_') && item.name === 'Payments & Finance') return labels.payments;
    return item.name;
  };

  if (scenarios.length === 0) {
    if (actions.length === 0) return [];
    return [
      {
        id: '__all_actions__',
        title: labels.allLoaded,
        tools: actions.map((a) => a.tool),
      },
    ];
  }

  const assigned = new Set<string>();
  const buckets: ScenarioBucket[] = scenarios.map((sc, idx) => {
    for (const t of sc.tools) assigned.add(t);
    return {
      id: sc.id || `scenario-${idx}`,
      title: localizeScenarioName(sc),
      description: sc.description,
      tools: sc.tools,
    };
  });

  const unassigned = actions.filter((a) => !assigned.has(a.tool)).map((a) => a.tool);
  if (unassigned.length > 0) {
    buckets.push({
      id: '__unassigned__',
      title: labels.other,
      tools: unassigned,
    });
  }
  return buckets;
}

export function canReviewerActNow(item: IntentSummary, approver?: ApproverIdentity | null): boolean {
  if (!approver) return false;
  const isSelf = samePerson(approver.approver_id, item.actor_id) || samePerson(approver.approver_id, item.subject_id);
  const allowed = approver.allowed_routes || [];
  const managing = !!approver.can_manage || allowed.includes('*');

  if (item.state === 'PENDING_APPROVAL') {
    return waysOf(item.routes).length > 0;
  }
  if (item.state === 'QUARANTINED') {
    return !isSelf && (managing || allowed.includes('quarantine'));
  }
  if (item.state === 'UNKNOWN') {
    return !isSelf && managing;
  }
  return false;
}

export function inboxLinkForIntent(item: IntentSummary, actionableByMe: boolean): string {
  const id = encodeURIComponent(item.action_id);
  if (item.state === 'PENDING_APPROVAL') {
    return `/inbox?view=${actionableByMe ? 'actionable_by_me' : 'waiting_others'}&action_id=${id}`;
  }
  if (item.state === 'QUARANTINED') {
    return `/inbox?view=quarantined&action_id=${id}`;
  }
  if (item.state === 'UNKNOWN') {
    return `/inbox?view=unknown&action_id=${id}`;
  }
  return `/inbox?view=all&action_id=${id}`;
}

export function Overview() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const cat = useCatalog();
  const gov = useGovernance();
  const G = gov.overview;
  const SX = gov.scenarioUx;
  const O = t.overview;
  const { ui, tool: toolWord, amount, reason, route: legacyRoute, ago } = useWords();
  const members = useMemberLabels();
  const navigate = useNavigate();

  const [scenarios, setScenarios] = useState<Scenario[] | null>(null);
  const [actions, setActions] = useState<ActionSummary[]>([]);
  const [queue, setQueue] = useState<QueueOverview>();
  const [alertCounts, setAlertCounts] = useState<AlertCounts | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const load = useCallback(async (signal?: AbortSignal) => {
    const seq = ++seqRef.current;
    setLoading(true);
    try {
      const [scRes, actRes, qRes, alRes] = await Promise.all([
        api.scenarios(token, signal).catch(() => null),
        api.actions(token, signal),
        api.overview(token, signal),
        api.alertCounts(token, signal).catch(() => null),
      ]);
      if (signal?.aborted || seq !== seqRef.current) return;
      setScenarios(scRes?.items ?? null);
      setActions(actRes.items || []);
      setQueue(qRes);
      setAlertCounts(alRes);
      setError('');
    } catch (e) {
      if (signal?.aborted || seq !== seqRef.current) return;
      setError(explainError(e, t, O.loadError));
    } finally {
      if (!signal?.aborted && seq === seqRef.current) {
        setLoading(false);
      }
    }
  }, [token, t, O.loadError]);

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    if (!autoRefresh) return () => ctrl.abort();
    const id = setInterval(() => {
      if (!document.hidden) void load(ctrl.signal);
    }, 5000);
    return () => {
      clearInterval(id);
      ctrl.abort();
    };
  }, [load, autoRefresh]);

  const byTool = useMemo(() => new Map(actions.map((a) => [a.tool, a])), [actions]);
  const actionLabel = (id: string) => {
    const a = byTool.get(id);
    return a?.origin === 'local_gate' && a.description ? a.description : toolWord(id);
  };

  const buckets = useMemo(
    () =>
      buildScenarioBuckets(scenarios || [], actions, !!meta?.demo_mode, {
        engineering: cat('engineering'),
        payments: cat('payments'),
        other: G.otherScenario,
        allLoaded: G.allLoadedActions,
      }),
    [scenarios, actions, meta?.demo_mode, cat, G.otherScenario, G.allLoadedActions],
  );

  // Map each tool to its scenario label(s) so pending/recent rows clearly show business context.
  const scenarioByTool = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const b of buckets) {
      if (b.id === '__all_actions__') continue;
      for (const tool of b.tools) {
        const list = map.get(tool) || [];
        if (!list.includes(b.title)) list.push(b.title);
        map.set(tool, list);
      }
    }
    return map;
  }, [buckets]);

  const approver = meta?.approver;

  // A preview is paged, but its totals cover every matching request.
  const attentionItems = useMemo(() => [...(queue?.items ?? [])].sort((a, b) => {
    const priority = Number(canReviewerActNow(b, approver)) - Number(canReviewerActNow(a, approver));
    return priority || Date.parse(b.updated_at) - Date.parse(a.updated_at);
  }), [queue, approver]);
  const processedItems = queue?.recent ?? [];

  const routeLabel = (it: IntentSummary, id: string) => {
    const rec = it.routes?.find((r) => r.route_id === id);
    return rec?.members ? members.slot(rec) : id.startsWith('m.') ? cat('byMember') : legacyRoute(id);
  };

  const describeWhy = (it: IntentSummary): string => {
    if (it.state === 'PENDING_APPROVAL') {
      const openRoutes = it.routes?.length
        ? it.routes.filter((r) => r.status === 'open' && !r.waiting_previous).map((r) => routeLabel(it, r.route_id))
        : (it.required_routes || []).map((id) => routeLabel(it, id));
      if (openRoutes.length > 0) {
        return `${ui.waitsFor}: ${openRoutes.join(' + ')}`;
      }
    }
    if (it.failure_reason) return reason(it.failure_reason);
    return '—';
  };

  const exceptionCount = queue ? queueTotal(queue.counts, 'exceptions') : 0;
  const openByTool = useMemo(() => new Map(Object.entries(queue?.open_by_tool ?? {})), [queue]);
  const byState = queue?.by_state;
  const succeededTotal = byState?.SUCCEEDED ?? 0;
  const blockedTotal = (byState?.REJECTED ?? 0) + (byState?.FAILED ?? 0);

  const unreadAlerts = alertCounts?.unread_total ?? 0;
  const highAlerts = alertCounts?.unread_high_critical ?? 0;

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 className="page-title">{t.nav.overview}</h1>
          <p className="text-sm text-slate-600">{G.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex min-h-7 cursor-pointer items-center gap-2 text-xs text-slate-600">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="h-3.5 w-3.5 accent-accent-600"
            />
            {O.autoRefresh}
          </label>
          <button type="button" onClick={() => void load()} className="btn-quiet">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />
            {t.common.refresh}
          </button>
        </div>
      </header>

      {error && <Note kind="err">{error}</Note>}

      {!queue ? (
        !error && <p className="empty">{O.loadingIntents}</p>
      ) : (
        <>
          {scenarios === null && <Note kind="warn">{cat('scenarioUnavailable')}</Note>}
          {/* LAYER 1: Business Scenarios -> Business Actions */}
          <section className="space-y-2.5" aria-labelledby="overview-scenarios-heading">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="overview-scenarios-heading" className="text-sm font-semibold tracking-[-0.015em] text-slate-900">
                {G.scenariosTitle}
              </h2>
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <Link to="/scenarios" className="btn-link">
                  <Layers size={13} className="mr-1" aria-hidden="true" />
                  {scenarios !== null && scenarios.length === 0 ? SX.groupByScenarioLink : G.manageScenarios}
                </Link>
                <Link to="/actions" className="btn-link">
                  <Blocks size={13} className="mr-1" aria-hidden="true" />
                  {cat('allActions')}
                </Link>
              </div>
            </div>

            {buckets.length === 0 ? (
              <div className="card p-6 text-center text-sm text-slate-500">{G.noActionsYet}</div>
            ) : (
              <div className={`grid gap-3 ${buckets.length > 1 ? 'lg:grid-cols-2' : 'grid-cols-1'}`}>
                {buckets.map((bucket) => {
                  const bucketOpen = bucket.tools.reduce((sum, id) => sum + (openByTool.get(id) ?? 0), 0);
                  const pendingLink = bucket.id === '__all_actions__'
                    ? '/inbox?view=attention'
                    : '/inbox?view=attention&scenario_id=' + encodeURIComponent(bucket.id);
                  return (
                    <article key={bucket.id} className="card flex flex-col overflow-hidden" aria-label={bucket.title}>
                      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-[#fafafa] px-4 py-2.5">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="text-[15px] font-semibold tracking-[-0.02em] text-slate-900 [overflow-wrap:anywhere]">
                              {bucket.title}
                            </h3>
                            <span className="rounded-[4px] border border-border bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                              {fill(G.actionCountBadge, { n: bucket.tools.length })}
                            </span>
                          </div>
                          {bucket.description && (
                            <p className="mt-0.5 truncate text-xs text-slate-600">{bucket.description}</p>
                          )}
                        </div>
                        {bucketOpen > 0 && (
                          <Link to={pendingLink} className="inline-flex items-center gap-1.5 rounded-[4px] border border-amber-300 bg-amber-50 px-2 py-1 font-mono text-[11px] font-semibold text-amber-900 hover:border-amber-500">
                            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-600" aria-hidden="true" />
                            {fill(G.pendingBadge, { n: bucketOpen })}
                            <ArrowRight size={12} aria-hidden="true" />
                          </Link>
                        )}
                      </header>

                      {bucket.tools.length === 0 ? (
                        <p className="px-4 py-4 text-xs text-slate-500">{cat('none')}</p>
                      ) : (
                        <ul className="divide-y divide-border">
                          {bucket.tools.map((id) => {
                            const action = byTool.get(id);
                            const key = encodeURIComponent(id);
                            const open = openByTool.get(id) ?? 0;
                            return (
                              <li
                                key={id}
                                className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-3 transition-colors hover:bg-[#fafafa]"
                              >
                                <Link to={'/actions/' + key} className="group flex min-w-0 flex-1 basis-44 items-center gap-2.5">
                                  <ToolTile tool={id} className="h-8 w-8 shrink-0" />
                                  <span className="min-w-0">
                                    <span className="flex items-center gap-1 font-medium text-slate-900 group-hover:underline">
                                      <span className="truncate">{actionLabel(id)}</span>
                                      <ArrowUpRight size={13} className="shrink-0 text-slate-400 group-hover:text-slate-800" />
                                    </span>
                                    <code className="block truncate font-mono text-[11px] text-slate-500">{id}</code>
                                  </span>
                                </Link>

                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  <Link
                                    to={'/policies?tool=' + key}
                                    className="inline-flex items-center gap-1 rounded-[4px] border border-border bg-[#fafafa] px-2 py-1 font-medium text-slate-700 hover:border-slate-400 hover:text-slate-900"
                                  >
                                    <ShieldCheck size={13} className="text-slate-500" aria-hidden="true" />
                                    {fill(G.rulesCompact, { n: action?.loaded ? action.rule_count : 0 })}
                                  </Link>
                                  <Link
                                    to={'/policies?tool=' + key + '&track=watches'}
                                    className="inline-flex items-center gap-1 rounded-[4px] border border-border bg-[#fafafa] px-2 py-1 font-medium text-slate-700 hover:border-slate-400 hover:text-slate-900"
                                  >
                                    <Bell size={13} className="text-slate-500" aria-hidden="true" />
                                    {fill(G.watchesCompact, { n: action?.watch_count ?? 0 })}
                                  </Link>
                                  {open > 0 ? (
                                    <Link
                                      to={'/inbox?view=attention&tool_name=' + key}
                                      className="inline-flex items-center gap-1.5 rounded-[4px] border border-slate-900 bg-slate-900 px-2 py-1 font-mono text-[11px] font-semibold text-white hover:bg-slate-800"
                                    >
                                      <span>{fill(G.pendingBadge, { n: open })}</span>
                                      <ArrowRight size={12} aria-hidden="true" />
                                    </Link>
                                  ) : (
                                    <Link
                                      to={'/inbox?view=all&tool_name=' + key}
                                      className="inline-flex items-center gap-1 px-1.5 py-1 text-xs text-slate-400 hover:text-slate-700"
                                    >
                                      <CheckCircle2 size={13} className="text-emerald-600" aria-hidden="true" />
                                      <span>{G.noPendingShort}</span>
                                    </Link>
                                  )}
                                </div>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          {/* LAYER 2: What Needs Attention Right Now */}
          <section className="space-y-3" aria-labelledby="overview-attention-heading">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="overview-attention-heading" className="text-sm font-semibold tracking-[-0.015em] text-slate-900">
                {G.attentionTitle}
              </h2>
              {queue.total > attentionItems.length && (
                <Link to="/inbox?view=attention" className="btn-link text-xs">
                  {fill(G.viewAllPending, { n: queue.total })} →
                </Link>
              )}
            </div>

            {/* 4 Role-Aware Action Triage Cards */}
            <div className="swiss-matrix overview-counters grid-cols-2 lg:grid-cols-4">
              <Link
                to="/inbox?view=actionable_by_me"
                className={`group relative flex flex-col justify-between bg-white px-4 py-3 transition-colors hover:bg-[#fafafa] ${
                  queue.counts.actionable_by_me > 0
                    ? 'before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:bg-accent-600 before:content-[""]'
                    : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 text-[13px] font-semibold text-slate-800">{G.cardMine}</span>
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: queue.counts.actionable_by_me > 0 ? '#d97706' : '#d4d4d8' }}
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-2">
                  <strong
                    className={`font-mono text-2xl font-semibold tracking-tight ${
                      queue.counts.actionable_by_me > 0 ? 'text-slate-900' : 'text-slate-400'
                    }`}
                  >
                    {queue.counts.actionable_by_me}
                  </strong>
                  <span className="min-w-0 text-right text-xs text-slate-500 group-hover:text-slate-800">{G.cardMineHint}</span>
                </div>
              </Link>

              <Link
                to="/inbox?view=waiting_others"
                className="group flex flex-col justify-between bg-white px-4 py-3 transition-colors hover:bg-[#fafafa]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 text-[13px] font-semibold text-slate-800">{G.cardOthers}</span>
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: queue.counts.waiting_others > 0 ? '#2563eb' : '#d4d4d8' }}
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-2">
                  <strong
                    className={`font-mono text-2xl font-semibold tracking-tight ${
                      queue.counts.waiting_others > 0 ? 'text-slate-900' : 'text-slate-400'
                    }`}
                  >
                    {queue.counts.waiting_others}
                  </strong>
                  <span className="min-w-0 text-right text-xs text-slate-500 group-hover:text-slate-800">{G.cardOthersHint}</span>
                </div>
              </Link>

              <Link
                to="/inbox?view=exceptions"
                className={`group relative flex flex-col justify-between bg-white px-4 py-3 transition-colors hover:bg-[#fafafa] ${
                  exceptionCount > 0
                    ? 'before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:bg-[#7c3aed] before:content-[""]'
                    : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 text-[13px] font-semibold text-slate-800">{G.cardExceptions}</span>
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: exceptionCount > 0 ? '#7c3aed' : '#d4d4d8' }}
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-2">
                  <strong
                    className={`font-mono text-2xl font-semibold tracking-tight ${
                      exceptionCount > 0 ? 'text-slate-900' : 'text-slate-400'
                    }`}
                  >
                    {exceptionCount}
                  </strong>
                  <span className="min-w-0 text-right text-xs text-slate-500 group-hover:text-slate-800">
                    {fill(G.cardExceptionsSplit, { q: queue.counts.quarantined, u: queue.counts.unknown })}
                  </span>
                </div>
              </Link>

              <Link
                to="/alerts?unread_only=1"
                className={`group relative flex flex-col justify-between bg-white px-4 py-3 transition-colors hover:bg-[#fafafa] ${
                  highAlerts > 0
                    ? 'before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:bg-[#dc2626] before:content-[""]'
                    : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 text-[13px] font-semibold text-slate-800">{G.cardAlerts}</span>
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: highAlerts > 0 ? '#dc2626' : unreadAlerts > 0 ? '#d97706' : '#d4d4d8' }}
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-2">
                  <strong
                    className={`font-mono text-2xl font-semibold tracking-tight ${
                      unreadAlerts > 0 ? 'text-slate-900' : 'text-slate-400'
                    }`}
                  >
                    {alertCounts ? unreadAlerts : '—'}
                  </strong>
                  <span className={`min-w-0 text-right text-xs ${highAlerts > 0 ? 'font-medium text-rose-700' : 'text-slate-500'}`}>
                    {!alertCounts ? O.loadError : highAlerts > 0 ? fill(G.cardAlertsHigh, { n: highAlerts }) : G.cardAlertsNone}
                  </span>
                </div>
              </Link>
            </div>

            {/* Concrete Pending Requests Queue */}
            <div className="card overflow-hidden">
              <div className="card-head">
                <h3 className="card-title">{G.pendingListTitle}</h3>
                <Link to="/inbox?view=attention" className="btn-link text-xs">
                  {t.console.inbox} ↗
                </Link>
              </div>
              {attentionItems.length === 0 ? (
                <div className="flex items-center justify-center gap-2 px-4 py-6 text-sm text-slate-600">
                  <CheckCircle2 size={16} className="text-emerald-600" aria-hidden="true" />
                  <span>{G.pendingEmpty}</span>
                </div>
              ) : (
                <div className="overview-records">
                  <table className="overview-table w-full text-left">
                    <thead className="table-head">
                      <tr>
                        <th>{G.colScenarioAction}</th>
                        <th>{G.colTarget}</th>
                        <th>{ui.status}</th>
                        <th>{ui.why}</th>
                        <th>{ui.who}</th>
                        <th className="text-right"><span className="sr-only">{cat('viewDetails')}</span></th>
                      </tr>
                    </thead>
                    <tbody className="table-body">
                      {attentionItems.map((it) => {
                        const actionable = canReviewerActNow(it, approver);
                        const href = inboxLinkForIntent(it, actionable);
                        const scNames = scenarioByTool.get(it.tool_name);
                        const amt = amount(it.action?.arguments);
                        return (
                          <tr
                            key={it.action_id}
                            onClick={() => navigate(href)}
                            className="cursor-pointer transition-colors hover:bg-[#fafafa]"
                          >
                            <td>
                              <div className="flex items-center gap-2.5">
                                <ToolTile tool={it.tool_name} className="h-7 w-7 shrink-0" />
                                <div className="min-w-0">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="font-semibold text-slate-900">{actionLabel(it.tool_name)}</span>
                                    {amt && <span className="font-mono text-xs font-medium text-slate-800">{amt}</span>}
                                    {actionable && (
                                      <span className="rounded-[4px] border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-900">
                                        {G.mineBadge}
                                      </span>
                                    )}
                                  </div>
                                  {scNames && scNames.length > 0 && (
                                    <span className="block truncate text-xs text-slate-500">{scNames.join(' · ')}</span>
                                  )}
                                </div>
                              </div>
                            </td>
                            <td className="font-mono text-xs text-slate-700">
                              {it.action?.target?.id || it.action_id.slice(0, 14)}
                            </td>
                            <td>
                              <LiveState state={it.state} />
                            </td>
                            <td className="max-w-xs truncate text-xs text-slate-700" title={describeWhy(it)}>
                              {describeWhy(it)}
                            </td>
                            <td>
                              <span className="block font-mono text-xs text-slate-800">{it.actor_id}</span>
                              <span className="block font-mono text-[11px] text-slate-500" title={formatTime(it.updated_at)}>
                                {ago(it.updated_at)}
                              </span>
                            </td>
                            <td className="text-right">
                              <Link
                                to={href}
                                onClick={(e) => e.stopPropagation()}
                                className={actionable ? 'btn-primary !min-h-[1.875rem] !px-3 !py-1 text-xs' : 'btn-quiet !min-h-[1.875rem] !px-3 !py-1 text-xs'}
                              >
                                {actionable ? G.handleNow : cat('viewDetails')}
                                <ArrowRight size={13} aria-hidden="true" />
                              </Link>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>

          {/* LAYER 3: Recent Automatically Processed Activity (Secondary) */}
          <section className="card overflow-hidden" aria-labelledby="overview-processed-heading">
            <div className="card-head">
              <div className="flex flex-wrap items-center gap-3">
                <h2 id="overview-processed-heading" className="card-title">
                  {G.recentProcessedTitle}
                </h2>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                  <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#16a34a]" aria-hidden="true" />
                    {fill(G.summarySucceeded, { n: succeededTotal })}
                  </span>
                  <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#dc2626]" aria-hidden="true" />
                    {fill(G.summaryBlocked, { n: blockedTotal })}
                  </span>
                </div>
              </div>
              <Link to="/audit" className="btn-link text-xs">
                {t.console.records} ↗
              </Link>
            </div>

            {processedItems.length === 0 ? (
              <p className="px-4 py-6 text-center text-sm text-slate-500">
                {G.recentProcessedEmpty}
              </p>
            ) : (
              <div className="overview-records">
                <table className="overview-table overview-recent w-full text-left">
                  <thead className="table-head">
                    <tr>
                      <th>{G.colScenarioAction}</th>
                      <th>{G.colTarget}</th>
                      <th>{ui.status}</th>
                      <th>{ui.why}</th>
                      <th>{ui.who}</th>
                      <th>{ui.when}</th>
                    </tr>
                  </thead>
                  <tbody className="table-body">
                    {processedItems.map((it) => {
                      const href = `/inbox?view=all&action_id=${encodeURIComponent(it.action_id)}`;
                      const scNames = scenarioByTool.get(it.tool_name);
                      const amt = amount(it.action?.arguments);
                      return (
                        <tr
                          key={it.action_id}
                          onClick={() => navigate(href)}
                          className="cursor-pointer transition-colors hover:bg-[#fafafa]"
                        >
                          <td>
                            <Link
                              to={href}
                              onClick={(e) => e.stopPropagation()}
                              className="flex items-center gap-2.5 text-slate-900 hover:text-accent-600"
                            >
                              <ToolTile tool={it.tool_name} className="h-7 w-7 shrink-0" />
                              <span className="min-w-0">
                                <span className="flex flex-wrap items-center gap-1.5 font-medium">
                                  <span>{actionLabel(it.tool_name)}</span>
                                  {amt && <span className="font-mono text-xs">{amt}</span>}
                                </span>
                                {scNames && scNames.length > 0 && (
                                  <span className="block truncate text-xs text-slate-500">{scNames.join(' · ')}</span>
                                )}
                              </span>
                            </Link>
                          </td>
                          <td className="font-mono text-xs text-slate-700">
                            {it.action?.target?.id || it.action_id.slice(0, 14)}
                          </td>
                          <td>
                            <LiveState state={it.state} />
                          </td>
                          <td className="max-w-xs truncate text-xs text-slate-600" title={it.failure_reason}>
                            {it.failure_reason ? reason(it.failure_reason) : '—'}
                          </td>
                          <td className="font-mono text-xs text-slate-700">{it.actor_id}</td>
                          <td className="whitespace-nowrap font-mono text-xs text-slate-500" title={formatTime(it.updated_at)}>
                            {ago(it.updated_at)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
