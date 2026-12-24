import { CheckCircle2, CircleAlert, Hourglass, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api';
import { approvalBy, firstWay, keepWay, marksOf, rejectWith, routesOf, waysOf, type Way } from '../approvals';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { credentialLiveUntil, currentGrants, GIVE_UP_AFTER, isFinal, isRunning, movesByItself, nextRefresh, RUNNING_STATES } from '../execution';
import { fill, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { explainError, explainFailure } from '../i18n/explain';
import { ActionRecord, LiveState, PollNote, ReconcileNote, ReevaluationNote, ResolutionNote, RunningNote, useTimeline } from '../components/ActionRecord';
import { ActionChecks } from '../components/Checks';
import { Art, Hero, stateArt, ToolTile } from '../components/art';
import { HandOver, Marks, RouteState } from '../components/People';
import { samePerson } from '../releases';
import { CopyHash, formatTime, Note, PageHead, Section, StatusBadge, Tabs, Values } from '../components/ui';
import type { IntentDetailResponse, IntentSummary, ManualAction, PolicyResult, ResolveOutcome, StatsResponse } from '../types';
import { usePolling } from '../usePolling';

// RUNNING is not a state of the server: the tab lists all three running states.
type TabState = 'PENDING_APPROVAL' | 'QUARANTINED' | 'UNKNOWN' | 'RUNNING';

const RESOLUTIONS: ResolveOutcome[] = ['SUCCEEDED', 'FAILED', 'NOT_APPLIED'];

interface Notice {
  kind: 'ok' | 'warn' | 'err';
  text: string;
  actionId?: string;
  follow?: boolean; // replaced as soon as the action is no longer running
}

// How long an action waits for its next evaluation at most, unless something is wrong.
const REEVALUATED_WITHIN = 2 * 60_000;

// The group and not its button, so that a second Enter does not confirm.
const focusOnMount = (el: HTMLElement | null) => el?.focus();

const holder = (allowed?: string[] | null) => (route: string) => !!allowed && (allowed.includes('*') || allowed.includes(route));

export function Inbox() {
  const { token, meta, switchDemoRole, loading: changingRole } = useAuth();
  const { t, roleLabel } = useI18n();
  const { ui, state: stateWord, tool: toolWord, reason: reasonWord, route: routeWord, targetType, amount, ago } = useWords();
  const B = t.inbox;
  const people = usePeople();
  const I = people.inbox;
  const demo = useDemo();
  const listSeq = useRef(0);
  const [searchParams, setSearchParams] = useSearchParams();
  const tabs: { state: TabState; label: string }[] = [
    { state: 'PENDING_APPROVAL', label: B.tabPending },
    { state: 'QUARANTINED', label: B.tabQuarantined },
    { state: 'UNKNOWN', label: B.tabUnknown },
    { state: 'RUNNING', label: B.tabRunning },
  ];
  const initialState = searchParams.get('state') || '';
  const initialTab = (isRunning(initialState) ? 'RUNNING' : initialState) as TabState;
  const [tab, setTab] = useState<TabState>(
    tabs.some((item) => item.state === initialTab) ? initialTab : 'PENDING_APPROVAL',
  );
  // Not known until the first answer: nobody should read "0" or "nothing here" before that.
  const [counts, setCounts] = useState<Record<string, number>>();
  const [listed, setListed] = useState<TabState>();
  const [items, setItems] = useState<IntentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>(searchParams.get('action_id') || '');
  const [detail, setDetail] = useState<IntentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  // An action opened by a link or being followed stays open although it is not in the list.
  const pinned = useRef(searchParams.get('action_id') || '');
  const selected = useRef(selectedId);
  const select = useCallback((id: string) => {
    selected.current = id;
    setSelectedId(id);
  }, []);
  const tenant = useRef(meta?.approver.tenant_id);
  const detailSeqRef = useRef(0);
  const detailAbortRef = useRef<AbortController | null>(null);

  const [wayKey, setWayKey] = useState('');
  const lastWays = useRef<Way[]>([]);
  const [reason, setReason] = useState('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [outcome, setOutcome] = useState<ResolveOutcome | ''>('');
  const [confirming, setConfirming] = useState(false);
  // An action whose approval was refused because the policy has changed, with the
  // policy version that it was evaluated under.
  const [outdated, setOutdated] = useState<{ id: string; version: string }>();

  const readList = useCallback(async () => {
    const seq = ++listSeq.current;
    const answers = await Promise.all([
      api.stats(token),
      ...(tab === 'RUNNING' ? RUNNING_STATES : [tab]).map((state) => (state === 'PENDING_APPROVAL' ? api.inbox(token) : api.listIntents(token, { state, limit: 50 }))),
    ]).catch((e) => {
      if (seq === listSeq.current) throw e;
    });
    if (!answers || seq !== listSeq.current) return;
    const [statsRes, ...lists] = answers as [StatsResponse, ...{ items: IntentSummary[] }[]];
    // An action that moved between two of the requests may be in both lists.
    const byId = new Map(lists.flatMap((l) => l.items || []).map((it) => [it.action_id, it]));
    const found = [...byId.values()];
    if (lists.length > 1) found.sort((a, b) => b.created_at.localeCompare(a.created_at));
    setCounts(statsRes.by_state || {});
    setItems(found);
    setListed(tab);
    // In the running tab every action leaves the list sooner or later; its result matters.
    const id = selected.current;
    if (!id || (id !== pinned.current && !byId.has(id) && tab !== 'RUNNING')) select(found[0]?.action_id || '');
  }, [token, tab, select]);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      await readList();
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, B.loadListErr) });
    } finally {
      setLoading(false);
    }
  }, [readList, B.loadListErr]);

  const loadDetail = useCallback(async (actionId: string) => {
    detailAbortRef.current?.abort();
    const seq = ++detailSeqRef.current;
    // Immediately clear stale detail & form inputs while fetching the new intent.
    setDetail(null);
    setWayKey('');
    lastWays.current = [];
    setReason('');
    setEvidenceRef('');
    setOutcome('');
    setConfirming(false);
    if (!actionId) {
      setDetailLoading(false);
      return;
    }
    const ctrl = new AbortController();
    detailAbortRef.current = ctrl;
    setDetailLoading(true);
    try {
      const d = await api.getIntent(token, actionId, ctrl.signal);
      if (seq !== detailSeqRef.current || ctrl.signal.aborted) return;
      setDetail(d);
      lastWays.current = waysOf(routesOf(d, holder(meta?.approver.allowed_routes)));
      setWayKey(firstWay(lastWays.current));
    } catch (e) {
      if (ctrl.signal.aborted || seq !== detailSeqRef.current) return;
      setNotice({ kind: 'err', text: explainError(e, t, B.loadDetailErr) });
    } finally {
      if (seq === detailSeqRef.current) {
        setDetailLoading(false);
      }
    }
  }, [token, meta, B.loadDetailErr]);

  // Unlike loadDetail it keeps what the reviewer has typed.
  const refreshDetail = useCallback(async () => {
    const seq = detailSeqRef.current;
    if (!selectedId) return;
    const d = await api.getIntent(token, selectedId);
    if (seq !== detailSeqRef.current) return;
    setDetail(d);
    // Another evaluation may ask for other routes, and a delegation may have ended.
    const before = lastWays.current;
    const now = waysOf(routesOf(d, holder(meta?.approver.allowed_routes)));
    lastWays.current = now;
    setWayKey((key) => keepWay(key, before, now));
  }, [token, meta, selectedId]);

  useEffect(() => {
    if (tenant.current === meta?.approver.tenant_id) return;
    tenant.current = meta?.approver.tenant_id;
    pinned.current = '';
    select('');
    setDetail(null);
    setNotice(null);
  }, [meta?.approver.tenant_id, select]);

  useEffect(() => {
    void loadList();
    return () => { listSeq.current++; };
  }, [tab, loadList]);

  useEffect(() => {
    void loadDetail(selectedId);
    return () => {
      detailAbortRef.current?.abort();
    };
  }, [selectedId, loadDetail]);

  const shown = detail?.intent;
  const polling = usePolling(
    shown && movesByItself(shown) ? [shown.action_id, shown.version, shown.reconcile_count, shown.next_run_at].join('|') : '',
    (idle) => shown && nextRefresh(shown, Date.now(), idle),
    refreshDetail,
  );
  usePolling(
    tab === 'RUNNING' ? items.map((it) => it.action_id + it.version).join('|') || 'empty' : '',
    (idle) => (idle < GIVE_UP_AFTER ? 5000 : undefined),
    readList,
  );

  const waitsForPolicy = !!shown && outdated?.id === shown.action_id && shown.state === 'PENDING_APPROVAL' && shown.policy_version === outdated.version;
  const reevaluation = usePolling(
    waitsForPolicy ? `${shown.action_id}|${shown.policy_version}` : '',
    (idle) => (idle < REEVALUATED_WITHIN ? 2000 : undefined),
    refreshDetail,
  );
  useEffect(() => {
    if (!shown || !outdated || waitsForPolicy) return;
    setOutdated(undefined);
    if (outdated.id !== shown.action_id) return;
    setNotice({ kind: 'warn', text: fill(B.reevaluatedNotice, { state: stateWord(shown.state) }), actionId: shown.action_id });
    pinned.current = shown.action_id;
    readList().catch(() => {});
  }, [shown?.action_id, shown?.state, shown?.policy_version, outdated]);
  const timeline = useTimeline(shown);

  // The open action changed by itself: the list and a notice about it are outdated.
  const seen = useRef({ id: '', state: '' });
  useEffect(() => {
    if (!shown) return;
    const before = seen.current;
    seen.current = { id: shown.action_id, state: shown.state };
    if (before.id !== shown.action_id || before.state === shown.state) return;
    pinned.current = shown.action_id;
    readList().catch(() => {});
    if (isRunning(shown.state)) return;
    if (meta?.demo_mode) void demo.refresh();
    setNotice((n) => (n?.follow && n.actionId === shown.action_id
      ? { kind: shown.state === 'SUCCEEDED' ? 'ok' : 'warn', text: fill(t.execution.finishedNotice, { state: stateWord(shown.state) }), actionId: n.actionId }
      : n));
  }, [shown?.action_id, shown?.state]);

  const switchTab = (next: TabState) => {
    pinned.current = '';
    setTab(next);
    select('');
    setDetail(null);
    setReason('');
    setEvidenceRef('');
    setNotice(null);
    setSearchParams({ state: next });
  };

  // fn returns the action as the server left it and what to tell about it.
  const runAction = async (fn: (targetActionId: string) => Promise<{ intent: IntentSummary; text: string; kind?: Notice['kind'] }>) => {
    // Guard against submitting against a stale detail pane during rapid switching.
    if (busy || changingRole || !detail || detailLoading || !selectedId || selectedId !== detail.intent.action_id) {
      setNotice({ kind: 'err', text: B.stillLoadingErr });
      return;
    }
    const targetActionId = detail.intent.action_id;
    setBusy(true);
    setNotice(null);
    try {
      const { intent: after, text, kind = 'ok' } = await fn(targetActionId);
      const follow = isRunning(after.state);
      pinned.current = follow ? targetActionId : '';
      if (meta?.demo_mode) await demo.refresh();
      setNotice({ kind, text: follow ? t.execution.queuedNotice : text, actionId: targetActionId, follow });
      setReason('');
      setEvidenceRef('');
      setOutcome('');
      setConfirming(false);
      await loadList();
      if (selected.current === targetActionId) await loadDetail(targetActionId);
    } catch (e) {
      const changed = e instanceof ApiError && e.code === 'policy_changed';
      const willAskAgain = changed && detail.intent.state === 'PENDING_APPROVAL';
      if (willAskAgain) setOutdated({ id: targetActionId, version: detail.intent.policy_version });
      // Next to the button there is a note as long as it waits.
      else setNotice({ kind: changed ? 'warn' : 'err', text: explainError(e, t, B.actionFailedErr, credentialLiveUntil(detail)) });
      setConfirming(false);
      // A conflict means that this page shows an old state.
      if (!(e instanceof ApiError) || ![400, 403].includes(e.status)) await refreshDetail().catch(() => {});
    } finally {
      setBusy(false);
    }
  };

  const intentReady = Boolean(detail && !detailLoading && selectedId && detail.intent.action_id === selectedId);
  const intent = intentReady ? detail!.intent : null;
  const actionDisabled = busy || changingRole || loading || !intentReady;
  const evalResult = (intent?.result || null) as PolicyResult | null;
  const grants = currentGrants(detail);
  const earlierGrants = (detail?.approval_grants || []).filter((g) => !grants.includes(g));
  const grantedSet = new Set(grants.map((g) => g.route_id));
  const allowedRoutes = meta?.approver.allowed_routes || [];
  const canApproveRoute = (r: string) => allowedRoutes.includes('*') || allowedRoutes.includes(r);
  const myId = meta?.approver.approver_id;
  const isSelfActor = Boolean(intent && (samePerson(myId, intent.actor_id) || samePerson(myId, intent.subject_id)));
  const routes = detail && intent ? routesOf(detail, canApproveRoute) : [];
  const ways = waysOf(routes);
  const way = ways.find((w) => w.key === wayKey);
  const wayLabel = (w: Way) => fill(w.delegation ? I.onBehalf : I.ownRight, { route: routeWord(w.route), person: w.delegation?.delegator || '' });
  const routeDisallowsSelf = (r: string) => Boolean(evalResult?.self_approval_disallowed?.[r]);

  const remaining = (intent?.required_routes || []).filter(r => !grantedSet.has(r));
  const elsewhere = ways.length ? [] : routes.filter((r) => r.status === 'open' && r.assigned_to && !samePerson(r.assigned_to, myId) && canApproveRoute(r.route_id));
  const selfApprovalBlocked = !!detail && intent?.state === 'PENDING_APPROVAL' && !ways.length && isSelfActor && remaining.some(canApproveRoute);
  const managing = !!meta?.approver.can_manage || canApproveRoute('*');
  const pending = intent?.state === 'PENDING_APPROVAL';
  const review = intent?.state === 'QUARANTINED';
  const round = intent?.approval_round || 1;
  const failure = intent && explainFailure(intent, t);
  // The clock of this computer may be off, so this is only a hint; the server decides.
  const liveUntil = detail ? credentialLiveUntil(detail) : undefined;
  const missing = pending && !ways.length && (!remaining.some(canApproveRoute) || elsewhere.length > 0) ? elsewhere[0]?.route_id || remaining[0]
    : review && !managing && !canApproveRoute('quarantine') ? 'quarantine'
    : intent?.state === 'UNKNOWN' && !managing ? '*' : undefined;
  // An older server does not list the actions; it refuses the wrong ones.
  const may = (action: ManualAction) => !detail?.manual_actions || detail.manual_actions.includes(action);
  const ownAction = !missing && ((review && !may('release_quarantine')) || (intent?.state === 'UNKNOWN' && !may('resolve_unknown')));
  const sameApprover = pending && !ways.length && !selfApprovalBlocked && remaining.some(canApproveRoute)
    && grants.some((g) => samePerson(g.approved_by, myId) || samePerson(g.on_behalf_of, myId));
  const nextRole = meta?.demo_mode && missing
    ? meta.demo_roles?.find(r => (elsewhere[0] ? r.id === elsewhere[0].assigned_to : r.allowed_routes?.includes(missing)))
    : undefined;
  // Before the decision the rule matters, after it what went wrong.
  const reasonCode = pending || review ? evalResult?.reason_code || intent?.failure_reason : intent?.failure_reason || evalResult?.reason_code;
  const total = intent ? amount(intent.action?.arguments) : '';
  const claims = intent?.action?.intent_summary || intent?.action?.evidence_refs?.length;

  const nothing = listed === tab && items.length === 0 && !intent;

  return (
    <div className="space-y-3">
      <PageHead title={B.title}>
        <Tabs label={ui.status} value={tab} disabled={busy || changingRole} onChange={switchTab}
          items={tabs.map((item) => {
            const count = (item.state === 'RUNNING' ? RUNNING_STATES : [item.state]).reduce((sum, state) => sum + (counts?.[state] || 0), 0);
            return { key: item.state, label: item.label, badge: counts && count, urgent: count > 0 };
          })} />
        <button type="button" disabled={busy || changingRole} onClick={() => { void loadList(); void loadDetail(selectedId); }} className="btn-quiet">
          <RefreshCw className={`h-4 w-4 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{t.common.refresh}
        </button>
      </PageHead>

      {notice && (
        <Note kind={notice.kind}>
          {notice.text}
          {notice.actionId && meta?.demo_mode && <Link className="btn-link ml-3" to="/playground">{B.backToLedger}</Link>}
          {notice.actionId && <Link className="btn-link ml-3" to={'/audit?action_id=' + encodeURIComponent(notice.actionId)}>{B.viewAuditTrail}</Link>}
        </Note>
      )}

      {/* Nothing to choose from: one card says so, not two. */}
      <div className={nothing ? '' : 'grid items-start gap-3 lg:grid-cols-[17rem_minmax(0,1fr)] 2xl:grid-cols-[19rem_minmax(0,1fr)]'}>
        <section aria-label={B.queue} className={`card p-2 ${nothing ? '' : 'lg:sticky lg:top-[4.5rem]'}`}>
          <div className="max-h-[14rem] space-y-1.5 overflow-y-auto p-0.5 lg:max-h-[calc(100vh-9rem)]">
            {listed !== tab ? (
              <p className="px-4 py-8 text-center text-slate-600">{loading ? t.overview.loadingIntents : B.loadListErr}</p>
            ) : items.length === 0 ? (
              <div className="px-4 py-8 text-center text-slate-500"><Art name="tray" className="mx-auto mb-2.5 h-9 w-9" /><p>{ui.emptyQueue}</p></div>
            ) : (
              items.map((it) => {
                const current = it.action_id === selectedId;
                return (
                  <button
                    key={it.action_id}
                    type="button"
                    disabled={busy || changingRole}
                    aria-current={current}
                    title={it.action_id}
                    onClick={() => { pinned.current = ''; select(it.action_id); }}
                    className={`flex w-full items-center gap-2.5 px-2.5 py-2 ${current ? 'pick-on' : 'pick'}`}
                  >
                    <ToolTile tool={it.tool_name} className="h-9 w-9" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-semibold text-slate-900">{toolWord(it.tool_name)} {amount(it.action?.arguments)}</span>
                      <span className="block truncate font-mono text-xs text-slate-500">{ago(it.created_at)}{it.required_routes?.length > 0 && ` · ${it.required_routes.map(routeWord).join(' + ')}`}</span>
                      {it.failure_reason && <span className="block truncate text-xs text-slate-600" title={it.failure_reason}>{reasonWord(it.failure_reason)}</span>}
                      {(tab === 'RUNNING' || it.state !== tab) && <span className="mt-1 block"><LiveState state={it.state} /></span>}
                      <Marks marks={marksOf(it, myId)} />
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {nothing ? null : !intent ? (
          <div className="card flex min-h-[16rem] flex-col items-center justify-center p-4 text-center text-sm text-slate-500"><Art name="tray" className="mb-2.5 h-9 w-9" />{B.selectPrompt}</div>
        ) : (
          <div className="min-w-0 space-y-3 [overflow-wrap:anywhere]">
            <div className="card relative p-4">
              <Hero tool={intent.tool_name} />
              <div className="relative space-y-3">
                <section className="sm:pr-12">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <h2 className="text-xl font-semibold tracking-[-0.025em] text-slate-900">
                      {toolWord(intent.tool_name)}{total && <span className="whitespace-nowrap font-mono"> {total}</span>}
                    </h2>
                    <LiveState state={intent.state} />
                  </div>
                  <dl className="mt-1.5 flex flex-wrap gap-x-6 gap-y-1 text-xs">
                    {([
                      ...(intent.action ? [[targetType(intent.action.target.type), intent.action.target.id]] : []),
                      [ui.who, intent.actor_id],
                      [ui.requestedAt, formatTime(intent.created_at)],
                      ...(pending || review ? [[ui.deadline, formatTime(intent.expires_at)]] : []),
                    ] as [string, string][]).map(([name, value]) => (
                      <div key={name} className="flex items-baseline gap-2"><dt className="shrink-0 text-slate-500">{name}</dt><dd className="font-mono font-medium text-slate-900">{value}</dd></div>
                    ))}
                  </dl>
                  {pending && intent.escalated_at && <Note kind="warn" className="mt-3"><strong className="font-semibold">{I.overdue}</strong> {fill(I.overdueHint, { time: formatTime(intent.escalated_at) })}</Note>}
                  {reasonCode && (
                    <p className={`mt-2.5 flex items-start gap-2.5 rounded-[5px] border border-border border-l-2 bg-[#fafafa] px-3.5 py-2 text-sm text-slate-800 ${pending ? 'border-l-[#d97706]' : review ? 'border-l-[#7c3aed]' : 'border-l-slate-900'}`} title={reasonCode}>
                      <CircleAlert className={`mt-0.5 h-4 w-4 shrink-0 ${pending ? 'text-[#d97706]' : review ? 'text-[#7c3aed]' : 'text-slate-600'}`} aria-hidden="true" />
                      <span><strong className="mr-2.5 font-semibold text-slate-900">{pending ? ui.whyApproval : review ? ui.whyHeld : ui.whyResult}</strong>{reasonWord(reasonCode)}</span>
                    </p>
                  )}
                </section>

                <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.7fr)]">
                  <section className="panel px-4 py-2.5">
                    <h3 className="flex items-center gap-2 text-[13px] font-semibold text-slate-900"><Art name="robot" className="h-6 w-6" />{ui.request}</h3>
                    <div className="mt-1"><Values data={intent.action?.arguments} /></div>
                  </section>
                  <section className="panel px-4 py-2.5">
                    <h3 className="flex flex-wrap items-center gap-x-2 text-[13px] font-semibold text-slate-900"><Art name="database" className="h-6 w-6" />{ui.verified}</h3>
                    <div className="mt-1"><Values wide data={intent.fact_snapshot} /></div>
                  </section>
                </div>
                {claims && (
                  <section className="rounded-[5px] border border-border bg-[#fafafa] px-4 py-3">
                    <h3 className="text-[13px] font-semibold text-slate-900">{ui.claim}<span className="ml-3 font-normal text-slate-500">{ui.claimHint}</span></h3>
                    {intent.action?.intent_summary && <p className="mt-1.5 text-sm text-slate-900">{intent.action.intent_summary}</p>}
                    {!!intent.action?.evidence_refs?.length && <p className="mt-1 font-mono text-xs text-slate-600">{ui.evidence}{': '}{intent.action.evidence_refs.join(', ')}</p>}
                  </section>
                )}

            <section aria-label={ui.decide} className={`space-y-3 panel px-4 py-2.5 ${pending ? 'dock' : ''}`}>
              <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
                <h3 className="card-title">{pending || review || intent.state === 'UNKNOWN' ? ui.decide : ui.result}</h3>
                {intent.required_routes.length > 0 && (
                  <>
                    <ul className="flex flex-wrap gap-2.5">
                      {intent.required_routes.map((route) => {
                        const grant = grants.find((g) => g.route_id === route);
                        const view = routes.find((r) => r.route_id === route)
                          || { route_id: route, status: grant ? 'granted' as const : 'open' as const, granted_by: grant?.approved_by, granted_on_behalf_of: grant?.on_behalf_of, may_approve: false, may_reassign: false };
                        // The server lists the routes only while the action waits, the reassignments always.
                        const handed = detail!.reassignments?.find((r) => r.route_id === route && r.round === round);
                        return (
                          <li key={route} title={route} className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-[5px] border border-border bg-[#fafafa] px-3 py-1 text-xs">
                            {grant ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#16a34a]" aria-hidden="true" /> : <Hourglass className="h-3.5 w-3.5 shrink-0 text-accent-600" aria-hidden="true" />}
                            <span className="min-w-0">
                              <span className="font-semibold text-slate-900">{routeWord(route)}</span>
                              {routeDisallowsSelf(route) && <span className="ml-2 text-xs text-slate-500">{B.noSelfApproval}</span>}
                            </span>
                            <RouteState route={view} handed={handed} />
                          </li>
                        );
                      })}
                    </ul>
                    <p className="text-slate-600">
                      {fill(ui.progress, { done: grantedSet.size, all: intent.required_routes.length })}{round > 1 && ` · ${fill(t.execution.round, { n: round })}`}
                    </p>
                  </>
                )}
              </div>
              {busy && (
                <p role="status" className="flex items-center gap-2 text-slate-600">
                  <RefreshCw className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />{t.execution.working}
                </p>
              )}
              {pending && earlierGrants.length > 0 && <p className="text-slate-600">{earlierGrants.some((g) => g.policy_version !== intent.policy_version) ? t.execution.roundHintPolicy : t.execution.roundHint}</p>}
              {earlierGrants.length > 0 && (
                <p className="text-slate-600">
                  {t.execution.earlierGrants}{' '}
                  {earlierGrants.map((g) => `${routeWord(g.route_id)} (${g.on_behalf_of ? fill(I.grantedFor, { person: g.approved_by, other: g.on_behalf_of }) : g.approved_by}, ${fill(t.execution.round, { n: g.round || 1 })})`).join(' · ')}
                </p>
              )}
              <ReevaluationNote events={timeline?.data?.events || []} intent={intent} />
              {waitsForPolicy && <Note kind="warn"><p>{B.policyChangedPending}</p><PollNote status={reevaluation.status} onRefresh={reevaluation.resume} /></Note>}
              <RunningNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
              {isFinal(intent.state) && (
                <div className="flex items-center gap-3 text-sm text-slate-700">
                  <Art name={stateArt(intent.state)} className="hidden h-9 w-9 shrink-0 sm:inline-grid" />
                  <div className="space-y-1.5">
                    <StatusBadge value={intent.state} />
                    {failure && <p>{failure}</p>}
                    <ResolutionNote detail={detail!} />
                  </div>
                </div>
              )}
              {nextRole && (
                <Note>
                  <p>{review ? B.quarantineRoleNote : pending ? `${B.awaitingPrefix} ${remaining.map(routeWord).join(` ${B.andWord} `)}` : B.unknownRoleNote}</p>
                  <button type="button" disabled={actionDisabled} className="btn-primary mt-3" onClick={() => { setNotice(null); void switchDemoRole(nextRole.id); }}>
                    {B.switchToPrefix} {roleLabel(nextRole.id, nextRole.label)}
                  </button>
                  <p className="mt-2 text-xs">{B.roleSwitchNote}</p>
                </Note>
              )}
              {ownAction && <Note kind="warn">{t.errors.SELF_REVIEW_FORBIDDEN}</Note>}
              {intent.state === 'PENDING_APPROVAL' && (
                <>
                  {selfApprovalBlocked && (
                    <Note kind="warn">{B.selfApprovalDisabled}</Note>
                  )}
                  {sameApprover && (
                    <Note kind="warn">{t.errors.SAME_APPROVER_FORBIDDEN}</Note>
                  )}
                  {elsewhere.map((r) => (
                    <Note key={r.route_id}>{fill(I.assigned, { person: r.assigned_to!, route: routeWord(r.route_id) })}</Note>
                  ))}
                  {way?.delegation && <Note>{fill(I.behalfHint, { person: way.delegation.delegator, time: formatTime(way.delegation.ends_at) })}</Note>}
                  <div className="flex flex-wrap items-end gap-3">
                    {(ways.length > 1 || (ways.length === 1 && !way)) && (
                      <div className="min-w-[13rem] flex-1 sm:flex-none">
                        <label className="label" htmlFor="way">{ui.approveAs}</label>
                        <select id="way" value={way?.key || ''} onChange={(e) => setWayKey(e.target.value)} className="input">
                          {!way && <option value="">{I.choose}</option>}
                          {ways.map((w) => <option key={w.key} value={w.key}>{ways.some((o) => o.delegation) ? wayLabel(w) : routeWord(w.route)}</option>)}
                        </select>
                      </div>
                    )}
                    <div className="min-w-[15rem] flex-[1_1_100%] md:flex-1">
                      <label className="label" htmlFor="comment">{B.commentLabel}</label>
                      <input
                        id="comment"
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder={B.commentPlaceholder}
                        className="input"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={actionDisabled || waitsForPolicy || !way}
                      onClick={() =>
                        void runAction(async () => {
                          const res = await api.approve(token, intent, approvalBy(way!, reason));
                          return { intent: res.intent, text: `${routeWord(way!.route)} ${B.routeApprovedMid} ${stateWord(res.intent.state)}` };
                        })
                      }
                      className="btn-approve min-w-[9rem] max-w-full flex-1 sm:flex-none"
                    >
                      <span className="truncate">{way?.delegation ? fill(I.approveFor, { person: way.delegation.delegator }) : B.approveBtn}</span>
                    </button>
                    <button
                      type="button"
                      disabled={actionDisabled || (!managing && !intent.required_routes.some(canApproveRoute) && !rejectWith(detail!, canApproveRoute)) || !reason.trim()}
                      onClick={() =>
                        void runAction(async (aid) => {
                          const res = await api.reject(token, aid, reason.trim(), managing ? undefined : rejectWith(detail!, canApproveRoute));
                          return { intent: res.intent, text: B.intentRejected };
                        })
                      }
                      className="btn-danger min-w-[7rem] flex-1 sm:flex-none"
                    >
                      <span>{B.rejectBtn}</span>
                    </button>
                  </div>
                </>
              )}

              {intent.state === 'QUARANTINED' && (
                <>
                  <Note kind="warn">{failure && `${failure} `}{B.quarantineBanner}</Note>
                  <div className="flex flex-wrap items-end gap-3">
                  <div className="min-w-[15rem] flex-[1_1_100%] md:flex-1">
                    <label className="label">{B.reviewReasonLabel}</label>
                    <input
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder={B.reviewReasonPlaceholder}
                      className="input"
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={actionDisabled || !!missing || !may('release_quarantine') || !reason.trim()}
                      onClick={() =>
                        void runAction(async () => {
                          const res = await api.releaseQuarantine(token, intent, { mode: 'recheck', reason: reason.trim() });
                          return { intent: res.intent, text: `${B.releasedRechecked} ${stateWord(res.intent.state)}` };
                        })
                      }
                      className="btn-approve"
                    >
                      <span>{B.releaseRecheckBtn}</span>
                    </button>
                    <button
                      type="button"
                      disabled={actionDisabled || !!missing || !may('close_quarantine') || !reason.trim()}
                      onClick={() =>
                        void runAction(async () => {
                          const res = await api.releaseQuarantine(token, intent, { mode: 'reject', reason: reason.trim() });
                          return { intent: res.intent, text: B.quarantineRejected };
                        })
                      }
                      className="btn-danger"
                    >
                      <span>{B.rejectCloseBtn}</span>
                    </button>
                  </div>
                  </div>
                </>
              )}

              {intent.state === 'UNKNOWN' && (
                <>
                  <Note kind="warn">{failure && `${failure} `}{B.unknownBanner}</Note>
                  <ReconcileNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
                  <fieldset disabled={actionDisabled || !!missing || !may('resolve_unknown') || confirming}>
                    <legend className="label">{B.resolveQuestion}</legend>
                    <div className="mt-1.5 grid gap-3 xl:grid-cols-3">
                      {RESOLUTIONS.map((value) => (
                        <label
                          key={value}
                          className={`flex cursor-pointer items-start gap-2.5 px-3 py-2.5 text-sm ${
                            outcome === value ? 'pick-on' : 'pick'
                          }`}
                        >
                          <input
                            type="radio"
                            name="outcome"
                            value={value}
                            checked={outcome === value}
                            onChange={() => setOutcome(value)}
                            className="mt-0.5 accent-accent-600"
                          />
                          <span>
                            <span className="font-semibold text-slate-900">{B.resolveOptions[value].title}</span>
                            <span className="block text-xs text-slate-600">{B.resolveOptions[value].text}</span>
                            {value === 'NOT_APPLIED' && liveUntil && liveUntil > Date.now() && (
                              <span className="block text-xs font-medium text-amber-900">
                                {fill(B.resolveNotYet, { time: formatTime(new Date(liveUntil).toISOString()) })}
                              </span>
                            )}
                          </span>
                        </label>
                      ))}
                    </div>
                  </fieldset>
                  <div className="grid items-end gap-3 xl:grid-cols-[1fr_1fr_auto]">
                    <div>
                      <label className="label">{B.evidenceRefLabel}</label>
                      <input
                        value={evidenceRef}
                        onChange={(e) => setEvidenceRef(e.target.value)}
                        placeholder={B.evidenceRefPlaceholder}
                        className="input"
                      />
                    </div>
                    <div>
                      <label className="label">{B.reconciliationNoteLabel}</label>
                      <input
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder={B.reconciliationNotePlaceholder}
                        className="input"
                      />
                    </div>
                    {!(confirming && outcome) && (
                      <button
                        type="button"
                        disabled={actionDisabled || !!missing || !may('resolve_unknown') || !outcome || !reason.trim() || !evidenceRef.trim()}
                        onClick={() => setConfirming(true)}
                        className="btn-primary"
                      >
                        {B.resolveContinue}
                      </button>
                    )}
                  </div>
                  {confirming && outcome && (
                    <div role="group" aria-label={B.confirmIrreversible} tabIndex={-1} ref={focusOnMount} className="flex flex-wrap items-center gap-2.5 rounded-[5px] border border-border border-l-2 border-l-[#dc2626] bg-[#fafafa] px-4 py-2.5 text-sm">
                      <span className="font-medium text-slate-900">
                        {B.confirmIrreversible} {B.resolveOptions[outcome].title}
                      </span>
                      <button
                        type="button"
                        disabled={actionDisabled || !managing || !reason.trim() || !evidenceRef.trim()}
                        onClick={() =>
                          void runAction(async (aid) => {
                            const { intent: after } = await api.resolveUnknown(token, aid, {
                              outcome,
                              reason: reason.trim(),
                              evidence_ref: evidenceRef.trim(),
                            });
                            return { intent: after, text: `${B.unknownReconciled} ${stateWord(after.state)}` };
                          })
                        }
                        className="btn-primary"
                      >
                        {B.confirmBtn}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirming(false)}
                        className="btn-quiet"
                      >
                        {t.common.cancel}
                      </button>
                    </div>
                  )}
                </>
              )}
            </section>
            {pending && (
              <HandOver key={`${intent.action_id}|${round}|${routes.filter((r) => r.may_reassign).map((r) => r.route_id + r.assigned_to).join()}`}
                intent={intent} routes={routes.filter((r) => r.may_reassign)} disabled={actionDisabled}
                onSend={(body) => void runAction(async () => {
                  const res = await api.reassign(token, intent, body);
                  const to = { person: res.reassignment.assigned_to, route: routeWord(res.reassignment.route_id) };
                  const text = fill(people.handOver.done, to);
                  return res.verified ? { intent: res.intent, text } : { intent: res.intent, kind: 'warn', text: `${text} ${fill(people.handOver.unverified, to)}` };
                })} />
            )}
              </div>
            </div>

              <ActionChecks detail={detail!} className="card px-4 py-3" />
              <div className="folds">
              <ActionRecord detail={detail!} timeline={timeline} />
              <Section title={ui.technical}>
                <dl className="grid gap-x-10 gap-y-2 md:grid-cols-2">
                  {([
                    [ui.actionId, <CopyHash value={intent.action_id} length={24} />],
                    [ui.toolName, intent.tool_name],
                    [ui.stateCode, `${intent.state} · v${intent.version}`],
                    [ui.whyResult, reasonCode || '—'],
                    [ui.rules, evalResult?.matched_rules?.join(', ') || '—'],
                    ['tenant_id', intent.tenant_id],
                    ['subject_id', intent.subject_id || '—'],
                    ['policy_version', <CopyHash value={intent.policy_version} />],
                    ['source_version', intent.fact_source_version || '—'],
                    ['snapshot_hash', <CopyHash value={intent.fact_snapshot_hash} />],
                    ['action_hash', <CopyHash value={intent.action_hash} />],
                    ...(evalResult?.notify_channels?.length ? [[ui.notifies, evalResult.notify_channels.join(', ')]] : []),
                    ...(intent.manual_resolve_evidence_ref ? [['evidence_ref', intent.manual_resolve_evidence_ref]] : []),
                  ] as [string, React.ReactNode][]).map(([name, value]) => (
                    <div key={name} className="flex items-baseline justify-between gap-3 border-b border-slate-100 py-1.5">
                      <dt className="shrink-0 text-slate-500">{name}</dt>
                      <dd className="min-w-0 text-right font-mono text-xs text-slate-800">{value}</dd>
                    </div>
                  ))}
                </dl>
                <div className="mt-3 grid gap-3 md:grid-cols-2">
                  {([[ui.rawRequest, intent.action?.arguments], [ui.rawFacts, intent.fact_snapshot]] as const).map(([name, value]) => value && (
                    <div key={name} className="min-w-0">
                      <p className="font-mono text-xs text-slate-500">{name}</p>
                      <pre className="mt-1.5 max-h-56 overflow-auto rounded-[5px] border border-border bg-[#f4f4f5] p-3.5 font-mono text-xs text-slate-800">{JSON.stringify(value, null, 2)}</pre>
                    </div>
                  ))}
                </div>
              </Section>
              </div>
          </div>
        )}
      </div>
    </div>
  );
}
