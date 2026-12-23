import { AlertTriangle, CheckCircle2, Clock, RefreshCw, ShieldAlert, XCircle } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { credentialLiveUntil, currentGrants, GIVE_UP_AFTER, isFinal, isRunning, movesByItself, nextRefresh, RUNNING_STATES } from '../execution';
import { fill, useI18n } from '../i18n';
import { explainError, explainFailure } from '../i18n/explain';
import { ActionRecord, LiveState, ReconcileNote, ResolutionNote, RunningNote } from '../components/ActionRecord';
import { ActionChecks } from '../components/Checks';
import { CopyHash, formatMoney, formatTime, StatusBadge } from '../components/ui';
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

// The group and not its button, so that a second Enter does not confirm.
const focusOnMount = (el: HTMLElement | null) => el?.focus();

export function Inbox() {
  const { token, meta, switchDemoRole, loading: changingRole } = useAuth();
  const { t, roleLabel } = useI18n();
  const B = t.inbox;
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
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [items, setItems] = useState<IntentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>(searchParams.get('action_id') || '');
  const [detail, setDetail] = useState<IntentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [loading, setLoading] = useState(false);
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

  const [routeId, setRouteId] = useState('');
  const [reason, setReason] = useState('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [outcome, setOutcome] = useState<ResolveOutcome | ''>('');
  const [confirming, setConfirming] = useState(false);

  const readList = useCallback(async () => {
    const seq = ++listSeq.current;
    const answers = await Promise.all([
      api.stats(token),
      ...(tab === 'RUNNING' ? RUNNING_STATES : [tab]).map((state) => api.listIntents(token, { state, limit: 50 })),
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
    // In the running tab every action leaves the list sooner or later; its result matters.
    const id = selected.current;
    if (!id || (id !== pinned.current && !byId.has(id) && tab !== 'RUNNING')) select(found[0]?.action_id || '');
  }, [token, tab, select]);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      await readList();
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof Error ? e.message : B.loadListErr });
    } finally {
      setLoading(false);
    }
  }, [readList, B.loadListErr]);

  const loadDetail = useCallback(async (actionId: string) => {
    detailAbortRef.current?.abort();
    const seq = ++detailSeqRef.current;
    // Immediately clear stale detail & form inputs while fetching the new intent.
    setDetail(null);
    setRouteId('');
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
      const granted = new Set(currentGrants(d).map((g) => g.route_id));
      const pending = d.intent.required_routes.filter(r => !granted.has(r));
      const routes = meta?.approver.allowed_routes || [];
      const pendingRoute = pending.find(r => routes.includes(r)) || pending[0] || '';
      setRouteId(pendingRoute);
    } catch (e) {
      if (ctrl.signal.aborted || seq !== detailSeqRef.current) return;
      setNotice({ kind: 'err', text: e instanceof Error ? e.message : B.loadDetailErr });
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
    if (seq === detailSeqRef.current) setDetail(d);
  }, [token, selectedId]);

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
      ? { kind: shown.state === 'SUCCEEDED' ? 'ok' : 'warn', text: fill(t.execution.finishedNotice, { state: shown.state }), actionId: n.actionId }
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
  const runAction = async (fn: (targetActionId: string) => Promise<{ intent: IntentSummary; text: string }>) => {
    // Guard against submitting against a stale detail pane during rapid switching.
    if (busy || changingRole || !detail || detailLoading || !selectedId || selectedId !== detail.intent.action_id) {
      setNotice({ kind: 'err', text: B.stillLoadingErr });
      return;
    }
    const targetActionId = detail.intent.action_id;
    setBusy(true);
    setNotice(null);
    try {
      const { intent: after, text } = await fn(targetActionId);
      const follow = isRunning(after.state);
      pinned.current = follow ? targetActionId : '';
      if (meta?.demo_mode) await demo.refresh();
      setNotice({ kind: 'ok', text: follow ? t.execution.queuedNotice : text, actionId: targetActionId, follow });
      setReason('');
      setEvidenceRef('');
      setOutcome('');
      setConfirming(false);
      await loadList();
      if (selected.current === targetActionId) await loadDetail(targetActionId);
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, B.actionFailedErr, credentialLiveUntil(detail)) });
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
  const isSelfActor = Boolean(
    intent &&
      meta?.approver.approver_id &&
      meta.approver.approver_id.trim().toLowerCase() === intent.actor_id.trim().toLowerCase(),
  );
  const routeDisallowsSelf = (r: string) => Boolean(evalResult?.self_approval_disallowed?.[r]);
  const selfApprovalBlocked = Boolean(routeId && isSelfActor && routeDisallowsSelf(routeId));

  const remaining = (intent?.required_routes || []).filter(r => !grantedSet.has(r));
  const managing = !!meta?.approver.can_manage || canApproveRoute('*');
  const pending = intent?.state === 'PENDING_APPROVAL';
  const review = intent?.state === 'QUARANTINED';
  const round = intent?.approval_round || 1;
  const failure = intent && explainFailure(intent, t);
  // The clock of this computer may be off, so this is only a hint; the server decides.
  const liveUntil = detail ? credentialLiveUntil(detail) : undefined;
  const missing = pending && !remaining.some(canApproveRoute) ? remaining[0]
    : review && !managing && !canApproveRoute('quarantine') ? 'quarantine'
    : intent?.state === 'UNKNOWN' && !managing ? '*' : undefined;
  // An older server does not list the actions; it refuses the wrong ones.
  const may = (action: ManualAction) => !detail?.manual_actions || detail.manual_actions.includes(action);
  const ownAction = !missing && ((review && !may('release_quarantine')) || (intent?.state === 'UNKNOWN' && !may('resolve_unknown')));
  const me = meta?.approver.approver_id.trim().toLowerCase();
  const sameApprover = pending && !may('approve') && !selfApprovalBlocked && remaining.some(canApproveRoute)
    && grants.some((g) => g.approved_by.trim().toLowerCase() === me);
  const nextRole = meta?.demo_mode && missing
    ? meta.demo_roles?.find(r => r.allowed_routes?.includes(missing))
    : undefined;
  const routeLabel = (id: string) => id.charAt(0).toUpperCase() + id.slice(1);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">{B.title}</h1>
          <p className="text-xs text-slate-500">{B.subtitle}</p>
        </div>
        <button
          type="button"
          disabled={busy || changingRole}
          onClick={() => { void loadList(); void loadDetail(selectedId); }}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{t.common.refresh}</span>
        </button>
      </div>

      <div className="flex items-center gap-1 border-b border-border overflow-x-auto">
        {tabs.map((item) => {
          const count = item.state === 'RUNNING'
            ? RUNNING_STATES.reduce((sum, state) => sum + (counts[state] || 0), 0)
            : counts[item.state] || 0;
          const active = tab === item.state;
          return (
            <button
              key={item.state}
              type="button"
              disabled={busy || changingRole}
              onClick={() => switchTab(item.state)}
              className={`inline-flex items-center gap-2 border-b-2 px-2 sm:px-3 py-2 text-xs font-medium whitespace-nowrap transition-colors ${
                active
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <span>{item.label}</span>
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                  count > 0 ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-500'
                }`}
              >
                {count}
              </span>
            </button>
          );
        })}
      </div>

      {notice && (
        <div
          role={notice.kind === 'err' ? 'alert' : 'status'}
          className={`rounded-lg border px-3 py-2 text-xs ${
            notice.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : notice.kind === 'warn'
                ? 'border-amber-200 bg-amber-50 text-amber-900'
                : 'border-rose-200 bg-rose-50 text-rose-700'
          }`}
        >
          {notice.text}
          {notice.actionId && meta?.demo_mode && <Link className="ml-2 inline-block font-semibold underline" to="/playground">{B.backToLedger}</Link>}
          {notice.actionId && (
            <Link className="ml-2 inline-block font-semibold underline" to={'/audit?action_id=' + encodeURIComponent(notice.actionId)}>{B.viewAuditTrail}</Link>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left list */}
        <div className="min-w-0 lg:col-span-4 rounded-lg border border-border bg-white shadow-sm overflow-hidden">
          <div className="border-b border-border bg-slate-50/70 px-3 py-2 text-[11px] font-medium uppercase tracking-wider text-slate-500">
            {B.queue} ({items.length})
          </div>
          <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
            {items.length === 0 ? (
              <div className="px-4 py-12 text-center text-xs text-slate-500">
                {B.noIntentsPrefix} {tab === 'RUNNING' ? B.tabRunning : tab}
              </div>
            ) : (
              items.map((it) => {
                const current = it.action_id === selectedId;
                return (
                  <button
                    key={it.action_id}
                    type="button"
                    disabled={busy || changingRole}
                    aria-current={current}
                    onClick={() => { pinned.current = ''; select(it.action_id); }}
                    className={`w-full text-left px-3.5 py-3 transition-colors ${
                      current ? 'bg-indigo-50/60 ring-1 ring-inset ring-indigo-200' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-slate-900 truncate">{it.tool_name}</span>
                      <LiveState state={it.state} />
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500 font-mono">
                      <span className="truncate">{it.action_id.slice(0, 16)}…</span>
                      <span>{formatTime(it.created_at)}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-600 truncate">
                      actor: <span className="font-mono">{it.actor_id}</span>
                      {it.failure_reason ? ` · ${it.failure_reason}` : ''}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right detail workspace */}
        <div className="min-w-0 [overflow-wrap:anywhere] lg:col-span-8 rounded-lg border border-border bg-white shadow-sm">
          {!intent ? (
            <div className="flex h-full min-h-[320px] items-center justify-center p-8 text-xs text-slate-400">
              {B.selectPrompt}
            </div>
          ) : (
            <div className="divide-y divide-border">
              {/* Summary */}
              <div className="p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-sm font-semibold text-slate-900">{intent.tool_name}</h2>
                      <LiveState state={intent.state} />
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                        v{intent.version}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                      <CopyHash value={intent.action_id} length={24} />
                      <span>·</span>
                      <span className="font-mono">
                        {intent.action?.target.type}/{intent.action?.target.id}
                      </span>
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[11px] text-slate-500">{B.amount}</div>
                    <div className="font-mono text-base font-semibold text-slate-900">
                      {formatMoney(intent.action?.arguments)}
                    </div>
                  </div>
                </div>

                {intent.action?.arguments && (
                  <pre className="mt-3 overflow-x-auto rounded-md border border-border bg-slate-50 p-3 font-mono text-xs text-slate-700">
                    {JSON.stringify(intent.action.arguments, null, 2)}
                  </pre>
                )}
              </div>

              {/* Identity boundary */}
              <div className="grid grid-cols-1 gap-4 p-5 md:grid-cols-2">
                <div className="rounded-md border border-emerald-200 bg-emerald-50/40 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-800">
                    {B.trustedContext}
                  </div>
                  <dl className="mt-2 space-y-1 font-mono text-xs text-slate-700">
                    <div className="flex justify-between">
                      <dt className="text-slate-500">tenant_id</dt>
                      <dd className="ml-2 break-all">{intent.tenant_id}</dd>
                    </div>
                    <div className="flex justify-between">
                      <dt className="text-slate-500">actor_id</dt>
                      <dd>{intent.actor_id}</dd>
                    </div>
                    <div className="flex justify-between">
                      <dt className="text-slate-500">subject_id</dt>
                      <dd>{intent.subject_id || '—'}</dd>
                    </div>
                  </dl>
                </div>

                <div className="rounded-md border border-amber-200 bg-amber-50/40 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-800">
                    {B.untrustedDeclaration}
                  </div>
                  <p className="mt-2 text-xs text-slate-700">
                    {intent.action?.intent_summary || <span className="italic text-slate-400">{B.noIntentSummary}</span>}
                  </p>
                  {intent.action?.evidence_refs && intent.action.evidence_refs.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {intent.action.evidence_refs.map((ref) => (
                        <span key={ref} className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-amber-900 ring-1 ring-amber-200">
                          {ref}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Facts & Rules */}
              <div className="grid grid-cols-1 gap-4 p-5 md:grid-cols-2">
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{B.factSnapshot}</div>
                  <dl className="mt-2 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between">
                      <dt className="text-slate-500">source_version</dt>
                      <dd className="font-mono text-slate-800">{intent.fact_source_version || '—'}</dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-slate-500">snapshot_hash</dt>
                      <dd><CopyHash value={intent.fact_snapshot_hash} /></dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-slate-500">action_hash</dt>
                      <dd><CopyHash value={intent.action_hash} /></dd>
                    </div>
                    {intent.manual_resolve_evidence_ref && (
                      <div className="flex items-center justify-between gap-2">
                        <dt className="shrink-0 text-slate-500">evidence_ref</dt>
                        <dd className="min-w-0 text-right font-mono text-slate-800 [overflow-wrap:anywhere]">{intent.manual_resolve_evidence_ref}</dd>
                      </div>
                    )}
                  </dl>
                  {intent.fact_snapshot && (
                    <pre className="mt-2.5 max-h-40 overflow-auto rounded-md border border-border bg-slate-50 p-2.5 font-mono text-[11px] text-slate-700">
                      {JSON.stringify(intent.fact_snapshot, null, 2)}
                    </pre>
                  )}
                </div>

                {/* The answer of the downstream replaces the stored evaluation; the timeline still has it. */}
                {(!isFinal(intent.state) || evalResult?.reason_code || intent.failure_reason) && <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{B.policyEvaluation}</div>
                  <div className="mt-2 space-y-1.5 text-xs">
                    <div className="flex flex-wrap gap-1 items-center justify-between">
                      <span className="text-slate-500">reason_code</span>
                      <span className="text-right break-all font-mono text-slate-800">{evalResult?.reason_code || intent.failure_reason || '—'}</span>
                    </div>
                    <div className="flex flex-wrap gap-1 pt-1">
                      {(evalResult?.matched_rules || []).map((rule) => (
                        <span key={rule} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                          {rule}
                        </span>
                      ))}
                    </div>
                    {evalResult?.notify_channels && evalResult.notify_channels.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1 pt-1">
                        <span className="text-[10px] font-medium text-slate-500">{B.notifyLabel}</span>
                        {evalResult.notify_channels.map((ch) => (
                          <span key={ch} className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800">
                            {ch}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>}
              </div>

              <ActionChecks detail={detail!} className="p-5" />

              {/* Multi-route approval progress */}
              {intent.required_routes.length > 0 && (
                <div className="p-5">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                    {B.approvalRoutes}{round > 1 && ` · ${fill(t.execution.round, { n: round })}`}
                  </div>
                  {pending && earlierGrants.length > 0 && <p className="mt-1 text-xs text-slate-600">{t.execution.roundHint}</p>}
                  <div className="mt-2 flex flex-wrap gap-2">
                    {intent.required_routes.map((route) => {
                      const grant = grants.find((g) => g.route_id === route);
                      return (
                        <div
                          key={route}
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs ${
                            grant
                              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                              : 'border-amber-200 bg-amber-50 text-amber-800'
                          }`}
                        >
                          {grant ? <CheckCircle2 className="h-3.5 w-3.5" /> : <Clock className="h-3.5 w-3.5" />}
                          <span className="font-mono font-medium">{route}</span>
                          {routeDisallowsSelf(route) && (
                            <span className="rounded bg-white/80 px-1 py-0.5 text-[10px] font-medium text-amber-900 ring-1 ring-amber-200">
                              {B.noSelfApproval}
                            </span>
                          )}
                          {grant && <span className="text-[11px] opacity-80">{B.approvedBy} {grant.approved_by}</span>}
                        </div>
                      );
                    })}
                  </div>
                  {earlierGrants.length > 0 && (
                    <p className="mt-2 text-[11px] text-slate-500">
                      {t.execution.earlierGrants}{' '}
                      {earlierGrants.map((g) => `${g.route_id} (${g.approved_by}, ${fill(t.execution.round, { n: g.round || 1 })})`).join(' · ')}
                    </p>
                  )}
                </div>
              )}

              {/* Action controls */}
              <div className="bg-slate-50/60 p-5 space-y-3">
                {busy && (
                  <p role="status" className="flex items-center gap-2 text-xs text-slate-600">
                    <RefreshCw className="h-3.5 w-3.5 motion-safe:animate-spin" aria-hidden="true" />{t.execution.working}
                  </p>
                )}
                <RunningNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
                {isFinal(intent.state) && (
                  <div className="space-y-1 rounded-md border border-border bg-white px-3 py-2 text-xs text-slate-700">
                    <p><StatusBadge value={intent.state} /> {intent.failure_reason && <code className="ml-1 font-mono text-[11px]">{intent.failure_reason}</code>}</p>
                    {failure && <p>{failure}</p>}
                    <ResolutionNote detail={detail!} />
                  </div>
                )}
                {meta?.demo_mode && (pending || nextRole) && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-indigo-200 bg-indigo-50 p-3 text-xs text-indigo-950">
                    <div role="status">
                      {pending ? (
                        <><strong>{grantedSet.size} {B.approvalsProgressOf} {intent.required_routes.length} {B.approvalsProgressSuffix}</strong>{' '}
                          {[...grantedSet].map(routeLabel).join(', ')}{grantedSet.size > 0 && ` ${B.approvedSuffix} `}
                          {B.awaitingPrefix} {remaining.map(routeLabel).join(` ${B.andWord} `)}.</>
                      ) : review ? B.quarantineRoleNote
                        : B.unknownRoleNote}
                      {nextRole && <p className="mt-1">{B.roleSwitchNote}</p>}
                    </div>
                    {nextRole && (
                      <button type="button" disabled={actionDisabled} className="rounded-md bg-indigo-700 px-3 py-2 font-medium text-white disabled:opacity-50"
                        onClick={() => { setNotice(null); void switchDemoRole(nextRole.id); }}>
                        {B.switchToPrefix} {roleLabel(nextRole.id, nextRole.label)}
                      </button>
                    )}
                  </div>
                )}
                {ownAction && (
                  <div className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                    <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                    <span>{t.errors.SELF_REVIEW_FORBIDDEN}</span>
                  </div>
                )}
                {intent.state === 'PENDING_APPROVAL' && (
                  <>
                    {selfApprovalBlocked && (
                      <div className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                        <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                        <span>{B.selfApprovalDisabled}</span>
                      </div>
                    )}
                    {sameApprover && (
                      <div className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                        <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                        <span>{t.errors.SAME_APPROVER_FORBIDDEN}</span>
                      </div>
                    )}
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600">{B.approvalRouteLabel}</label>
                        <select
                          value={routeId}
                          onChange={(e) => setRouteId(e.target.value)}
                          className="mt-1 w-full rounded-md border border-border bg-white px-2.5 py-1.5 font-mono text-xs text-slate-800 focus:border-slate-400 focus:outline-none"
                        >
                          {intent.required_routes.map((r) => (
                            <option key={r} value={r} disabled={grantedSet.has(r) || !canApproveRoute(r)}>
                              {r} {grantedSet.has(r) ? B.routeApproved : canApproveRoute(r) ? '' : B.routeUnauthorized}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600">{B.commentLabel}</label>
                        <input
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder={B.commentPlaceholder}
                          className="mt-1 w-full rounded-md border border-border bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-400 focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={actionDisabled || !routeId || !canApproveRoute(routeId) || grantedSet.has(routeId) || selfApprovalBlocked || sameApprover}
                        onClick={() =>
                          void runAction(async () => {
                            const res = await api.approve(token, intent, { route_id: routeId, comment: reason });
                            return { intent: res.intent, text: `${B.routeApprovedPrefix} "${routeId}" ${B.routeApprovedMid} ${res.intent.state}.` };
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>{B.approveBtn}</span>
                      </button>
                      <button
                        type="button"
                        disabled={actionDisabled || (!managing && !intent.required_routes.some(canApproveRoute)) || !reason.trim()}
                        onClick={() =>
                          void runAction(async (aid) => {
                            const res = await api.reject(token, aid, reason.trim());
                            return { intent: res.intent, text: `${B.intentRejected} (${res.intent.state}).` };
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-md border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>{B.rejectBtn}</span>
                      </button>
                    </div>
                  </>
                )}

                {intent.state === 'QUARANTINED' && (
                  <>
                    <div className="flex items-start gap-2 rounded-md border border-purple-200 bg-purple-50 px-3 py-2 text-xs text-purple-800">
                      <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                      <span>{failure && `${failure} `}{B.quarantineBanner}</span>
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-600">{B.reviewReasonLabel}</label>
                      <input
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder={B.reviewReasonPlaceholder}
                        className="mt-1 w-full rounded-md border border-border bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-400 focus:outline-none"
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={actionDisabled || !!missing || !may('release_quarantine') || !reason.trim()}
                        onClick={() =>
                          void runAction(async () => {
                            const res = await api.releaseQuarantine(token, intent, { mode: 'recheck', reason: reason.trim() });
                            return { intent: res.intent, text: `${B.releasedRechecked} ${res.intent.state}.` };
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-md bg-purple-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-purple-700 disabled:opacity-50"
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        <span>{B.releaseRecheckBtn}</span>
                      </button>
                      <button
                        type="button"
                        disabled={actionDisabled || !!missing || !may('close_quarantine') || !reason.trim()}
                        onClick={() =>
                          void runAction(async () => {
                            const res = await api.releaseQuarantine(token, intent, { mode: 'reject', reason: reason.trim() });
                            return { intent: res.intent, text: `${B.quarantineRejected} (${res.intent.state}).` };
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-md border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>{B.rejectCloseBtn}</span>
                      </button>
                    </div>
                  </>
                )}

                {intent.state === 'UNKNOWN' && (
                  <>
                    <div className="flex items-start gap-2 rounded-md border border-orange-200 bg-orange-50 px-3 py-2 text-xs text-orange-900">
                      <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                      <span>{failure && `${failure} `}{B.unknownBanner}</span>
                    </div>
                    <ReconcileNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
                    <fieldset disabled={actionDisabled || !!missing || !may('resolve_unknown') || confirming}>
                      <legend className="text-[11px] font-medium text-slate-600">{B.resolveQuestion}</legend>
                      <div className="mt-1.5 grid gap-2">
                        {RESOLUTIONS.map((value) => (
                          <label
                            key={value}
                            className={`flex cursor-pointer items-start gap-2.5 rounded-md border bg-white px-3 py-2 text-xs focus-within:ring-2 focus-within:ring-slate-400 ${
                              outcome === value ? 'border-slate-900' : 'border-border hover:bg-slate-50'
                            }`}
                          >
                            <input
                              type="radio"
                              name="outcome"
                              value={value}
                              checked={outcome === value}
                              onChange={() => setOutcome(value)}
                              className="mt-0.5 accent-slate-900"
                            />
                            <span>
                              <span className="font-semibold text-slate-900">{B.resolveOptions[value].title}</span>
                              <span className="mt-0.5 block leading-relaxed text-slate-600">{B.resolveOptions[value].text}</span>
                              {value === 'NOT_APPLIED' && liveUntil && liveUntil > Date.now() && (
                                <span className="mt-1 block font-medium text-amber-900">
                                  {fill(B.resolveNotYet, { time: formatTime(new Date(liveUntil).toISOString()) })}
                                </span>
                              )}
                            </span>
                          </label>
                        ))}
                      </div>
                    </fieldset>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600">{B.evidenceRefLabel}</label>
                        <input
                          value={evidenceRef}
                          onChange={(e) => setEvidenceRef(e.target.value)}
                          placeholder={B.evidenceRefPlaceholder}
                          className="mt-1 w-full rounded-md border border-border bg-white px-2.5 py-1.5 font-mono text-xs text-slate-800 focus:border-slate-400 focus:outline-none"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600">{B.reconciliationNoteLabel}</label>
                        <input
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder={B.reconciliationNotePlaceholder}
                          className="mt-1 w-full rounded-md border border-border bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-400 focus:outline-none"
                        />
                      </div>
                    </div>
                    {!confirming || !outcome ? (
                      <button
                        type="button"
                        disabled={actionDisabled || !!missing || !may('resolve_unknown') || !outcome || !reason.trim() || !evidenceRef.trim()}
                        onClick={() => setConfirming(true)}
                        className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                      >
                        {B.resolveContinue}
                      </button>
                    ) : (
                      <div role="group" aria-label={B.confirmIrreversible} tabIndex={-1} ref={focusOnMount} className="flex flex-wrap items-center gap-2 rounded-md border border-rose-200 bg-white px-3 py-2 text-xs">
                        <span className="font-medium text-rose-800">
                          {B.confirmIrreversible} {B.resolveOptions[outcome].title} ({outcome})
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
                              return { intent: after, text: `${B.unknownReconciled} ${after.state}${outcome === 'NOT_APPLIED' ? ` (${outcome})` : ''}.` };
                            })
                          }
                          className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                        >
                          {B.confirmBtn}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirming(false)}
                          className="rounded-md border border-border px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50"
                        >
                          {t.common.cancel}
                        </button>
                      </div>
                    )}
                  </>
                )}
                <ActionRecord detail={detail!} />
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
