import { AlertTriangle, CheckCircle2, Clock, RefreshCw, ShieldAlert, XCircle } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { CopyHash, formatMoney, formatTime, StatusBadge } from '../components/ui';
import type { IntentDetailResponse, IntentSummary, PolicyResult } from '../types';

type TabState = 'PENDING_APPROVAL' | 'QUARANTINED' | 'UNKNOWN';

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
  ];
  const initialTab = (searchParams.get('state') as TabState) || 'PENDING_APPROVAL';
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
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string; actionId?: string } | null>(null);
  const detailSeqRef = useRef(0);
  const detailAbortRef = useRef<AbortController | null>(null);

  const [routeId, setRouteId] = useState('');
  const [reason, setReason] = useState('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [confirmUnknown, setConfirmUnknown] = useState<'SUCCEEDED' | 'FAILED' | null>(null);

  const loadList = useCallback(async () => {
    const seq = ++listSeq.current;
    setLoading(true);
    try {
      const [statsRes, listRes] = await Promise.all([
        api.stats(token),
        api.listIntents(token, { state: tab, limit: 50 }),
      ]);
      if (seq !== listSeq.current) return;
      setCounts(statsRes.by_state || {});
      setItems(listRes.items || []);
      if (listRes.items?.length && !listRes.items.some((i) => i.action_id === selectedId)) {
        setSelectedId(listRes.items[0].action_id);
      } else if (!listRes.items?.length) {
        setSelectedId('');
        setDetail(null);
      }
    } catch (e) {
      if (seq === listSeq.current) setNotice({ kind: 'err', text: e instanceof Error ? e.message : B.loadListErr });
    } finally {
      if (seq === listSeq.current) setLoading(false);
    }
  }, [token, tab, selectedId, B.loadListErr]);

  const loadDetail = useCallback(async (actionId: string) => {
    detailAbortRef.current?.abort();
    const seq = ++detailSeqRef.current;
    // Immediately clear stale detail & form inputs while fetching the new intent.
    setDetail(null);
    setRouteId('');
    setReason('');
    setEvidenceRef('');
    setConfirmUnknown(null);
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
      const granted = new Set(d.approval_grants.map((g) => g.route_id));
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

  useEffect(() => {
    setSelectedId('');
    setDetail(null);
    setNotice(null);
  }, [meta?.approver.tenant_id]);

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

  const switchTab = (next: TabState) => {
    setTab(next);
    setSelectedId('');
    setDetail(null);
    setReason('');
    setEvidenceRef('');
    setNotice(null);
    setSearchParams({ state: next });
  };

  const runAction = async (fn: (targetActionId: string) => Promise<string>) => {
    // Guard against submitting against a stale detail pane during rapid switching.
    if (busy || changingRole || !detail || detailLoading || !selectedId || selectedId !== detail.intent.action_id) {
      setNotice({ kind: 'err', text: B.stillLoadingErr });
      return;
    }
    const targetActionId = detail.intent.action_id;
    setBusy(true);
    setNotice(null);
    try {
      const msg = await fn(targetActionId);
      if (meta?.demo_mode) await demo.refresh();
      setNotice({ kind: 'ok', text: msg, actionId: targetActionId });
      setReason('');
      setEvidenceRef('');
      setConfirmUnknown(null);
      await loadList();
      if (selectedId === targetActionId) await loadDetail(targetActionId);
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof Error ? e.message : B.actionFailedErr });
    } finally {
      setBusy(false);
    }
  };

  const intentReady = Boolean(detail && !detailLoading && selectedId && detail.intent.action_id === selectedId);
  const intent = intentReady ? detail!.intent : null;
  const actionDisabled = busy || changingRole || loading || !intentReady;
  const evalResult = (intent?.result || null) as PolicyResult | null;
  const grantedSet = new Set((detail?.approval_grants || []).map((g) => g.route_id));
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
  const missing = pending && !remaining.some(canApproveRoute) ? remaining[0]
    : review && !managing && !canApproveRoute('quarantine') ? 'quarantine'
    : intent?.state === 'UNKNOWN' && !managing ? '*' : undefined;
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
          const count = counts[item.state] || 0;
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
          className={`rounded-lg border px-3 py-2 text-xs ${
            notice.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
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
                {B.noIntentsPrefix} {tab}
              </div>
            ) : (
              items.map((it) => {
                const selected = it.action_id === selectedId;
                return (
                  <button
                    key={it.action_id}
                    type="button"
                    disabled={busy || changingRole}
                    onClick={() => setSelectedId(it.action_id)}
                    className={`w-full text-left px-3.5 py-3 transition-colors ${
                      selected ? 'bg-indigo-50/60 ring-1 ring-inset ring-indigo-200' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-slate-900 truncate">{it.tool_name}</span>
                      <StatusBadge value={it.state} />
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
                      <StatusBadge value={intent.state} />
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
                        <dt className="text-slate-500">evidence_ref</dt>
                        <dd className="font-mono text-slate-800 break-all">{intent.manual_resolve_evidence_ref}</dd>
                      </div>
                    )}
                  </dl>
                  {intent.fact_snapshot && (
                    <pre className="mt-2.5 max-h-40 overflow-auto rounded-md border border-border bg-slate-50 p-2.5 font-mono text-[11px] text-slate-700">
                      {JSON.stringify(intent.fact_snapshot, null, 2)}
                    </pre>
                  )}
                </div>

                <div>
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
                </div>
              </div>

              {/* Multi-route approval progress */}
              {intent.required_routes.length > 0 && (
                <div className="p-5">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{B.approvalRoutes}</div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {intent.required_routes.map((route) => {
                      const grant = detail?.approval_grants.find((g) => g.route_id === route);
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
                </div>
              )}

              {/* Action controls */}
              <div className="bg-slate-50/60 p-5 space-y-3">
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
                {intent.state === 'PENDING_APPROVAL' && (
                  <>
                    {selfApprovalBlocked && (
                      <div className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                        <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                        <span>{B.selfApprovalDisabled}</span>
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
                        disabled={actionDisabled || !routeId || !canApproveRoute(routeId) || grantedSet.has(routeId) || selfApprovalBlocked}
                        onClick={() =>
                          void runAction(async (aid) => {
                            const res = await api.approve(token, aid, { route_id: routeId, comment: reason });
                            return `${B.routeApprovedPrefix} "${routeId}" ${B.routeApprovedMid} ${res.intent.state}.`;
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
                            return `${B.intentRejected} (${res.intent.state}).`;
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
                      <span>{B.quarantineBanner}</span>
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
                        disabled={actionDisabled || !!missing || !reason.trim()}
                        onClick={() =>
                          void runAction(async (aid) => {
                            const res = await api.releaseQuarantine(token, aid, { mode: 'recheck', reason: reason.trim() });
                            return `${B.releasedRechecked} ${res.intent.state}.`;
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-md bg-purple-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-purple-700 disabled:opacity-50"
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        <span>{B.releaseRecheckBtn}</span>
                      </button>
                      <button
                        type="button"
                        disabled={actionDisabled || !!missing || !reason.trim()}
                        onClick={() =>
                          void runAction(async (aid) => {
                            const res = await api.releaseQuarantine(token, aid, { mode: 'reject', reason: reason.trim() });
                            return `${B.quarantineRejected} (${res.intent.state}).`;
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
                      <span>{B.unknownBanner}</span>
                    </div>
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
                    {!confirmUnknown ? (
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={actionDisabled || !!missing || !reason.trim() || !evidenceRef.trim()}
                          onClick={() => setConfirmUnknown('SUCCEEDED')}
                          className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                        >
                          {B.markSucceededBtn}
                        </button>
                        <button
                          type="button"
                          disabled={actionDisabled || !!missing || !reason.trim() || !evidenceRef.trim()}
                          onClick={() => setConfirmUnknown('FAILED')}
                          className="rounded-md bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700 disabled:opacity-50"
                        >
                          {B.markFailedBtn}
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-2 rounded-md border border-rose-200 bg-white px-3 py-2 text-xs">
                        <span className="font-medium text-rose-800">
                          {B.confirmIrreversible} {confirmUnknown}?
                        </span>
                        <button
                          type="button"
                          disabled={actionDisabled || !managing || !reason.trim() || !evidenceRef.trim()}
                          onClick={() =>
                            void runAction(async (aid) => {
                              const res = await api.resolveUnknown(token, aid, {
                                outcome: confirmUnknown,
                                reason: reason.trim(),
                                evidence_ref: evidenceRef.trim(),
                              });
                              return `${B.unknownReconciled} ${res.intent.state}.`;
                            })
                          }
                          className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800"
                        >
                          {B.confirmBtn} {confirmUnknown}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmUnknown(null)}
                          className="rounded-md border border-border px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50"
                        >
                          {t.common.cancel}
                        </button>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
