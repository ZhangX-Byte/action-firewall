import { ArrowUpRight, CheckCheck, ChevronDown, ChevronRight, Search } from 'lucide-react';
import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { ToolTile } from '../components/art';
import { formatTime, Note, PageHead, StatusBadge, Tabs } from '../components/ui';
import { AlertDeliveryBadge, WatchSeverityBadge } from '../components/WatchBuilder';
import { fill, useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useWords } from '../i18n/words';
import type { ActionAlert, AlertCounts, AlertNotifyStatus, WatchSeverity } from '../types';
import { usePolling } from '../usePolling';

const PAGE_SIZE = 40;
const SEVERITY_TABS: Array<WatchSeverity | 'all'> = ['all', 'critical', 'high', 'warning', 'info'];
const DELIVERY_FILTERS: Array<AlertNotifyStatus | ''> = [
  '',
  'NOTIFIED',
  'PARTIAL',
  'FAILED',
  'PENDING',
  'PREVIEW',
  'SUPPRESSED',
  'NONE',
];

export interface AlertsListState {
  items: ActionAlert[];
  counts: AlertCounts | null;
  total: number;
  offset: number;
}

export interface AlertReadTransitionResult {
  next: AlertsListState;
  needsRefill: boolean;
}

// Pure, StrictMode-safe state transition for marking an alert read (zero nested
// setState side effects, idempotent when React invokes updaters twice in StrictMode).
export function applyAlertReadTransition(
  prev: AlertsListState,
  alertId: string,
  nextCounts: AlertCounts,
  unreadOnly: boolean,
  pageSize = PAGE_SIZE,
): AlertReadTransitionResult {
  if (!unreadOnly) {
    return {
      next: {
        ...prev,
        counts: nextCounts,
        items: prev.items.map((a) => (a.alert_id === alertId ? { ...a, read: true } : a)),
      },
      needsRefill: false,
    };
  }
  const existed = prev.items.some((a) => a.alert_id === alertId);
  if (!existed) {
    return { next: { ...prev, counts: nextCounts }, needsRefill: false };
  }
  const filtered = prev.items.filter((a) => a.alert_id !== alertId);
  const nextTotal = Math.max(0, prev.total - 1);
  if (filtered.length === 0 && prev.offset > 0) {
    return {
      next: {
        items: filtered,
        counts: nextCounts,
        total: nextTotal,
        offset: Math.max(0, prev.offset - pageSize),
      },
      needsRefill: false, // offset change triggers a fresh loadAlerts
    };
  }
  const hasMoreAfterPage = prev.offset + filtered.length < nextTotal;
  return {
    next: {
      items: filtered,
      counts: nextCounts,
      total: nextTotal,
      offset: prev.offset,
    },
    needsRefill: hasMoreAfterPage,
  };
}

// Guards stale poll responses that began before a newer read mutation succeeded so
// an older list snapshot can never flip a newly-read alert back to unread.
export function shouldAcceptAlertsPoll(params: {
  aborted: boolean;
  pollSeq: number;
  currentSeq: number;
  pollIdentitySeq: number;
  currentIdentitySeq: number;
  pollReadEpoch: number;
  currentReadEpoch: number;
}): { accept: boolean; refetch: boolean } {
  if (params.aborted || params.pollSeq !== params.currentSeq || params.pollIdentitySeq !== params.currentIdentitySeq) {
    return { accept: false, refetch: false };
  }
  if (params.pollReadEpoch !== params.currentReadEpoch) {
    return { accept: false, refetch: true };
  }
  return { accept: true, refetch: false };
}

export interface AlertNavigationGuard {
  lastTarget: string;
}

// openAlertRequest decouples viewing the linked action from marking the alert read:
//  1. Navigation fires immediately and synchronously (never blocked on markAlertRead,
//     never re-triggered when an out-of-order POST later resolves, deduplicated on
//     rapid double-clicks via navGuard).
//  2. Marking read executes independently in the background, deduplicated per alert_id,
//     scoped to the active user/tenant identity, and skips unmounted state updates.
export async function openAlertRequest(params: {
  token: string;
  alert: Pick<ActionAlert, 'alert_id' | 'action_id' | 'read'>;
  inFlight: Set<string>;
  isCurrent: () => boolean;
  isMounted?: () => boolean;
  navGuard?: AlertNavigationGuard;
  onMarked: (counts: AlertCounts) => void;
  refreshBadge: () => void;
  navigate: (to: string) => void;
  markFn?: (token: string, alertId: string) => Promise<{ counts: AlertCounts }>;
}): Promise<void> {
  const {
    token,
    alert,
    inFlight,
    isCurrent,
    isMounted = () => true,
    navGuard,
    onMarked,
    refreshBadge,
    navigate,
    markFn = api.markAlertRead,
  } = params;
  const target = `/inbox?view=all&action_id=${encodeURIComponent(alert.action_id)}`;

  // 1. Navigate immediately if active & mounted, deduplicating rapid double-clicks
  //    to the exact same target so browser history never receives duplicate entries.
  if (isMounted() && isCurrent()) {
    if (!navGuard || navGuard.lastTarget !== target) {
      if (navGuard) navGuard.lastTarget = target;
      navigate(target);
    }
  }

  // 2. Fire mark-read independently; NEVER call navigate() after await.
  if (!alert.read && !inFlight.has(alert.alert_id)) {
    inFlight.add(alert.alert_id);
    try {
      const res = await markFn(token, alert.alert_id);
      if (isCurrent()) {
        if (isMounted()) {
          onMarked(res.counts);
        }
        refreshBadge();
      }
    } catch {
      // Never block opening the request, never falsely mark read or decrement counts.
    } finally {
      inFlight.delete(alert.alert_id);
    }
  }
}

export function Alerts() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const { tool: toolWord } = useWords();
  const W = t.watches;
  const c = t.console;
  const navigate = useNavigate();
  const { refreshBadge } = useOutletContext<{ refreshBadge: () => void }>();

  const identityKey = `${meta?.approver.tenant_id || ''}:${meta?.approver.approver_id || ''}`;
  const [searchParams, setSearchParams] = useSearchParams();
  const actionFilter = searchParams.get('action_id') || '';

  const [severity, setSeverity] = useState<WatchSeverity | 'all'>('all');
  const [deliveryStatus, setDeliveryStatus] = useState<AlertNotifyStatus | ''>('');
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [queryInput, setQueryInput] = useState(actionFilter);
  const [query, setQuery] = useState(actionFilter);

  const [listState, setListState] = useState<AlertsListState>({
    items: [],
    counts: null,
    total: 0,
    offset: 0,
  });
  const { items, counts, total, offset } = listState;
  const setOffset = useCallback((next: number | ((prev: number) => number)) => {
    setListState((prev) => ({
      ...prev,
      offset: typeof next === 'function' ? next(prev.offset) : next,
    }));
  }, []);

  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const reqSeq = useRef(0);
  const identitySeq = useRef(0);
  const readEpoch = useRef(0);
  const mountedRef = useRef(true);
  const navGuardRef = useRef<AlertNavigationGuard>({ lastTarget: '' });
  const inFlightReads = useRef<Set<string>>(new Set());
  const abortRef = useRef<AbortController>();
  const listStateRef = useRef(listState);
  listStateRef.current = listState;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      ++reqSeq.current;
      abortRef.current?.abort();
    };
  }, []);

  // Immediately clear stale rows & invalidate pending async mutations when switching user/tenant.
  useEffect(() => {
    ++identitySeq.current;
    ++reqSeq.current;
    ++readEpoch.current;
    navGuardRef.current.lastTarget = '';
    abortRef.current?.abort();
    inFlightReads.current.clear();
    setListState({ items: [], counts: null, total: 0, offset: 0 });
    setExpanded({});
    setError('');
  }, [identityKey]);

  useEffect(() => {
    const id = window.setTimeout(() => {
      setOffset(0);
      setQuery(queryInput.trim());
    }, 200);
    return () => window.clearTimeout(id);
  }, [queryInput, setOffset]);

  const loadAlerts = useCallback(async () => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const seq = ++reqSeq.current;
    const idSeq = identitySeq.current;
    const startEpoch = readEpoch.current;
    try {
      const page = await api.alerts(
        token,
        {
          severity: severity === 'all' ? '' : severity,
          notify_status: deliveryStatus,
          unread_only: unreadOnly,
          q: query,
          limit: PAGE_SIZE,
          offset,
        },
        ctrl.signal,
      );
      if (!mountedRef.current) return;
      const decision = shouldAcceptAlertsPoll({
        aborted: ctrl.signal.aborted,
        pollSeq: seq,
        currentSeq: reqSeq.current,
        pollIdentitySeq: idSeq,
        currentIdentitySeq: identitySeq.current,
        pollReadEpoch: startEpoch,
        currentReadEpoch: readEpoch.current,
      });
      if (!decision.accept) {
        if (decision.refetch) void loadAlerts();
        return;
      }
      setListState((prev) => ({
        ...prev,
        items: page.items || [],
        counts: page.counts,
        total: page.total,
      }));
      setError('');
    } catch (e) {
      if (!mountedRef.current || ctrl.signal.aborted || seq !== reqSeq.current || idSeq !== identitySeq.current) return;
      setError(explainError(e, t, c.error));
    } finally {
      if (mountedRef.current && seq === reqSeq.current && idSeq === identitySeq.current) setLoading(false);
    }
  }, [token, severity, deliveryStatus, unreadOnly, query, offset, t, c.error]);

  useEffect(() => {
    setLoading(true);
    void loadAlerts();
    return () => {
      ++reqSeq.current;
      abortRef.current?.abort();
    };
  }, [loadAlerts]);

  usePolling(busy || loading ? '' : `${severity}|${deliveryStatus}|${unreadOnly}|${query}|${offset}`, () => 15000, loadAlerts);

  const applyMarkedRead = useCallback(
    (alertId: string, nextCounts: AlertCounts) => {
      ++readEpoch.current;
      abortRef.current?.abort();
      const preview = applyAlertReadTransition(listStateRef.current, alertId, nextCounts, unreadOnly, PAGE_SIZE);
      setListState((prev) => applyAlertReadTransition(prev, alertId, nextCounts, unreadOnly, PAGE_SIZE).next);
      if (preview.needsRefill) {
        void loadAlerts();
      }
    },
    [unreadOnly, loadAlerts],
  );

  const onMarkOneRead = async (alertId: string) => {
    if (inFlightReads.current.has(alertId)) return;
    const idSeq = identitySeq.current;
    inFlightReads.current.add(alertId);
    try {
      const res = await api.markAlertRead(token, alertId);
      if (idSeq !== identitySeq.current) return;
      if (mountedRef.current) {
        applyMarkedRead(alertId, res.counts);
      }
      refreshBadge();
    } catch (e) {
      if (mountedRef.current && idSeq === identitySeq.current) {
        setError(explainError(e, t, c.error));
      }
    } finally {
      inFlightReads.current.delete(alertId);
    }
  };

  const onInspectAlert = (alert: ActionAlert) => {
    const idSeq = identitySeq.current;
    void openAlertRequest({
      token,
      alert,
      inFlight: inFlightReads.current,
      isCurrent: () => idSeq === identitySeq.current,
      isMounted: () => mountedRef.current,
      navGuard: navGuardRef.current,
      onMarked: (nextCounts) => applyMarkedRead(alert.alert_id, nextCounts),
      refreshBadge,
      navigate,
    });
  };

  const onMarkVisibleRead = async () => {
    const unreadIds = items.filter((a) => !a.read).map((a) => a.alert_id);
    if (unreadIds.length === 0) return;
    const idSeq = identitySeq.current;
    setBusy(true);
    try {
      const res = await api.markAlertsRead(token, { alert_ids: unreadIds });
      if (idSeq !== identitySeq.current) return;
      ++readEpoch.current;
      abortRef.current?.abort();
      if (mountedRef.current) {
        setListState((prev) => ({ ...prev, counts: res.counts }));
        if (unreadOnly && offset > 0 && unreadIds.length >= items.length) {
          setOffset(Math.max(0, offset - PAGE_SIZE));
        } else {
          await loadAlerts();
        }
      }
      refreshBadge();
    } catch (e) {
      if (mountedRef.current && idSeq === identitySeq.current) {
        setError(explainError(e, t, c.error));
      }
    } finally {
      if (mountedRef.current && idSeq === identitySeq.current) setBusy(false);
    }
  };

  const unreadVisible = items.some((a) => !a.read);

  return (
    <div className="space-y-4">
      <PageHead title={W.alertsTitle}>
        <p className="text-sm text-slate-600">{W.alertsSubtitle}</p>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-pressed={unreadOnly}
            onClick={() => {
              setOffset(0);
              setUnreadOnly((v) => !v);
            }}
            className={unreadOnly ? 'btn-primary' : 'btn-quiet'}
          >
            {W.unreadOnly}
            {counts && counts.unread_total > 0 ? ` (${counts.unread_total})` : ''}
          </button>
          <button
            type="button"
            disabled={busy || !unreadVisible}
            onClick={() => void onMarkVisibleRead()}
            className="btn-quiet"
          >
            <CheckCheck className="h-4 w-4" aria-hidden="true" />
            {W.markVisibleRead}
          </button>
        </div>
      </PageHead>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          label={W.severityLabel}
          value={severity}
          onChange={(next) => {
            setOffset(0);
            setSeverity(next);
          }}
          items={SEVERITY_TABS.map((key) => ({
            key,
            label: key === 'all' ? W.allSeverities : W.severity[key],
            badge:
              key === 'all'
                ? counts?.total
                : counts?.unread_by_severity?.[key]
                  ? `${counts.unread_by_severity[key]} / ${counts.by_severity?.[key] || 0}`
                  : counts?.by_severity?.[key] || 0,
            urgent: (key === 'critical' || key === 'high') && (counts?.unread_by_severity?.[key] || 0) > 0,
          }))}
        />

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label={W.colDelivery}
            value={deliveryStatus}
            onChange={(e) => {
              setOffset(0);
              setDeliveryStatus(e.target.value as AlertNotifyStatus | '');
            }}
            className="input !mt-0 !w-auto"
          >
            {DELIVERY_FILTERS.map((st) => (
              <option key={st || 'ALL'} value={st}>
                {st ? W.delivery[st] : W.allDelivery}
              </option>
            ))}
          </select>

          <label className="finder">
            <Search size={15} />
            <input
              type="search"
              aria-label={W.searchPlaceholder}
              placeholder={W.searchPlaceholder}
              value={queryInput}
              onChange={(e) => {
                setQueryInput(e.target.value);
                if (actionFilter && e.target.value === '') {
                  setSearchParams({}, { replace: true });
                }
              }}
            />
          </label>
        </div>
      </div>

      {error && <Note kind="err">{error}</Note>}

      <section className="card overflow-x-auto" aria-label={W.alertsTitle}>
        {loading && items.length === 0 ? (
          <p className="empty">…</p>
        ) : items.length === 0 ? (
          <p className="p-8 text-center text-sm text-slate-500">{W.noAlerts}</p>
        ) : (
          <table className="w-full min-w-[54rem] text-left">
            <thead className="table-head">
              <tr>
                <th>{W.colWatch}</th>
                <th>{W.colTarget}</th>
                <th>{W.colAtAlert}</th>
                <th>{W.colCurrentState}</th>
                <th>{W.colDelivery}</th>
                <th>{W.colTime}</th>
                <th className="text-right"> </th>
              </tr>
            </thead>
            <tbody className="table-body">
              {items.map((alert) => {
                const hasDeliveries = (alert.deliveries?.length || 0) > 0;
                const isOpen = !!expanded[alert.alert_id];
                return (
                  <Fragment key={alert.alert_id}>
                    <tr className={!alert.read ? 'bg-[#fafafa]' : ''}>
                      <td>
                        <div className="flex items-start gap-2">
                          {hasDeliveries ? (
                            <button
                              type="button"
                              aria-label={W.channelDeliveries}
                              onClick={() =>
                                setExpanded((prev) => ({ ...prev, [alert.alert_id]: !prev[alert.alert_id] }))
                              }
                              className="mt-0.5 text-slate-400 hover:text-slate-800"
                            >
                              {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                            </button>
                          ) : (
                            <span className="w-4 shrink-0" />
                          )}
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              {!alert.read && (
                                <span
                                  title={W.unreadBadge}
                                  className="h-2 w-2 shrink-0 rounded-full bg-accent-600"
                                  aria-hidden="true"
                                />
                              )}
                              <WatchSeverityBadge severity={alert.severity} />
                              <span className="font-semibold text-slate-900">{alert.watch_name}</span>
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-500">
                              <span>{alert.watch_id}</span>
                              {alert.matched_fields?.map((f) => (
                                <span
                                  key={f}
                                  className="rounded-[3px] border border-border bg-white px-1.5 py-0.2 text-slate-600"
                                >
                                  {f}
                                </span>
                              ))}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td>
                        <div className="flex items-center gap-2">
                          <ToolTile tool={alert.tool_name} className="h-6 w-6 shrink-0" />
                          <div>
                            <div className="text-xs font-semibold text-slate-900">{toolWord(alert.tool_name)}</div>
                            <div className="font-mono text-xs text-slate-600">
                              {alert.target_type}/{alert.target_id} · {alert.actor_id}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusBadge value={alert.decision_at_alert} />
                          <StatusBadge value={alert.state_at_alert} />
                        </div>
                      </td>

                      <td>
                        {alert.current_state ? <StatusBadge value={alert.current_state} /> : <span className="text-slate-400">—</span>}
                      </td>

                      <td>
                        <AlertDeliveryBadge status={alert.notify_status} />
                      </td>

                      <td className="whitespace-nowrap font-mono text-xs text-slate-500">
                        {formatTime(alert.created_at)}
                      </td>

                      <td className="whitespace-nowrap text-right">
                        <div className="inline-flex items-center gap-2">
                          {!alert.read && (
                            <button
                              type="button"
                              onClick={() => void onMarkOneRead(alert.alert_id)}
                              className="btn-quiet !px-2 !py-1 text-xs"
                            >
                              {W.markRead}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onInspectAlert(alert)}
                            className="btn-link text-xs"
                          >
                            {W.inspectAction} <ArrowUpRight className="inline h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>

                    {isOpen && hasDeliveries && (
                      <tr className="bg-[#fafafa]">
                        <td colSpan={7} className="px-10 py-2.5">
                          <div className="space-y-1.5 text-xs">
                            <div className="font-semibold text-slate-700">{W.channelDeliveries}</div>
                            <div className="flex flex-wrap gap-2">
                              {alert.deliveries!.map((d) => (
                                <div
                                  key={d.channel_id}
                                  className="inline-flex flex-wrap items-center gap-2 rounded-[4px] border border-border bg-white px-3 py-1.5"
                                >
                                  <span className="font-mono font-semibold text-slate-900">#{d.channel_id}</span>
                                  <AlertDeliveryBadge status={d.status} />
                                  <span className="font-mono text-[11px] text-slate-500">
                                    {d.include_summary ? W.summaryIncluded : W.summaryOmitted}
                                  </span>
                                  {d.attempts > 0 && (
                                    <span className="font-mono text-[11px] text-slate-500">
                                      {fill(W.attemptsCount, { count: d.attempts })}
                                    </span>
                                  )}
                                  {d.last_error && (
                                    <span className="font-mono text-[11px] text-[#dc2626]" title={d.last_error}>
                                      {W.deliveryErrors[d.last_error] || d.last_error}
                                    </span>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}

        {total > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-xs text-slate-600">
            <span>
              {offset + 1}–{Math.min(offset + items.length, total)} / {total}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="btn-quiet"
              >
                {c.previous}
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="btn-quiet"
              >
                {c.next}
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
