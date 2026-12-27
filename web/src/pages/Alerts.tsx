import { ArrowUpRight, CheckCheck, ChevronDown, ChevronRight, Search } from 'lucide-react';
import { useCatalog } from '../i18n/catalog';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext, useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { ToolTile } from '../components/art';
import { formatTime, Note, Tabs } from '../components/ui';
import { AlertDeliveryBadge, WatchSeverityBadge } from '../components/WatchBuilder';
import { fill, useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useWords } from '../i18n/words';
import type { ActionAlert, AlertCounts, AlertNotifyStatus, WatchSeverity } from '../types';
import { usePolling } from '../usePolling';

const PAGE_SIZE = 40;
const EVENTS = ['submitted', 'review', 'recheck', 'execution', 'resolution'] as const;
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
  const cat = useCatalog();
  const W = t.watches;
  const c = t.console;
  const navigate = useNavigate();
  const { refreshBadge } = useOutletContext<{ refreshBadge: () => void }>();

  const identityKey = `${meta?.approver.tenant_id || ''}:${meta?.approver.approver_id || ''}`;
  const [searchParams, setSearchParams] = useSearchParams();
  const actionFilter = searchParams.get('action_id') || '';

  const [severity, setSeverity] = useState<WatchSeverity | 'all'>('all');
  const [deliveryStatus, setDeliveryStatus] = useState<AlertNotifyStatus | ''>('');
  const unreadOnly = searchParams.get('unread_only') === '1';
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
  const severityOptions = SEVERITY_TABS.map(key => {
    const unread = key !== 'all' && counts?.unread_by_severity?.[key];
    const count = key === 'all' ? counts?.total : counts?.by_severity?.[key] ?? 0;
    return {
      key, label: key === 'all' ? W.allSeverities : W.severity[key],
      badge: unread ? `${unread} / ${count}` : count,
      urgent: (key === 'critical' || key === 'high') && !!unread,
    };
  });
  const chooseSeverity = (next: WatchSeverity | 'all') => {
    setOffset(0);
    setSeverity(next);
  };

  return (
    <div className="alerts-page space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="page-title">{W.alertsTitle}</h1>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-pressed={unreadOnly}
            onClick={() => {
              setOffset(0);
              const next = new URLSearchParams(searchParams);
              if (unreadOnly) next.delete('unread_only');
              else next.set('unread_only', '1');
              setSearchParams(next, { replace: true });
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
        <p className="w-full text-xs text-slate-600">{cat('lifecycle')}</p>
      </header>

      <div className="alert-filters">
        <Tabs label={W.severityLabel} value={severity} onChange={chooseSeverity} items={severityOptions} />
        <select
          aria-label={W.severityLabel}
          value={severity}
          onChange={e => chooseSeverity(e.target.value as WatchSeverity | 'all')}
          className="input severity-select"
        >
          {severityOptions.map(({ key, label, badge }) => (
            <option key={key} value={key}>{label}{badge !== undefined && ` (${badge})`}</option>
          ))}
        </select>
        <select
          aria-label={W.colDelivery}
          value={deliveryStatus}
          onChange={(e) => {
            setOffset(0);
            setDeliveryStatus(e.target.value as AlertNotifyStatus | '');
          }}
          className="input"
        >
          {DELIVERY_FILTERS.map((st) => (
            <option key={st || 'ALL'} value={st}>
              {st ? W.delivery[st] : W.allDelivery}
            </option>
          ))}
        </select>

        <label className="finder min-w-0">
          <Search size={15} />
          <input
            type="search"
            aria-label={W.searchPlaceholder}
            placeholder={W.searchPlaceholder}
            value={queryInput}
            onChange={(e) => {
              setQueryInput(e.target.value);
              if (actionFilter && e.target.value === '') {
                const next = new URLSearchParams(searchParams);
                next.delete('action_id');
                setSearchParams(next, { replace: true });
              }
            }}
          />
        </label>
      </div>

      {error && <Note kind="err">{error}</Note>}

      <section className="record-list" aria-label={W.alertsTitle}>
        {loading && items.length === 0 ? (
          <p className="empty">…</p>
        ) : items.length === 0 ? (
          <p className="p-8 text-center text-sm text-slate-500">{W.noAlerts}</p>
        ) : (
          <table className="alert-table w-full text-left" aria-label={W.alertsTitle}>
            <thead className="table-head">
              <tr>
                <th>{W.colWatch}</th>
                <th>{W.colTarget}</th>
                <th>{cat('event')}</th>
                <th>{W.colDelivery}</th>
                <th>{W.colTime}</th>
                <th className="text-right"> </th>
              </tr>
            </thead>
            {items.map((alert) => {
              const hasDeliveries = (alert.deliveries?.length || 0) > 0;
              const isOpen = !!expanded[alert.alert_id];
              const event = EVENTS.find(stage => stage === alert.stage);
              return (
                <tbody key={alert.alert_id} className="table-body">
                  <tr className="alert-summary" data-unread={!alert.read}>
                    <td className="alert-rule">
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => setExpanded(prev => ({ ...prev, [alert.alert_id]: !isOpen }))}
                        className="flex min-h-8 w-full items-center gap-2 text-left"
                      >
                        {!alert.read && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-accent-600">
                          <span className="sr-only">{W.unreadBadge}</span>
                        </span>}
                        <WatchSeverityBadge severity={alert.severity} />
                        <span className="flex-1 font-semibold">{alert.watch_name}</span>
                        {isOpen ? <ChevronDown size={16} className="shrink-0" /> : <ChevronRight size={16} className="shrink-0" />}
                      </button>
                    </td>

                    <td className="alert-target">
                      <div className="flex items-center gap-2">
                        <ToolTile tool={alert.tool_name} className="h-6 w-6 shrink-0" />
                        <div className="flex flex-wrap items-baseline gap-x-2 text-xs">
                          <b className="font-medium">{toolWord(alert.tool_name)}</b>
                          <code title={alert.target_type}>{alert.target_id}</code>
                          <span className="text-slate-500">{alert.actor_id}</span>
                        </div>
                      </div>
                    </td>

                    <td className="alert-event text-xs">{event ? cat(event) : alert.stage}</td>
                    <td className="alert-delivery">
                      <AlertDeliveryBadge status={alert.notify_status} />
                    </td>

                    <td className="alert-time whitespace-nowrap text-xs tabular-nums text-slate-500">
                      <time dateTime={alert.created_at}>{formatTime(alert.created_at)}</time>
                    </td>

                    <td className="alert-operations text-right">
                      <div className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1">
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
                          className="btn-link whitespace-nowrap text-xs"
                        >
                          {W.inspectAction} <ArrowUpRight className="inline h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>

                  {isOpen && (
                    <tr className="bg-[#fafafa]">
                      <td colSpan={6} className="px-10 py-2.5">
                        <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-600">
                          <span>{W.colWatch} · <code>{alert.watch_id}</code></span>
                          <span>{W.colTarget} · <code>{alert.target_type}/{alert.target_id}</code></span>
                          {!!alert.matched_fields?.length && <span>{W.matchedFields} · <code>{alert.matched_fields.join(', ')}</code></span>}
                        </div>
                        {hasDeliveries && <div className="mt-3 space-y-1.5 text-xs">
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
                        </div>}
                      </td>
                    </tr>
                  )}
                </tbody>
              );
            })}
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
