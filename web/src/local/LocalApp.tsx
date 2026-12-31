import {
  Activity,
  Bell,
  BellOff,
  CheckCircle2,
  CircleAlert,
  Lock,
  PanelLeft,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Terminal,
  Trash2,
  Wrench,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Navigate, NavLink, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { BrandMark } from '../components/art';
import { formatTime, Note } from '../components/ui';
import { fill, LangToggle, useI18n } from '../i18n';
import { useLocalTexts, type LocalTexts } from '../i18n/local';
import { useCatalog } from '../i18n/catalog';
import { endWorkspace, teamLink } from '../workspace';
import { useWorkspaceText } from '../i18n/workspace';
import { LocalHandoff } from './Handoff';
import {
  localApi,
  LocalApiError,
  type LocalActivityEvent,
  type LocalAlertItem,
  type LocalHookClientStatus,
  type LocalReminderRule,
  type LocalStatusResponse,
} from './api';

export function LocalApp({ version }: { version: string }) {
  const { t } = useI18n();
  const w = useWorkspaceText();
  const L = useLocalTexts();
  const [csrf, setCsrf] = useState('');
  const [ready, setReady] = useState(false);
  const [unlockCode, setUnlockCode] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState('');
  const [status, setStatus] = useState<LocalStatusResponse | null>(null);
  const [statusError, setStatusError] = useState('');
  const [compact, setCompact] = useState(false);
  const [mobile, setMobile] = useState(false);
  const statusSeq = useRef(0);
  const launch = useRef<ReturnType<typeof localApi.exchange>>();

  // Immediately consume and strip one-time ?local_code= from URL history before rendering.
  useEffect(() => {
    let active = true;
    const sp = new URLSearchParams(window.location.search);
    const code = sp.get('local_code');
    if (code) {
      sp.delete('local_code');
      const nextSearch = sp.toString();
      window.history.replaceState({}, '', window.location.pathname + (nextSearch ? '?' + nextSearch : '') + window.location.hash);
      launch.current = localApi.exchange(code);
    }
    if (launch.current) {
      launch.current
        .then((res) => {
          if (active) setCsrf(res.csrf_token);
        })
        .catch(() => {
          if (active) setUnlockError(L.unlockInvalid);
        })
        .finally(() => {
          if (active) setReady(true);
        });
      return () => {
        active = false;
      };
    }
    localApi
      .session()
      .then((res) => {
        if (active) setCsrf(res.csrf_token);
      })
      .catch(() => {
        // Requires pairing code unlock.
      })
      .finally(() => {
        if (active) setReady(true);
      });
    return () => {
      active = false;
    };
  }, []);

  const refreshStatus = useCallback(
    async (signal?: AbortSignal) => {
      if (!csrf) return;
      const seq = ++statusSeq.current;
      try {
        const res = await localApi.status(csrf, signal);
        if (seq === statusSeq.current && !signal?.aborted) {
          setStatus(res);
          setStatusError('');
        }
      } catch (e) {
        if (signal?.aborted || seq !== statusSeq.current) return;
        if (e instanceof LocalApiError && e.status === 401) {
          endWorkspace();
          setCsrf('');
          setStatus(null);
          return;
        }
        setStatusError(e instanceof Error ? e.message : String(e));
      }
    },
    [csrf],
  );

  useEffect(() => {
    if (!csrf) return;
    const ctrl = new AbortController();
    void refreshStatus(ctrl.signal);
    const id = setInterval(() => {
      if (!document.hidden) void refreshStatus(ctrl.signal);
    }, 5000);
    return () => {
      clearInterval(id);
      ctrl.abort();
    };
  }, [csrf, refreshStatus]);

  const handleUnlock = async (e: FormEvent) => {
    e.preventDefault();
    if (!unlockCode.trim() || unlocking) return;
    setUnlocking(true);
    setUnlockError('');
    try {
      const res = await localApi.exchange(unlockCode.trim());
      setUnlockCode('');
      setCsrf(res.csrf_token);
    } catch {
      setUnlockError(L.unlockInvalid);
    } finally {
      setUnlocking(false);
    }
  };

  const handleLock = async () => {
    ++statusSeq.current;
    endWorkspace();
    try {
      await localApi.logout(csrf);
    } catch {
      // ignore
    }
    ++statusSeq.current;
    endWorkspace();
    setCsrf('');
    setStatus(null);
  };

  const toggleGlobalPause = async () => {
    if (!csrf || !status) return;
    try {
      await localApi.patchSettings(csrf, { paused: !status.store.settings.paused });
      await refreshStatus();
    } catch (e) {
      setStatusError(e instanceof Error ? e.message : String(e));
    }
  };

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-600">
        {t.common.connecting}
      </div>
    );
  }

  if (!csrf) {
    return (
      <main className="entry">
        <div className="entry-card">
          <div className="flex items-center justify-between gap-3">
            <span className="brand">
              <BrandMark className="h-6 w-6" />
              {t.common.brand}
            </span>
            <LangToggle />
          </div>
          <div className="space-y-4">
            <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-xs font-medium text-slate-700">
              <Lock size={12} aria-hidden="true" />
              {L.modeBadge}
            </span>
            <h1>{L.unlockTitle}</h1>
            <p className="text-sm text-slate-600">{L.unlockDesc}</p>
            {unlockError && <Note kind="err">{unlockError}</Note>}
            <form onSubmit={handleUnlock} className="space-y-4">
              <div>
                <label htmlFor="local-code" className="label">
                  {L.unlockLabel}
                </label>
                <input
                  id="local-code"
                  type="password"
                  autoComplete="off"
                  autoFocus
                  value={unlockCode}
                  onChange={(e) => setUnlockCode(e.target.value)}
                  placeholder={L.unlockPlaceholder}
                  className="input !py-3 text-base font-mono"
                />
              </div>
              <button type="submit" disabled={unlocking || !unlockCode.trim()} className="btn-primary w-full !py-3">
                {unlocking ? L.unlocking : L.unlockBtn}
              </button>
            </form>
          </div>
        </div>
      </main>
    );
  }

  const unread = status?.store.unread_alerts || 0;
  const paused = Boolean(status?.store.settings.paused);
  const teams = status?.team_origins?.map(raw => teamLink(raw, location.hostname)).filter((link):link is string => !!link);
  const links = [
    ['/local/records', L.navRecords, Activity, undefined],
    ['/local/alerts', L.navAlerts, Bell, unread > 0 ? unread : undefined],
    ['/local/settings', L.navSettings, Settings, undefined],
  ] as const;

  return (
    <div className={['console-shell', compact && 'compact', mobile && 'nav-open'].filter(Boolean).join(' ')}>
      <header className="topbar">
        <button
          type="button"
          className="icon-button"
          title={t.console.menu}
          aria-label={t.console.menu}
          onClick={() => (matchMedia('(max-width: 900px)').matches ? setMobile(!mobile) : setCompact(!compact))}
        >
          <PanelLeft size={17} />
        </button>
        <div className="brand">
          <BrandMark className="h-5 w-5" />
          <span>{t.common.brand}</span>
        </div>
        {teams?.length ? <details className="relative min-w-0">
          <summary className="workspace cursor-pointer">{L.modeBadge} ▾</summary>
          <div className="absolute left-0 z-50 mt-2 w-max max-w-[70vw] rounded-md border border-border bg-white p-2">
            <strong className="block px-2 py-1 text-xs">{w('team')}</strong>
            {teams.map(link => <a key={link} className="block break-all rounded px-2 py-2 hover:bg-[#fafafa]" rel="noreferrer" referrerPolicy="no-referrer" href={link}>{new URL(link).origin} ↗</a>)}
          </div>
        </details> : <span className="workspace">{L.modeBadge}</span>}
        <div className="ml-auto flex items-center gap-2">
          {status && (
            <button type="button" className="btn-quiet !min-h-[30px] !px-2.5 text-xs" onClick={() => void toggleGlobalPause()}>
              {paused ? <Play size={13} aria-hidden="true" /> : <Pause size={13} aria-hidden="true" />}
              <span className="hidden sm:inline">{paused ? L.resumeBtn : L.pauseBtn}</span>
            </button>
          )}
          <LangToggle />
          <button type="button" className="btn-quiet !min-h-[30px] !px-2.5 text-xs" onClick={() => void handleLock()}>
            <Lock size={13} aria-hidden="true" />
            <span className="hidden sm:inline">{L.lockBtn}</span>
          </button>
        </div>
      </header>
      {mobile && <button type="button" className="nav-shade" onClick={() => setMobile(false)} aria-label={t.console.close} />}
      <nav aria-label={t.console.menu} className="rail">
        <section>
          <h2>{L.navSection}</h2>
          {links.map(([path, label, Icon, badge]) => (
            <NavLink
              key={path}
              to={path}
              title={label}
              aria-label={label}
              className={({ isActive }) => (isActive ? 'active' : '')}
              onClick={() => setMobile(false)}
            >
              <Icon strokeWidth={1.7} size={17} />
              <span>{label}</span>
              {badge !== undefined && <b>{badge}</b>}
            </NavLink>
          ))}
        </section>
        <small className="mt-auto px-3 py-2 font-mono">v{status?.version || version}</small>
      </nav>
      <main className="console-main">
        {paused && <Note kind="warn">{L.pausedBanner}</Note>}
        {statusError && <Note kind="err">{statusError} · {w('offline')}</Note>}
        {status && (status.store.ingest_stats.dropped_count > 0 || status.store.ingest_stats.error_count > 0) && (
          <Note kind="warn">
            {fill(L.ingestHealthWarn, {
              dropped: status.store.ingest_stats.dropped_count,
              errors: status.store.ingest_stats.error_count,
              last: status.store.ingest_stats.last_error || '—',
            })}
          </Note>
        )}
        <Routes>
          <Route index element={<Navigate to="/local/records" replace />} />
          <Route path="/local/records" element={<RecordsPage csrf={csrf} status={status} onRefreshStatus={refreshStatus} />} />
          <Route path="/local/alerts" element={<AlertsPage csrf={csrf} status={status} onRefreshStatus={refreshStatus} />} />
          <Route path="/local/settings" element={<SettingsPage csrf={csrf} status={status} onRefreshStatus={refreshStatus} />} />
          <Route path="*" element={<Navigate to="/local/records" replace />} />
        </Routes>
      </main>
    </div>
  );
}

function outcomeStyle(outcome: string): string {
  switch (outcome) {
    case 'reported_ok':
      return 'border-emerald-200 bg-emerald-50 text-emerald-800';
    case 'reported_failed':
    case 'denied':
      return 'border-rose-200 bg-rose-50 text-rose-800';
    case 'started':
    case 'pending_approval':
      return 'border-amber-200 bg-amber-50 text-amber-900';
    default:
      return 'border-border bg-[#fafafa] text-slate-600';
  }
}

function evidenceLabel(L: LocalTexts, tier: string): string {
  switch (tier) {
    case 'mcp_proxy':
      return L.provenanceMcpProxy;
    case 'gateway_decision':
      return L.provenanceGatewayDecision;
    case 'downstream_verified':
      return L.provenanceDownstreamVerified;
    default:
      return L.provenanceClient;
  }
}

function coverageWarningText(L: LocalTexts, code: string, fallback: string): string {
  return (L.mcpCoverageMessages as Record<string, string>)[code] || fallback;
}

function clientDisplayName(source: string): string {
  switch (source) {
    case 'claude-code':
      return 'Claude Code';
    case 'codex':
      return 'Codex';
    case 'cursor':
      return 'Cursor';
    case 'antigravity':
      return 'Antigravity';
    case 'workbuddy':
      return 'WorkBuddy';
    case 'opencode':
      return 'OpenCode';
    default:
      return source;
  }
}

function actionTypeLabel(L: LocalTexts, type: string): string {
  return (L.actionTypes as Record<string, string>)[type] || type;
}

function outcomeLabel(L: LocalTexts, outcome: string): string {
  return (L.outcomes as Record<string, string>)[outcome] || outcome;
}

function desktopLabel(L: LocalTexts, status: string): string {
  return (L.desktopStatuses as Record<string, string>)[status] || status;
}

function binaryLabel(L: LocalTexts, status: string): string {
  return (L.binaryStatuses as Record<string, string>)[status] || status;
}

function HookStatusStrip({ statuses, L }: { statuses?: LocalHookClientStatus[]; L: LocalTexts }) {
  if (!statuses?.length) return null;
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {statuses.map((st) => (
        <div key={st.client} className="card min-w-0 space-y-2 overflow-hidden p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="text-sm font-semibold text-slate-900">
              {st.client === 'claude-code' ? 'Claude Code' : 'Codex'}
            </strong>
            <span className="min-w-0 break-all font-mono text-slate-500">{st.client_version || (st.client_installed ? 'CLI OK' : '—')}</span>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5">
            <div className="flex min-w-0 justify-between gap-2">
              <dt className="text-slate-500">{L.stageInstalled}</dt>
              <dd className={st.client_installed ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                {st.client_installed ? L.yes : L.no}
              </dd>
            </div>
            <div className="flex min-w-0 justify-between gap-2">
              <dt className="text-slate-500">{L.stageConfig}</dt>
              <dd className={st.config_written ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                {st.config_written ? L.yes : L.no}
              </dd>
            </div>
            <div className="flex min-w-0 justify-between gap-2">
              <dt className="text-slate-500">{L.stageBinary}</dt>
              <dd className={st.binary_status === 'current' ? 'font-medium text-emerald-700' : 'text-slate-700'}>
                {binaryLabel(L, st.binary_status)}
              </dd>
            </div>
            <div className="flex min-w-0 justify-between gap-2">
              <dt className="text-slate-500">{L.stageEvents}</dt>
              <dd className="font-mono font-semibold text-slate-900">{st.real_events_received}</dd>
            </div>
          </dl>
          {st.client_note && <p className="break-words text-slate-500 [overflow-wrap:anywhere]">{st.client_note}</p>}
          {st.client_ready_note && <p className="break-words text-slate-600 [overflow-wrap:anywhere]">{st.client_ready_note}</p>}
          {st.repair_command && (
            <code className="block max-w-full overflow-x-auto rounded bg-[#f4f4f5] px-2 py-1 font-mono text-[11px] text-slate-800">
              {st.repair_command}
            </code>
          )}
          {st.cleanup_command && (
            <code className="block max-w-full overflow-x-auto rounded bg-[#f4f4f5] px-2 py-1 font-mono text-[11px] text-slate-800">
              {st.cleanup_command}
            </code>
          )}
        </div>
      ))}
    </div>
  );
}

function RecordsPage({
  csrf,
  status,
  onRefreshStatus,
}: {
  csrf: string;
  status: LocalStatusResponse | null;
  onRefreshStatus: (signal?: AbortSignal) => Promise<void>;
}) {
  const L = useLocalTexts();
  const navigate = useNavigate();
  const location = useLocation();
  const [items, setItems] = useState<LocalActivityEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [projectFilter, setProjectFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('');
  const [timeFilter, setTimeFilter] = useState('');
  const [query, setQuery] = useState('');
  const navState = (location.state as { selectEventId?: string } | null) || null;
  const [selectedId, setSelectedId] = useState(
    () => navState?.selectEventId || new URLSearchParams(location.search).get('event_id') || '',
  );
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; projectId: string } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [showGuide, setShowGuide] = useState(false);
  const [guideClient, setGuideClient] = useState<'claude-code' | 'codex'>('claude-code');
  const seqRef = useRef(0);

  // Clear pending delete confirmation whenever selection, filters, or session changes (P1-4).
  useEffect(() => {
    setDeleteTarget(null);
  }, [selectedId, projectFilter, sourceFilter, actionFilter, outcomeFilter, timeFilter, query, csrf]);

  // Apply in-memory navigation selection from Alerts without leaking IDs into URLs.
  useEffect(() => {
    if (navState?.selectEventId) {
      setSelectedId(navState.selectEventId);
      setDeleteTarget(null);
    }
  }, [navState?.selectEventId]);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      const seq = ++seqRef.current;
      setLoading(true);
      let since = '';
      if (timeFilter === '1h') since = new Date(Date.now() - 3600_000).toISOString();
      else if (timeFilter === '24h') since = new Date(Date.now() - 86400_000).toISOString();
      else if (timeFilter === '7d') since = new Date(Date.now() - 7 * 86400_000).toISOString();
      try {
        const res = await localApi.events(
          csrf,
          {
            project_id: projectFilter,
            source: sourceFilter,
            action_type: actionFilter,
            outcome: outcomeFilter,
            q: query.trim(),
            since,
            limit: 100,
          },
          signal,
        );
        if (signal?.aborted || seq !== seqRef.current) return;
        setItems(res.items || []);
        setTotal(res.total || 0);
        setError('');
        setSelectedId((prev) => {
          if (prev && res.items.some((it) => it.id === prev)) return prev;
          const next = res.items[0]?.id || '';
          if (next !== prev) setDeleteTarget(null);
          return next;
        });
        setDeleteTarget((cur) => {
          if (!cur) return null;
          return res.items.some((it) => it.id === cur.id && it.project_id === cur.projectId) ? cur : null;
        });
      } catch (e) {
        if (signal?.aborted || seq !== seqRef.current) return;
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!signal?.aborted && seq === seqRef.current) setLoading(false);
      }
    },
    [csrf, projectFilter, sourceFilter, actionFilter, outcomeFilter, timeFilter, query],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    const id = setInterval(() => {
      if (!document.hidden) void load(ctrl.signal);
    }, 5000);
    return () => {
      clearInterval(id);
      ctrl.abort();
    };
  }, [load]);

  const selected = items.find((it) => it.id === selectedId) || null;
  const hasFilters = Boolean(projectFilter || sourceFilter || actionFilter || outcomeFilter || timeFilter || query.trim());
  const projects = status?.store.projects || [];

  const handleDelete = async (target: { id: string; projectId: string }) => {
    if (deleting) return;
    // Re-verify target matches both pending confirmation AND currently displayed record (P1-4).
    if (
      !selected ||
      !deleteTarget ||
      selected.id !== target.id ||
      selected.project_id !== target.projectId ||
      deleteTarget.id !== target.id ||
      deleteTarget.projectId !== target.projectId
    ) {
      setDeleteTarget(null);
      return;
    }
    setDeleting(true);
    try {
      await localApi.deleteEvent(csrf, target.id);
      setDeleteTarget(null);
      await Promise.all([load(), onRefreshStatus()]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 className="page-title">{L.recordsTitle}</h1>
          <p className="text-sm text-slate-600">{L.recordsSubtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="btn-quiet" onClick={() => void Promise.all([load(), onRefreshStatus()])}>
            <RefreshCw size={14} className={loading ? 'motion-safe:animate-spin' : ''} aria-hidden="true" />
            {L.refreshBtn}
          </button>
          <button type="button" className="btn-primary" onClick={() => setShowGuide((v) => !v)}>
            <Terminal size={14} aria-hidden="true" />
            {showGuide ? L.connectHideBtn : L.connectPrimaryBtn}
          </button>
        </div>
      </header>

      {showGuide && (
        <section className="card space-y-3 bg-[#fafafa] p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">{L.setupGuideTitle}</h2>
            <div className="flex gap-1.5">
              {(['claude-code', 'codex'] as const).map((cl) => (
                <button
                  key={cl}
                  type="button"
                  onClick={() => setGuideClient(cl)}
                  className={guideClient === cl ? 'btn-primary !min-h-[28px] !px-2.5 text-xs' : 'btn-quiet !min-h-[28px] !px-2.5 text-xs bg-white'}
                >
                  {cl === 'claude-code' ? 'Claude Code' : 'Codex'}
                </button>
              ))}
            </div>
          </div>
          <p className="leading-5 text-slate-600">{L.setupGuideNote}</p>
          <div className="space-y-2">
            <div>
              <p className="font-medium text-slate-800">{L.setupStep1}</p>
              <code className="mt-1 block overflow-x-auto rounded border border-border bg-white px-3 py-2 font-mono text-xs text-slate-900">
                action-firewall hooks plan --client {guideClient} --project .
              </code>
            </div>
            <div>
              <p className="font-medium text-slate-800">{L.setupStep2}</p>
              <code className="mt-1 block overflow-x-auto rounded border border-border bg-white px-3 py-2 font-mono text-xs text-slate-900">
                action-firewall hooks install --client {guideClient} --project . --confirm DIGEST
              </code>
            </div>
            <div>
              <p className="font-medium text-slate-800">{L.setupStep3}</p>
              <code className="mt-1 block overflow-x-auto rounded border border-border bg-white px-3 py-2 font-mono text-xs text-slate-900">
                action-firewall hooks status --client {guideClient} --project .
              </code>
            </div>
          </div>
        </section>
      )}

      {error && <Note kind="err">{error}</Note>}

      {/* Empty first-run state with connection readiness & single primary entry */}
      {!loading && total === 0 && !hasFilters ? (
        <div className="space-y-4">
          <section className="card flex flex-col items-center justify-center gap-3 px-6 py-10 text-center">
            <Activity size={28} className="text-slate-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-900">{L.emptyTitle}</h2>
            <p className="max-w-lg text-sm text-slate-600">{L.emptyDesc}</p>
            {!showGuide && (
              <button type="button" className="btn-primary mt-1" onClick={() => setShowGuide(true)}>
                <Terminal size={14} aria-hidden="true" />
                {L.connectPrimaryBtn}
              </button>
            )}
          </section>
          <HookStatusStrip statuses={status?.hook_statuses} L={L} />
        </div>
      ) : (
        <>
          {/* Filters */}
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <label className="finder lg:col-span-2">
              <Search size={14} />
              <input
                type="search"
                aria-label={L.searchPlaceholder}
                placeholder={L.searchPlaceholder}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
            <select
              aria-label={L.filterProjectAll}
              value={projectFilter}
              onChange={(e) => setProjectFilter(e.target.value)}
              className="input !mt-0 text-xs"
            >
              <option value="">{L.filterProjectAll}</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <select
              aria-label={L.filterSourceAll}
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="input !mt-0 text-xs"
            >
              <option value="">{L.filterSourceAll}</option>
              <option value="claude-code">Claude Code</option>
              <option value="codex">Codex</option>
              <option value="cursor">Cursor</option>
              <option value="antigravity">Antigravity</option>
              <option value="workbuddy">WorkBuddy</option>
              <option value="opencode">OpenCode</option>
            </select>
            <select
              aria-label={L.filterActionAll}
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="input !mt-0 text-xs"
            >
              <option value="">{L.filterActionAll}</option>
              {(['file_edit', 'file_read', 'terminal', 'mcp', 'tool_call'] as const).map((k) => (
                <option key={k} value={k}>
                  {actionTypeLabel(L, k)}
                </option>
              ))}
            </select>
            <div className="flex gap-2">
              <select
                aria-label={L.filterOutcomeAll}
                value={outcomeFilter}
                onChange={(e) => setOutcomeFilter(e.target.value)}
                className="input !mt-0 flex-1 text-xs"
              >
                <option value="">{L.filterOutcomeAll}</option>
                {(['reported_ok', 'reported_failed', 'denied', 'pending_approval', 'started', 'unknown'] as const).map((k) => (
                  <option key={k} value={k}>
                    {outcomeLabel(L, k)}
                  </option>
                ))}
              </select>
              <select
                aria-label={L.filterTimeAll}
                value={timeFilter}
                onChange={(e) => setTimeFilter(e.target.value)}
                className="input !mt-0 flex-1 text-xs"
              >
                <option value="">{L.filterTimeAll}</option>
                <option value="1h">{L.filterTime1h}</option>
                <option value="24h">{L.filterTime24h}</option>
                <option value="7d">{L.filterTime7d}</option>
              </select>
            </div>
          </div>

          {hasFilters && (
            <button
              type="button"
              className="btn-link text-xs"
              onClick={() => {
                setProjectFilter('');
                setSourceFilter('');
                setActionFilter('');
                setOutcomeFilter('');
                setTimeFilter('');
                setQuery('');
              }}
            >
              {L.clearFilters}
            </button>
          )}

          {items.length === 0 ? (
            <div className="card p-6 text-center text-sm text-slate-500">{loading ? '…' : L.noMatches}</div>
          ) : (
            <div className="grid gap-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
              {/* Record list */}
              <section className="card divide-y divide-border overflow-hidden" aria-label={L.recordsTitle}>
                {items.map((ev) => {
                  const active = ev.id === selected?.id;
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => {
                        setSelectedId(ev.id);
                        setDeleteTarget(null);
                      }}
                      aria-current={active}
                      className={`block w-full px-4 py-3 text-left transition-colors hover:bg-[#fafafa] ${
                        active ? 'bg-[#f4f4f5]' : 'bg-white'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <Wrench size={14} className="shrink-0 text-slate-500" aria-hidden="true" />
                          <strong className="truncate text-sm font-semibold text-slate-900">{ev.tool_name}</strong>
                          <span className="rounded border border-border bg-white px-1.5 py-0.5 text-[11px] text-slate-600">
                            {actionTypeLabel(L, ev.action_type)}
                          </span>
                        </div>
                        <span className={`rounded border px-2 py-0.5 text-[11px] font-medium ${outcomeStyle(ev.outcome)}`}>
                          {outcomeLabel(L, ev.outcome)}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-slate-700">
                        {ev.relative_path || (ev.mcp_server ? `${ev.mcp_server}/${ev.mcp_tool || ev.tool_name}` : ev.summary)}
                      </p>
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                        <span>
                          {clientDisplayName(ev.source)} · {ev.project_name}
                        </span>
                        <time dateTime={ev.observed_at}>{formatTime(ev.observed_at)}</time>
                      </div>
                    </button>
                  );
                })}
              </section>

              {/* Detail panel */}
              <aside className="card h-fit space-y-4 p-4">
                {!selected ? (
                  <p className="py-8 text-center text-sm text-slate-500">{L.selectRecord}</p>
                ) : (
                  <>
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="rounded border border-border bg-[#fafafa] px-2 py-0.5 font-medium text-slate-700">
                          {evidenceLabel(L, selected.evidence_tier)}
                        </span>
                        {selected.evidence_tier !== 'downstream_verified' && (
                          <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-medium text-amber-900">
                            {L.provenanceUnverified}
                          </span>
                        )}
                        {selected.possible_duplicate && (
                          <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-medium text-amber-900">
                            {L.badgePossibleDuplicate}
                          </span>
                        )}
                        {selected.truncated && (
                          <span className="rounded border border-border bg-[#fafafa] px-2 py-0.5 text-slate-600">
                            {L.badgeTruncated}
                          </span>
                        )}
                        {selected.redacted && (
                          <span className="rounded border border-border bg-[#fafafa] px-2 py-0.5 text-slate-600">
                            {L.badgeRedacted}
                          </span>
                        )}
                      </div>
                      <h2 className="text-lg font-semibold text-slate-900">{selected.summary}</h2>
                    </div>

                    <dl className="divide-y divide-border text-sm">
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailReportedBy}</dt>
                        <dd className="font-medium text-slate-900">{clientDisplayName(selected.source)}</dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailTool}</dt>
                        <dd className="font-mono text-xs font-medium text-slate-900">{selected.tool_name}</dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailActionType}</dt>
                        <dd className="text-slate-800">{actionTypeLabel(L, selected.action_type)}</dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailTarget}</dt>
                        <dd className="break-all text-right font-mono text-xs text-slate-900">
                          {selected.relative_paths && selected.relative_paths.length > 1
                            ? selected.relative_paths.join(', ')
                            : selected.relative_path ||
                              (selected.mcp_server ? `${selected.mcp_server}/${selected.mcp_tool || selected.tool_name}` : '—')}
                        </dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailProject}</dt>
                        <dd className="text-slate-800">{selected.project_name}</dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailOutcome}</dt>
                        <dd>
                          <span className={`rounded border px-2 py-0.5 text-xs font-medium ${outcomeStyle(selected.outcome)}`}>
                            {outcomeLabel(L, selected.outcome)}
                          </span>
                        </dd>
                      </div>
                      <div className="flex justify-between gap-3 py-2">
                        <dt className="text-slate-500">{L.detailTime}</dt>
                        <dd className="font-mono text-xs text-slate-700">{formatTime(selected.observed_at)}</dd>
                      </div>
                      {selected.received_count > 1 && (
                        <div className="flex justify-between gap-3 py-2">
                          <dt className="text-slate-500">{L.detailReceived}</dt>
                          <dd className="font-mono text-xs text-slate-700">{selected.received_count}</dd>
                        </div>
                      )}
                    </dl>

                    <details className="rounded border border-border bg-[#fafafa] px-3 py-2 text-xs">
                      <summary className="cursor-pointer font-medium text-slate-700">{L.detailTechTitle}</summary>
                      <dl className="mt-2 space-y-1 font-mono text-slate-600">
                        <div>
                          {L.detailRecordId}: {selected.id}
                        </div>
                        {selected.session_id && (
                          <div>
                            {L.detailSessionId}: {selected.session_id}
                          </div>
                        )}
                        {selected.call_id && (
                          <div>
                            {L.detailCallId}: {selected.call_id}
                          </div>
                        )}
                      </dl>
                    </details>

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                      <button
                        type="button"
                        className="btn-quiet text-xs"
                        onClick={() => {
                          // Pass prefill via in-memory router state so project relative paths never enter URLs/history (P2-2).
                          navigate('/local/alerts', {
                            state: {
                              fromEvent: {
                                project_id: selected.project_id,
                                source: selected.source,
                                action_type: selected.action_type,
                                binding: selected.mcp_binding_id,
                                tool: selected.mcp_tool || selected.tool_name,
                                path: selected.relative_path || '',
                              },
                            },
                          });
                        }}
                      >
                        <Bell size={13} aria-hidden="true" />
                        {L.createReminderFromEvent}
                      </button>
                      <LocalHandoff key={selected.id}/>

                      {!(deleteTarget && deleteTarget.id === selected.id && deleteTarget.projectId === selected.project_id) ? (
                        <button
                          type="button"
                          disabled={deleting}
                          className="btn-quiet text-xs text-rose-700"
                          onClick={() => setDeleteTarget({ id: selected.id, projectId: selected.project_id })}
                        >
                          <Trash2 size={13} aria-hidden="true" />
                          {L.deleteRecord}
                        </button>
                      ) : (
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="text-rose-800">{L.confirmDeleteRecord}</span>
                          <button
                            type="button"
                            disabled={deleting}
                            className="btn-danger !min-h-[28px] !px-2.5 text-xs"
                            onClick={() => void handleDelete(deleteTarget)}
                          >
                            {L.confirmBtn}
                          </button>
                          <button
                            type="button"
                            disabled={deleting}
                            className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                            onClick={() => setDeleteTarget(null)}
                          >
                            {L.cancelBtn}
                          </button>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </aside>
            </div>
          )}
        </>
      )}
    </div>
  );
}

const emptyRuleDraft = (): Omit<LocalReminderRule, 'id'> => ({
  name: '',
  enabled: true,
  project_id: '',
  sources: [],
  tools: [],
  action_types: [],
  path_pattern: '',
  path_match: 'exact',
  outcomes: [],
  cooldown_seconds: 0,
  desktop_notify: false,
});

interface ReminderSeed {
  project_id?: string;
  source?: string;
  action_type?: string;
  path?: string;
  binding?: string;
  tool?: string;
}

export function reminderFromRecord(seed: ReminderSeed, defaultName: string): Omit<LocalReminderRule, 'id'> {
  // The same MCP invocation can arrive via the proxy alone or with Hook
  // evidence. Only the connection and exact tool name are stable across both.
  const { path, action_type, source, project_id } = seed.binding ? {} : seed;
  return {
    ...emptyRuleDraft(),
    name: (path || seed.tool || action_type || defaultName).slice(0, 100),
    mcp_binding_id: seed.binding,
    project_id: project_id || '',
    sources: source ? [source] : [],
    action_types: action_type ? [action_type] : [],
    tools: seed.tool ? [seed.tool] : [],
    path_pattern: path || '',
    path_match: path ? 'exact' : '',
  };
}

function AlertsPage({
  csrf,
  status,
  onRefreshStatus,
}: {
  csrf: string;
  status: LocalStatusResponse | null;
  onRefreshStatus: (signal?: AbortSignal) => Promise<void>;
}) {
  const L = useLocalTexts();
  const cat = useCatalog();
  const location = useLocation();
  const navigate = useNavigate();
  const [rules, setRules] = useState<LocalReminderRule[]>([]);
  const [alerts, setAlerts] = useState<LocalAlertItem[]>([]);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [draft, setDraft] = useState<Omit<LocalReminderRule, 'id'>>(emptyRuleDraft);
  const [toolsText, setToolsText] = useState('');
  const [preview, setPreview] = useState<(Awaited<ReturnType<typeof localApi.previewRule>> & { fingerprint: string }) | null>(null);
  const [previewStale, setPreviewStale] = useState(false);
  const previewSeq = useRef(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  // Pre-fill reminder draft via in-memory router state (zero file paths in browser URL).
  useEffect(() => {
    const state = (location.state as { fromEvent?: ReminderSeed } | null)?.fromEvent;
    if (!state) return;
    if (state.binding || state.path || state.action_type || state.source || state.project_id) {
      const next = reminderFromRecord(state, L.newRuleBtn);
      setDraft(next);
      setToolsText(next.tools?.join(', ') || '');
      setEditingId(null);
      setPreview(null);
      setPreviewStale(false);
      setShowForm(true);
    }
  }, [location.state]);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [rRes, aRes] = await Promise.all([localApi.rules(csrf, signal), localApi.alerts(csrf, unreadOnly, signal)]);
        if (signal?.aborted) return;
        setRules(rRes.items || []);
        setAlerts(aRes.items || []);
        setError('');
      } catch (e) {
        if (!signal?.aborted) setError(e instanceof Error ? e.message : String(e));
      }
    },
    [csrf, unreadOnly],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void load(ctrl.signal);
    return () => ctrl.abort();
  }, [load]);

  const buildRulePayload = (): Omit<LocalReminderRule, 'id'> => ({
    ...draft,
    tools: toolsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    path_match: draft.path_pattern?.trim() ? draft.path_match || 'exact' : '',
  });

  const currentFingerprint = JSON.stringify(buildRulePayload());

  // Immediately invalidate stale rule preview whenever any condition changes (P2-2).
  useEffect(() => {
    previewSeq.current++;
    if (preview && preview.fingerprint !== currentFingerprint) {
      setPreview(null);
      setPreviewStale(true);
    }
  }, [currentFingerprint]);

  const handlePreview = async () => {
    const seq = ++previewSeq.current;
    const payload = buildRulePayload();
    const fp = JSON.stringify(payload);
    setError('');
    setPreviewStale(false);
    try {
      const p = await localApi.previewRule(csrf, payload);
      if (seq !== previewSeq.current) return;
      setPreview({ fingerprint: fp, ...p });
    } catch (e) {
      if (seq !== previewSeq.current) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (saving || preview?.fingerprint !== currentFingerprint) return;
    setSaving(true);
    setError('');
    try {
      const payload = buildRulePayload();
      if (editingId) {
        await localApi.updateRule(csrf, editingId, payload);
      } else {
        await localApi.createRule(csrf, payload);
      }
      setShowForm(false);
      setEditingId(null);
      setPreview(null);
      await Promise.all([load(), onRefreshStatus()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const toggleRuleEnabled = async (rule: LocalReminderRule) => {
    try {
      await localApi.updateRule(csrf, rule.id, { ...rule, enabled: !rule.enabled });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const toggleMute = async (rule: LocalReminderRule) => {
    const isMuted = Boolean(rule.muted_until && new Date(rule.muted_until).getTime() > Date.now());
    const nextMuted = isMuted ? null : new Date(Date.now() + 3600_000).toISOString();
    try {
      await localApi.updateRule(csrf, rule.id, { ...rule, muted_until: nextMuted });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const deleteRule = async (id: string) => {
    try {
      await localApi.deleteRule(csrf, id);
      await Promise.all([load(), onRefreshStatus()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const projects = status?.store.projects || [];

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 className="page-title">{L.alertsTitle}</h1>
          <p className="text-sm text-slate-600">{L.alertsSubtitle}</p>
        </div>
        <button
          type="button"
          className="btn-primary"
          onClick={() => {
            setDraft(emptyRuleDraft());
            setToolsText('');
            setEditingId(null);
            setPreview(null);
            setShowForm((v) => !v);
          }}
        >
          <Plus size={15} aria-hidden="true" />
          {L.newRuleBtn}
        </button>
      </header>

      {error && <Note kind="err">{error}</Note>}

      {showForm && (
        <form onSubmit={handleSaveRule} className="card space-y-4 p-4 text-sm">
          <div className="grid gap-3 md:grid-cols-2">
            <label className="block">
              <span className="label">{L.ruleNameLabel}</span>
              <input
                required
                maxLength={120}
                className="input"
                placeholder={L.ruleNamePlaceholder}
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </label>
            {draft.mcp_binding_id && <div className="min-w-0">
              <span className="label">{cat('mcpReminderConnection')}</span>
              <div className="break-all font-mono">{status?.mcp_bindings?.find(m => m.binding.id === draft.mcp_binding_id)?.binding.server_name || draft.mcp_binding_id}</div>
            </div>}
            {(!draft.mcp_binding_id || !!draft.project_id) && <label className="block">
              <span className="label">{L.ruleProjectLabel}</span>
              <select
                className="input"
                value={draft.project_id || ''}
                onChange={(e) => setDraft({ ...draft, project_id: e.target.value })}
              >
                <option value="">{L.filterProjectAll}</option>
                {draft.project_id && !projects.some(p => p.id === draft.project_id) && (
                  <option value={draft.project_id}>{draft.project_id}</option>
                )}
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>}
            {(!draft.mcp_binding_id || !!draft.sources?.length) && <label className="block">
              <span className="label">{L.ruleSourceLabel}</span>
              <select
                className="input"
                value={draft.sources?.[0] || ''}
                onChange={(e) => setDraft({ ...draft, sources: e.target.value ? [e.target.value] : [] })}
              >
                <option value="">{L.filterSourceAll}</option>
                <option value="claude-code">Claude Code</option>
                <option value="codex">Codex</option>
                {['cursor', 'antigravity', 'workbuddy', 'opencode', 'mcp-proxy'].map(src => <option key={src} value={src}>{src}</option>)}
              </select>
            </label>}
            <label className="block">
              <span className="label">{L.ruleActionTypeLabel}</span>
              <select
                className="input"
                value={draft.action_types?.[0] || ''}
                onChange={(e) => setDraft({ ...draft, action_types: e.target.value ? [e.target.value] : [] })}
              >
                <option value="">{L.filterActionAll}</option>
                {(['file_edit', 'file_read', 'terminal', 'mcp', 'tool_call'] as const).map((k) => (
                  <option key={k} value={k}>
                    {actionTypeLabel(L, k)}
                  </option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="label">{L.rulePathLabel}</span>
              <input
                className="input font-mono"
                placeholder={L.rulePathPlaceholder}
                value={draft.path_pattern || ''}
                onChange={(e) => setDraft({ ...draft, path_pattern: e.target.value })}
              />
            </label>
            <label className="block">
              <span className="label">{L.rulePathMatchLabel}</span>
              <select
                className="input"
                value={draft.path_match || 'exact'}
                onChange={(e) => setDraft({ ...draft, path_match: e.target.value as 'exact' | 'prefix' | 'glob' })}
              >
                <option value="exact">{L.pathMatchExact}</option>
                <option value="prefix">{L.pathMatchPrefix}</option>
                <option value="glob">{L.pathMatchGlob}</option>
              </select>
            </label>
            <label className="block">
              <span className="label">{L.ruleToolLabel}</span>
              <input
                className="input font-mono"
                placeholder={L.ruleToolPlaceholder}
                value={toolsText}
                onChange={(e) => setToolsText(e.target.value)}
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="label">{L.ruleOutcomeLabel}</span>
                <select
                  className="input"
                  value={draft.outcomes?.[0] || ''}
                  onChange={(e) => setDraft({ ...draft, outcomes: e.target.value ? [e.target.value] : [] })}
                >
                  <option value="">{L.ruleOutcomeDefault}</option>
                  {(['reported_ok', 'reported_failed', 'started', 'unknown'] as const).map((k) => (
                    <option key={k} value={k}>
                      {outcomeLabel(L, k)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="label">{L.ruleCooldownLabel}</span>
                <input
                  type="number"
                  min={0}
                  max={86400}
                  className="input font-mono"
                  value={draft.cooldown_seconds || 0}
                  onChange={(e) => setDraft({ ...draft, cooldown_seconds: Number(e.target.value) || 0 })}
                />
              </label>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={draft.enabled}
                onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
              />
              {L.ruleEnabledLabel}
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={draft.desktop_notify}
                onChange={(e) => setDraft({ ...draft, desktop_notify: e.target.checked })}
              />
              {L.ruleDesktopLabel}
            </label>
          </div>

          <p className="text-xs text-slate-600">{L.confirmLocal}</p>
          {preview && preview.fingerprint === currentFingerprint && (
            <div className="rounded border border-border bg-[#fafafa] p-3 text-xs">
              <p className="font-medium text-slate-900">
                {fill(L.previewSummary, { matched: preview.matched_count, total: preview.total_evaluated })}
              </p>
              {preview.from && preview.to && <p>{formatTime(preview.from)} – {formatTime(preview.to)}</p>}
              <p>{fill(L.impact, { scope: preview.skipped?.scope || 0, path: preview.skipped?.path || 0, throttled: preview.throttled })}</p>
              {!preview.total_evaluated && <p role="status">{L.noHistory}</p>}
              {preview.samples.length > 0 && (
                <ul className="mt-2 space-y-1 font-mono text-slate-700">
                  {preview.samples.slice(0, 5).map((s) => (
                    <li key={s.id}>
                      {s.source} · {s.summary}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          {previewStale && !preview && (
            <p className="text-xs text-amber-800">{L.previewStaleHint}</p>
          )}

          <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-3">
            <button type="button" className="btn-quiet" onClick={() => setShowForm(false)}>
              {L.cancelBtn}
            </button>
            <button type="button" className="btn-quiet" onClick={() => void handlePreview()}>
              {L.previewRuleBtn}
            </button>
            <button type="submit" disabled={saving || !draft.name.trim() || preview?.fingerprint !== currentFingerprint} className="btn-primary">
              {L.saveRuleBtn}
            </button>
          </div>
        </form>
      )}

      {/* Rules list */}
      <section className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{L.rulesHeading}</h2>
          <span className="font-mono text-xs text-slate-500">{rules.length}</span>
        </div>
        {rules.length === 0 ? (
          <p className="p-6 text-center text-sm text-slate-500">{L.noRulesYet}</p>
        ) : (
          <ul className="divide-y divide-border">
            {rules.map((r) => {
              const isMuted = Boolean(r.muted_until && new Date(r.muted_until).getTime() > Date.now());
              return (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className={r.enabled ? 'font-semibold text-slate-900' : 'font-medium text-slate-400 line-through'}>
                        {r.name}
                      </strong>
                      {r.path_pattern && (
                        <code className="rounded border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-xs text-slate-700">
                          {r.path_match || 'exact'}: {r.path_pattern}
                        </code>
                      )}
                      {r.action_types?.map((at) => (
                        <span key={at} className="rounded border border-border bg-[#fafafa] px-1.5 py-0.5 text-xs text-slate-700">
                          {actionTypeLabel(L, at)}
                        </span>
                      ))}
                      {isMuted && r.muted_until && (
                        <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-xs text-amber-900">
                          {fill(L.mutedUntil, { time: formatTime(r.muted_until) })}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <LocalHandoff key={r.updated_at || r.id} reminder={r}/>
                    <button type="button" className="btn-quiet !min-h-[28px] !px-2.5 text-xs" onClick={() => void toggleRuleEnabled(r)}>
                      {r.enabled ? L.pauseProject : L.resumeProject}
                    </button>
                    <button type="button" className="btn-quiet !min-h-[28px] !px-2.5 text-xs" onClick={() => void toggleMute(r)}>
                      <BellOff size={12} aria-hidden="true" />
                      {isMuted ? L.unmute : L.mute1h}
                    </button>
                    <button
                      type="button"
                      className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                      onClick={() => {
                        setDraft({ ...r });
                        setToolsText((r.tools || []).join(', '));
                        setEditingId(r.id);
                        setPreview(null);
                        setShowForm(true);
                      }}
                    >
                      {L.editRuleBtn}
                    </button>
                    <button type="button" className="btn-quiet !min-h-[28px] !px-2.5 text-xs text-rose-700" onClick={() => void deleteRule(r.id)}>
                      {L.deleteRuleBtn}
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Alerts feed */}
      <section className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{L.alertsFeedHeading}</h2>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} />
              {L.unreadOnly}
            </label>
            <button
              type="button"
              className="btn-link"
              onClick={async () => {
                await localApi.markAllAlertsRead(csrf);
                await Promise.all([load(), onRefreshStatus()]);
              }}
            >
              {L.markAllRead}
            </button>
          </div>
        </div>
        {alerts.length === 0 ? (
          <p className="p-6 text-center text-sm text-slate-500">{L.noAlertsYet}</p>
        ) : (
          <ul className="divide-y divide-border">
            {alerts.map((al) => (
              <li
                key={al.id}
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm ${
                  al.read_at ? 'bg-white' : 'bg-[#fafafa]'
                }`}
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {!al.read_at ? (
                      <CircleAlert size={14} className="shrink-0 text-amber-600" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 size={14} className="shrink-0 text-slate-400" aria-hidden="true" />
                    )}
                    <strong className="font-semibold text-slate-900">{al.rule_name}</strong>
                    <span className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${outcomeStyle(al.outcome)}`}>
                      {outcomeLabel(L, al.outcome)}
                    </span>
                    <span className="rounded border border-border bg-white px-1.5 py-0.5 text-[11px] text-slate-600">
                      {evidenceLabel(L, al.evidence_tier)}
                    </span>
                    {al.evidence_tier !== 'downstream_verified' && (
                      <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-900">
                        {L.provenanceUnverified}
                      </span>
                    )}
                    <span
                      className="rounded border border-border bg-white px-1.5 py-0.5 text-[11px] text-slate-700"
                      title={al.desktop_error || undefined}
                    >
                      {desktopLabel(L, al.desktop_status)}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-slate-700">
                    {al.source} · {al.project_name} · {al.tool_name}
                    {al.matched_paths && al.matched_paths.length > 1
                      ? ` · ${al.matched_paths.join(', ')}`
                      : al.relative_path
                        ? ` · ${al.relative_path}`
                        : ''}
                  </p>
                  <span className="block font-mono text-[11px] text-slate-500">{formatTime(al.matched_at)}</span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    type="button"
                    className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                    onClick={() => navigate('/local/records', { state: { selectEventId: al.event_id } })}
                  >
                    {L.openRecord}
                  </button>
                  {!al.read_at && (
                    <button
                      type="button"
                      className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                      onClick={async () => {
                        await localApi.markAlertRead(csrf, al.id);
                        await Promise.all([load(), onRefreshStatus()]);
                      }}
                    >
                      {L.markRead}
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function SettingsPage({
  csrf,
  status,
  onRefreshStatus,
}: {
  csrf: string;
  status: LocalStatusResponse | null;
  onRefreshStatus: (signal?: AbortSignal) => Promise<void>;
}) {
  const L = useLocalTexts();
  const [retentionDays, setRetentionDays] = useState(status?.store.settings.retention_days ?? 30);
  const [maxMB, setMaxMB] = useState(Math.round((status?.store.settings.max_bytes ?? 64 * 1024 * 1024) / (1024 * 1024)));
  const [desktopEnabled, setDesktopEnabled] = useState(Boolean(status?.store.settings.desktop_notify_enabled));
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [confirmClearAll, setConfirmClearAll] = useState(false);

  useEffect(() => {
    if (!status) return;
    setRetentionDays(status.store.settings.retention_days);
    setMaxMB(Math.max(1, Math.round(status.store.settings.max_bytes / (1024 * 1024))));
    setDesktopEnabled(status.store.settings.desktop_notify_enabled);
  }, [status]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setNotice('');
    setError('');
    try {
      await localApi.patchSettings(csrf, {
        retention_days: retentionDays,
        max_bytes: maxMB * 1024 * 1024,
        desktop_notify_enabled: desktopEnabled,
      });
      await onRefreshStatus();
      setNotice(L.savedNotice);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const projects = status?.store.projects || [];
  const usedKB = status ? Math.max(1, Math.round(status.store.storage_bytes / 1024)) : 0;

  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <h1 className="page-title">{L.settingsTitle}</h1>
        <p className="text-sm text-slate-600">{L.settingsSubtitle}</p>
      </header>

      <Note kind="info">{L.trustBoundaryNote}</Note>
      {notice && <Note kind="ok">{notice}</Note>}
      {error && <Note kind="err">{error}</Note>}

      <section className="space-y-2.5">
        <h2 className="text-sm font-semibold text-slate-900">{L.clientStatusHeading}</h2>
        <HookStatusStrip statuses={status?.hook_statuses} L={L} />
      </section>

      <section className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{L.mcpHeading}</h2>
          <span className="font-mono text-xs text-slate-500">{status?.mcp_bindings?.length || 0}</span>
        </div>
        {!status?.mcp_bindings?.length ? (
          <p className="p-6 text-center text-sm text-slate-500">{L.mcpEmpty}</p>
        ) : (
          <ul className="divide-y divide-border">
            {status.mcp_bindings.map((ms) => {
              const b = ms.binding;
              const hasGateway = Boolean(b.gateway_url || b.gateway_demo);
              const isDemoGateway = Boolean(ms.gateway_demo || b.gateway_demo);
              const gwStatus =
                ms.gateway_status ||
                (b.paused ? 'paused' : !hasGateway ? 'personal_local' : 'gateway_pending');
              const gwBadgeClass =
                gwStatus === 'gateway_pending' || gwStatus === 'gateway_unconfirmed'
                  ? 'border-amber-200 bg-amber-50 text-amber-900'
                  : gwStatus === 'gateway_connected'
                    ? 'border-slate-300 bg-slate-100 text-slate-800'
                    : 'border-slate-200 bg-slate-50 text-slate-700';
              const gwBadgeLabel =
                gwStatus === 'paused'
                  ? L.mcpProxyDisabled
                  : gwStatus === 'personal_local'
                    ? L.mcpPersonalOnly
                    : gwStatus === 'gateway_connected'
                      ? L.mcpGatewayConnected
                      : gwStatus === 'gateway_unconfirmed'
                        ? L.mcpGatewayUnconfirmed
                        : L.mcpGatewayPending;
              const gwNoteText =
                ms.gateway_status_note &&
                ms.gateway_status_note in L.mcpGatewayNotes
                  ? L.mcpGatewayNotes[ms.gateway_status_note as keyof typeof L.mcpGatewayNotes]
                  : '';
              const driftedSet = new Set(ms.drifted_tools || []);
              const detachCmd =
                ms.detach_command ||
                `action-firewall mcp detach ${b.client} --server ${b.server_name} --config "${b.config_path}" --apply`;
              const hasNotifyTool = b.selected_tools.some((t) => t.mode === 'notify');
              return (
                <li key={b.id} className="space-y-3 px-4 py-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="font-semibold text-slate-900">{b.server_name}</strong>
                      <span className="rounded border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-xs text-slate-700">
                        {clientDisplayName(b.client)} · {b.transport}
                      </span>
                      <span
                        data-gateway-status={gwStatus}
                        className={`rounded border px-1.5 py-0.5 text-xs ${gwBadgeClass}`}
                      >
                        {gwBadgeLabel}
                      </span>
                      {isDemoGateway && (
                        <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 text-xs font-medium text-indigo-800">
                          {L.mcpGatewayDemoBadge}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {b.paused && (
                        <button
                          type="button"
                          className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                          onClick={async () => {
                            try {
                              await localApi.patchMCPBindingPaused(csrf, b.id, false);
                              await onRefreshStatus();
                            } catch (err) {
                              setError(err instanceof Error ? err.message : String(err));
                            }
                          }}
                        >
                          {L.mcpEnableProxy}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn-quiet !min-h-[28px] !px-2.5 text-xs text-rose-700"
                        onClick={async () => {
                          try {
                            const res = await localApi.deleteMCPBinding(csrf, b.id);
                            if (res.disabled && res.detach_command) {
                              setNotice(`${L.mcpDetachHint} ${res.detach_command}`);
                            }
                            await onRefreshStatus();
                          } catch (err) {
                            setError(err instanceof Error ? err.message : String(err));
                          }
                        }}
                      >
                        {ms.config_present && ms.entry_matches_hash ? L.mcpDisableProxy : L.mcpRemoveBinding}
                      </button>
                    </div>
                  </div>

                  {(ms.gateway_checked_at || gwNoteText) && hasGateway && (
                    <p className="text-xs text-slate-600">
                      {gwNoteText}
                      {gwNoteText && ms.gateway_checked_at ? ' · ' : ''}
                      {ms.gateway_checked_at
                        ? L.mcpGatewayLastChecked.replace('{time}', formatTime(ms.gateway_checked_at))
                        : ''}
                    </p>
                  )}

                  {ms.issues && ms.issues.length > 0 && (
                    <Note kind="warn">{ms.issues.join(' · ')}</Note>
                  )}

                  <div className="space-y-1.5">
                    {b.selected_tools.map((tb) => {
                      const needsReconfirm = Boolean(tb.requires_reconfirm || driftedSet.has(tb.name));
                      return (
                      <div key={tb.name} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-[#fafafa] px-3 py-2 text-xs">
                        <div className="min-w-0">
                          <span className="font-mono font-semibold text-slate-900">{tb.name}</span>
                          <span className="ml-2 font-mono text-[11px] text-slate-500">
                            {tb.contract_sha256.slice(0, 12)}
                          </span>
                          {needsReconfirm && (
                            <span className="ml-2 rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 font-medium text-rose-800">
                              {L.mcpDriftWarning}
                            </span>
                          )}
                        </div>
                        <select
                          aria-label={`${b.server_name} ${tb.name} mode`}
                          value={tb.mode}
                          onChange={async (e) => {
                            try {
                              await localApi.patchMCPToolMode(csrf, b.id, tb.name, e.target.value);
                              await onRefreshStatus();
                            } catch (err) {
                              setError(err instanceof Error ? err.message : String(err));
                            }
                          }}
                          className="input !mt-0 !w-auto !py-1 text-xs"
                        >
                          <option value="observe">{L.mcpModes.observe}</option>
                          <option value="notify">{L.mcpModes.notify}</option>
                          <option value="deny">{L.mcpModes.deny}</option>
                          <option value="controlled" disabled={!hasGateway}>
                            {L.mcpModes.controlled}
                          </option>
                        </select>
                      </div>
                      );
                    })}
                  </div>

                  {b.passthrough_tools && b.passthrough_tools.length > 0 && (
                    <div className="space-y-1 text-xs text-slate-600">
                      <strong className="block text-slate-700">{L.mcpPassthroughHeading}</strong>
                      <div className="flex flex-wrap gap-1.5">
                        {b.passthrough_tools.map((ptName) => {
                          const pb = b.passthrough_bindings?.find((x) => x.name === ptName);
                          const ptDrifted = Boolean(pb?.requires_reconfirm || driftedSet.has(ptName));
                          return (
                            <span
                              key={ptName}
                              className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
                                ptDrifted
                                  ? 'border-rose-200 bg-rose-50 text-rose-800'
                                  : 'border-border bg-[#fafafa] text-slate-700'
                              }`}
                            >
                              {ptName}
                              {ptDrifted ? ` · ${L.mcpDriftWarning}` : ''}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {hasNotifyTool && (
                    <p className="text-xs text-slate-600">{L.mcpNotifyRuleHint}</p>
                  )}

                  {b.unsupported_features && b.unsupported_features.length > 0 && (
                    <p className="text-xs text-slate-600">
                      <strong>{L.mcpUnsupportedHeading}:</strong> {b.unsupported_features.join(', ')}
                    </p>
                  )}

                  {b.coverage_warnings && b.coverage_warnings.length > 0 && (
                    <div className="space-y-1 rounded border border-amber-200 bg-amber-50/70 p-2.5 text-xs text-amber-950">
                      <strong className="block">{L.mcpCoverageHeading}</strong>
                      <ul className="list-disc space-y-0.5 pl-4">
                        {b.coverage_warnings.map((w, idx) => (
                          <li key={idx}>{coverageWarningText(L, w.code, w.message)}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <p className="text-xs text-slate-500">
                    {L.mcpDetachHint}{' '}
                    <code className="break-all font-mono text-[11px] text-slate-700">{detachCmd}</code>
                  </p>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{L.projectsHeading}</h2>
          <span className="font-mono text-xs text-slate-500">{projects.length}</span>
        </div>
        {projects.length === 0 ? (
          <p className="p-6 text-center text-sm text-slate-500">{L.noProjectsYet}</p>
        ) : (
          <ul className="divide-y divide-border">
            {projects.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong className="font-semibold text-slate-900">{p.name}</strong>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-xs ${
                        p.paused
                          ? 'border-amber-200 bg-amber-50 text-amber-900'
                          : 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      }`}
                    >
                      {p.paused ? L.projectPaused : L.projectActive}
                    </span>
                  </div>
                  <code className="mt-0.5 block break-all font-mono text-xs text-slate-500">{p.canonical_path}</code>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    type="button"
                    className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                    onClick={async () => {
                      await localApi.patchProject(csrf, p.id, !p.paused);
                      await onRefreshStatus();
                    }}
                  >
                    {p.paused ? L.resumeProject : L.pauseProject}
                  </button>
                  <button
                    type="button"
                    className="btn-quiet !min-h-[28px] !px-2.5 text-xs"
                    onClick={async () => {
                      await localApi.clearEvents(csrf, p.id);
                      await onRefreshStatus();
                    }}
                  >
                    {L.clearProjectRecords}
                  </button>
                  <button
                    type="button"
                    className="btn-quiet !min-h-[28px] !px-2.5 text-xs text-rose-700"
                    onClick={async () => {
                      await localApi.deleteProject(csrf, p.id, false);
                      await onRefreshStatus();
                    }}
                  >
                    {L.removeProject}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <form onSubmit={handleSave} className="card space-y-4 p-4 text-sm">
        <h2 className="card-title">{L.storageHeading}</h2>
        <dl className="grid gap-2 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-slate-500">{L.dataDirLabel}</dt>
            <dd className="mt-0.5 break-all font-mono text-slate-900">{status?.store.data_dir || '—'}</dd>
          </div>
          <div>
            <dt className="text-slate-500">{L.storageUsedLabel}</dt>
            <dd className="mt-0.5 font-mono text-slate-900">{usedKB} KiB</dd>
          </div>
        </dl>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="label">{L.retentionDaysLabel}</span>
            <input
              type="number"
              min={1}
              max={365}
              className="input font-mono"
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value) || 30)}
            />
          </label>
          <label className="block">
            <span className="label">{L.maxStorageMBLabel}</span>
            <input
              type="number"
              min={1}
              max={512}
              className="input font-mono"
              value={maxMB}
              onChange={(e) => setMaxMB(Number(e.target.value) || 64)}
            />
          </label>
        </div>
        <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={desktopEnabled}
            onChange={(e) => setDesktopEnabled(e.target.checked)}
          />
          {L.desktopMasterLabel}
        </label>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
          {!confirmClearAll ? (
            <button type="button" className="btn-quiet text-xs text-rose-700" onClick={() => setConfirmClearAll(true)}>
              <Trash2 size={13} aria-hidden="true" />
              {L.clearAllBtn}
            </button>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-rose-800">{L.confirmClearAll}</span>
              <button
                type="button"
                className="btn-danger !min-h-[28px] !px-2.5 text-xs"
                onClick={async () => {
                  await localApi.clearEvents(csrf, '');
                  setConfirmClearAll(false);
                  await onRefreshStatus();
                }}
              >
                {L.confirmBtn}
              </button>
              <button type="button" className="btn-quiet !min-h-[28px] !px-2.5 text-xs" onClick={() => setConfirmClearAll(false)}>
                {L.cancelBtn}
              </button>
            </div>
          )}
          <button type="submit" disabled={saving} className="btn-primary">
            {L.saveSettingsBtn}
          </button>
        </div>
      </form>
    </div>
  );
}
