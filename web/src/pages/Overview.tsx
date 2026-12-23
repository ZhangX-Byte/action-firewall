import { RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { LiveState } from '../components/ActionRecord';
import { CopyHash, formatTime } from '../components/ui';
import { isRunning, RUNNING_STATES } from '../execution';
import type { IntentSummary, StatsResponse } from '../types';

export function Overview() {
  const { token } = useAuth();
  const { t } = useI18n();
  const O = t.overview;
  const navigate = useNavigate();
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [intents, setIntents] = useState<IntentSummary[]>([]);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const [s, l] = await Promise.all([api.stats(token), api.listIntents(token, { limit: 25 })]);
      setStats(s);
      setIntents(l.items || []);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : O.loadError);
    } finally {
      setLoading(false);
    }
  }, [token, O.loadError]);

  useEffect(() => {
    void load();
    if (!autoRefresh) return;
    const id = setInterval(() => void load(), 5000);
    return () => clearInterval(id);
  }, [load, autoRefresh]);

  const byState = stats?.by_state || {};
  const runningCount = RUNNING_STATES.reduce((sum, state) => sum + (byState[state] || 0), 0);
  const deniedCount = (byState.REJECTED || 0) + (byState.FAILED || 0);
  const p95Ms = stats?.eval?.p95_us ? `${(stats.eval.p95_us / 1000).toFixed(2)} ms` : '0.00 ms';

  const metrics = [
    { label: O.totalActions, value: stats?.total ?? 0, accent: 'text-slate-900' },
    { label: O.allowedExecuted, value: byState.SUCCEEDED || 0, accent: 'text-emerald-700' },
    { label: O.deniedFailed, value: deniedCount, accent: 'text-rose-700' },
    { label: O.inProgress, value: runningCount, accent: 'text-sky-700' },
    { label: O.pendingApproval, value: byState.PENDING_APPROVAL || 0, accent: 'text-amber-700' },
    { label: O.quarantined, value: byState.QUARANTINED || 0, accent: 'text-purple-700' },
    { label: O.unknownTimeout, value: byState.UNKNOWN || 0, accent: 'text-orange-700' },
    { label: O.celEvalP95, value: p95Ms, accent: 'text-indigo-700' },
  ];

  const handleRowClick = (it: IntentSummary) => {
    if (it.state === 'PENDING_APPROVAL' || it.state === 'QUARANTINED' || it.state === 'UNKNOWN') {
      navigate(`/inbox?state=${it.state}&action_id=${encodeURIComponent(it.action_id)}`);
    } else if (isRunning(it.state)) {
      navigate(`/inbox?state=RUNNING&action_id=${encodeURIComponent(it.action_id)}`);
    } else {
      navigate(`/audit?action_id=${encodeURIComponent(it.action_id)}`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">{O.title}</h1>
          <p className="text-xs text-slate-500">{O.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-border bg-white px-2.5 py-1.5 text-xs text-slate-600">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="rounded border-slate-300 text-slate-900 focus:ring-0"
            />
            <span>{O.autoRefresh}</span>
          </label>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{t.common.refresh}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">{error}</div>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-8">
        {metrics.map((m) => (
          <div key={m.label} className="rounded-lg border border-border bg-white px-3.5 py-3 shadow-sm">
            <div className="text-[11px] font-medium text-slate-500 truncate">{m.label}</div>
            <div className={`mt-1 font-mono text-xl font-semibold tabular-nums ${m.accent}`}>{m.value}</div>
          </div>
        ))}
      </div>

      <section className="rounded-lg border border-border bg-white shadow-sm overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-900">{O.recentTitle}</h2>
          <span className="font-mono text-[11px] text-slate-500">{intents.length} {O.shownSuffix}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-slate-50/70 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-2.5">{O.colActionId}</th>
                <th className="px-4 py-2.5">{O.colTool}</th>
                <th className="px-4 py-2.5">{O.colActor}</th>
                <th className="px-4 py-2.5">{O.colState}</th>
                <th className="px-4 py-2.5">{O.colReason}</th>
                <th className="px-4 py-2.5">{O.colVersion}</th>
                <th className="px-4 py-2.5">{O.colUpdated}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {intents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    {loading ? O.loadingIntents : O.emptyIntents}
                  </td>
                </tr>
              ) : (
                intents.map((it) => (
                  <tr
                    key={it.action_id}
                    onClick={() => handleRowClick(it)}
                    className="cursor-pointer hover:bg-slate-50 transition-colors"
                  >
                    <td className="px-4 py-2.5">
                      <CopyHash value={it.action_id} length={16} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-800">{it.tool_name}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">{it.actor_id}</td>
                    <td className="px-4 py-2.5">
                      <LiveState state={it.state} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">{it.failure_reason || '—'}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-500">v{it.version}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 whitespace-nowrap">{formatTime(it.updated_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
