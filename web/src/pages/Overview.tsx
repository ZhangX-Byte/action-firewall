import { ArrowRight, CircleHelp, Hourglass, PauseCircle, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { useWords } from '../i18n/words';
import { LiveState } from '../components/ActionRecord';
import { formatTime, Note, PageHead } from '../components/ui';
import { isRunning, RUNNING_STATES } from '../execution';
import type { IntentSummary, StatsResponse } from '../types';

export function Overview() {
  const { token } = useAuth();
  const { t } = useI18n();
  const { ui, tool, reason, route, ago } = useWords();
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
  const count = (...states: string[]) => states.reduce((sum, state) => sum + (byState[state] || 0), 0);
  const p95Ms = stats?.eval?.p95_us ? `${(stats.eval.p95_us / 1000).toFixed(2)} ms` : '—';

  const waiting = [
    { state: 'PENDING_APPROVAL', label: O.pendingApproval, hint: ui.pendingHint, icon: Hourglass, color: 'bg-amber-100 text-amber-800' },
    { state: 'QUARANTINED', label: O.quarantined, hint: ui.heldHint, icon: PauseCircle, color: 'bg-purple-100 text-purple-800' },
    { state: 'UNKNOWN', label: O.unknownTimeout, hint: ui.unknownHint, icon: CircleHelp, color: 'bg-orange-100 text-orange-800' },
  ];
  const figures: [string, string | number, string][] = [
    [ui.sinceStart, stats?.total ?? 0, 'bg-slate-400'],
    [O.allowedExecuted, count('SUCCEEDED'), 'bg-emerald-600'],
    [O.deniedFailed, count('REJECTED', 'FAILED'), 'bg-rose-600'],
    [O.inProgress, count(...RUNNING_STATES), 'bg-accent-500'],
    [ui.ruleTime, p95Ms, ''],
  ];

  const pathOf = (it: IntentSummary) => {
    const id = encodeURIComponent(it.action_id);
    if (['PENDING_APPROVAL', 'QUARANTINED', 'UNKNOWN'].includes(it.state)) return `/inbox?state=${it.state}&action_id=${id}`;
    return isRunning(it.state) ? `/inbox?state=RUNNING&action_id=${id}` : `/audit?action_id=${id}`;
  };

  return (
    <div className="space-y-7">
      <PageHead title={O.title} hint={O.subtitle}>
        <label className="inline-flex cursor-pointer items-center gap-2 px-2 text-sm text-slate-600">
          <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} className="h-4 w-4 accent-accent-600" />
          {O.autoRefresh}
        </label>
        <button type="button" onClick={() => void load()} className="btn-quiet">
          <RefreshCw className={`h-4 w-4 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{t.common.refresh}
        </button>
      </PageHead>

      {error && <Note kind="err">{error}</Note>}

      <section aria-label={ui.needsYou}>
        <h2 className="mb-3 text-base font-semibold">{ui.needsYou}</h2>
        <div className="grid gap-4 md:grid-cols-3">
          {waiting.map(({ state, label, hint, icon: Icon, color }) => {
            const n = count(state);
            return (
              <Link key={state} to={`/inbox?state=${state}`} className="card group flex items-start gap-4 p-5 transition-colors hover:border-accent-400">
                <span className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-lg ${n ? color : 'bg-slate-100 text-slate-400'}`}><Icon className="h-5 w-5" aria-hidden="true" /></span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-baseline justify-between gap-3">
                    <span className="text-base font-medium text-slate-900">{label}</span>
                    <span className={`text-3xl font-semibold ${n ? 'text-slate-900' : 'text-slate-400'}`}>{n}</span>
                  </span>
                  <span className="mt-1 block text-slate-600">{hint}</span>
                  {n > 0 && <span className="mt-3 inline-flex items-center gap-1.5 font-medium text-accent-700">{ui.open}<ArrowRight className="h-4 w-4 transition-transform motion-safe:group-hover:translate-x-0.5" aria-hidden="true" /></span>}
                </span>
              </Link>
            );
          })}
        </div>
      </section>

      <dl className="card grid grid-cols-2 gap-y-5 p-5 sm:grid-cols-3 xl:grid-cols-5">
        {figures.map(([label, value, dot]) => (
          <div key={label}>
            <dt className="flex items-center gap-2 text-slate-600">{dot && <span className={`h-2.5 w-2.5 rounded-full ${dot}`} aria-hidden="true" />}{label}</dt>
            <dd className="mt-1 text-xl font-semibold text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>

      <section className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{O.recentTitle}</h2>
          <span className="text-slate-500">{intents.length} {O.shownSuffix}</span>
        </div>
        {intents.length === 0 ? (
          <p className="px-5 py-14 text-center text-slate-500">{loading ? O.loadingIntents : O.emptyIntents}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[44rem] text-left">
              <thead className="table-head">
                <tr>{[ui.what, ui.status, ui.why, ui.who, ui.when].map((name) => <th key={name} className="px-5 py-3 font-medium">{name}</th>)}</tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {intents.map((it) => (
                  <tr key={it.action_id} onClick={() => navigate(pathOf(it))} className="cursor-pointer transition-colors hover:bg-slate-50">
                    <td className="px-5 py-3.5">
                      <Link to={pathOf(it)} onClick={(e) => e.stopPropagation()} title={it.action_id} className="font-medium text-slate-900 hover:text-accent-700">{tool(it.tool_name)}</Link>
                    </td>
                    <td className="px-5 py-3.5"><LiveState state={it.state} /></td>
                    <td className="px-5 py-3.5 text-slate-700" title={it.failure_reason}>{it.failure_reason ? reason(it.failure_reason) : it.state === 'PENDING_APPROVAL' && it.required_routes?.length ? `${ui.waitsFor}: ${it.required_routes.map(route).join(' + ')}` : '—'}</td>
                    <td className="px-5 py-3.5 text-slate-700">{it.actor_id}</td>
                    <td className="whitespace-nowrap px-5 py-3.5 text-slate-600" title={formatTime(it.updated_at)}>{ago(it.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
