import { ArrowRight, CircleCheck, CircleX, Layers, LoaderCircle, RefreshCw, Timer, type LucideIcon } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useWords } from '../i18n/words';
import { LiveState } from '../components/ActionRecord';
import { Art, ToolTile, type ArtName } from '../components/art';
import { formatTime, Note, PageHead, useRows } from '../components/ui';
import { isRunning, RUNNING_STATES } from '../execution';
import type { IntentSummary, StatsResponse } from '../types';

export function Overview() {
  const { token } = useAuth();
  const { t, lang } = useI18n();
  const { ui, tool, amount, reason, route, ago } = useWords();
  const O = t.overview;
  const navigate = useNavigate();
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [intents, setIntents] = useState<IntentSummary[]>([]);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [card, rows] = useRows(2.55, 6.5, lang);

  const load = useCallback(async () => {
    try {
      const [s, l] = await Promise.all([api.stats(token), api.listIntents(token, { limit: 25 })]);
      setStats(s);
      setIntents(l.items || []);
      setError('');
    } catch (e) {
      setError(explainError(e, t, O.loadError));
    } finally {
      setLoading(false);
    }
  }, [token, t, O.loadError]);

  useEffect(() => {
    void load();
    if (!autoRefresh) return;
    const id = setInterval(() => void load(), 5000);
    return () => clearInterval(id);
  }, [load, autoRefresh]);

  const byState = stats?.by_state || {};
  const count = (...states: string[]) => states.reduce((sum, state) => sum + (byState[state] || 0), 0);
  // Before the first answer nothing is known, and that is not the same as 0.
  const shown = (n?: number) => (stats ? n ?? 0 : '—');
  const p95Ms = stats?.eval?.p95_us ? `${(stats.eval.p95_us / 1000).toFixed(2)} ms` : '—';

  const waiting: { state: string; label: string; hint: string; art: ArtName }[] = [
    { state: 'PENDING_APPROVAL', label: O.pendingApproval, hint: ui.pendingHint, art: 'gate' },
    { state: 'QUARANTINED', label: O.quarantined, hint: ui.heldHint, art: 'held' },
    { state: 'UNKNOWN', label: O.unknownTimeout, hint: ui.unknownHint, art: 'unknown' },
  ];
  const figures: [string, string | number, LucideIcon, string][] = [
    [ui.sinceStart, shown(stats?.total), Layers, 'text-slate-500'],
    [O.allowedExecuted, shown(count('SUCCEEDED')), CircleCheck, 'text-emerald-600'],
    [O.deniedFailed, shown(count('REJECTED', 'FAILED')), CircleX, 'text-rose-600'],
    [O.inProgress, shown(count(...RUNNING_STATES)), LoaderCircle, 'text-sky-600'],
    [ui.ruleTime, p95Ms, Timer, 'text-slate-500'],
  ];

  const pathOf = (it: IntentSummary) => {
    const id = encodeURIComponent(it.action_id);
    if (['PENDING_APPROVAL', 'QUARANTINED', 'UNKNOWN'].includes(it.state)) return `/inbox?state=${it.state}&action_id=${id}`;
    return isRunning(it.state) ? `/inbox?state=RUNNING&action_id=${id}` : `/audit?action_id=${id}`;
  };

  return (
    <div className="space-y-3">
      <PageHead title={O.title} />

      {error && <Note kind="err">{error}</Note>}

      <section aria-label={ui.needsYou} className="grid gap-3 md:grid-cols-3">
        {waiting.map(({ state, label, hint, art }, i) => {
          const n = count(state);
          return (
            <Link key={state} to={`/inbox?state=${state}`} title={hint}
              className={`group flex items-center gap-3 rounded-2xl border px-4 py-2.5 shadow-panel transition ${n && i === 0 ? 'border-accent-500 bg-gradient-to-br from-white to-accent-100 hover:border-accent-600' : 'border-white bg-white hover:border-accent-300'}`}>
              <Art name={art} className={`h-16 w-16 shrink-0 md:hidden lg:block ${n ? '' : 'opacity-60'}`} />
              <span className="flex min-w-0 flex-1 items-baseline gap-2.5"><span className={`text-3xl font-black ${n ? 'text-slate-900' : 'text-slate-400'}`}>{shown(n)}</span><span className="text-base font-bold text-slate-900">{label}</span></span>
              {n > 0 && <span className={`inline-flex shrink-0 items-center gap-1 rounded-full px-3 py-1 font-semibold transition md:hidden xl:inline-flex ${i === 0 ? 'bg-accent-600 text-white group-hover:bg-accent-700' : 'bg-accent-100 text-accent-800 group-hover:bg-accent-200'}`}>{ui.open}<ArrowRight className="h-4 w-4" aria-hidden="true" /></span>}
            </Link>
          );
        })}
      </section>

      <dl className="card flex flex-wrap items-center justify-around gap-x-6 gap-y-1.5 px-4 py-2">
        {figures.map(([label, value, Icon, color]) => (
          <div key={label} className="flex items-center gap-2">
            <dt className="flex items-center gap-1.5 text-slate-700"><Icon className={`h-4 w-4 shrink-0 ${color}`} aria-hidden="true" />{label}</dt>
            <dd className="whitespace-nowrap text-lg font-extrabold text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>

      <section ref={card} className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{O.recentTitle}</h2>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <label className="inline-flex min-h-6 cursor-pointer items-center gap-2 text-slate-600">
              <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} className="h-4 w-4 accent-accent-600" />
              {O.autoRefresh}
            </label>
            <button type="button" onClick={() => void load()} className="btn-quiet">
              <RefreshCw className={`h-4 w-4 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{t.common.refresh}
            </button>
            <Link to="/audit" className="btn-link">{t.playground.ledger.viewAll}</Link>
          </div>
        </div>
        {intents.length === 0 ? (
          <div className="px-4 pb-8 text-center text-slate-600"><Art name="tray" className="mx-auto h-24 w-24" />{stats ? O.emptyIntents : loading ? O.loadingIntents : O.loadError}</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[46rem] text-left">
              <thead className="table-head">
                <tr>{[ui.what, ui.status, ui.why, ui.who, ui.when].map((name) => <th key={name}>{name}</th>)}</tr>
              </thead>
              <tbody className="table-body">
                {intents.slice(0, rows).map((it) => (
                  <tr key={it.action_id} onClick={() => navigate(pathOf(it))} className="cursor-pointer transition-colors hover:bg-slate-50">
                    <td>
                      <Link to={pathOf(it)} onClick={(e) => e.stopPropagation()} title={it.action_id} className="flex items-center gap-2.5 whitespace-nowrap font-bold text-slate-900 hover:text-accent-700">
                        <ToolTile tool={it.tool_name} className="h-7 w-7" />{tool(it.tool_name)} {amount(it.action?.arguments)}
                      </Link>
                    </td>
                    <td><LiveState state={it.state} /></td>
                    <td className="text-slate-700" title={it.failure_reason}>{it.failure_reason ? reason(it.failure_reason) : it.state === 'PENDING_APPROVAL' && it.required_routes?.length ? `${ui.waitsFor}: ${it.required_routes.map(route).join(' + ')}` : '—'}</td>
                    <td className="text-slate-700">{it.actor_id}</td>
                    <td className="whitespace-nowrap text-slate-600" title={formatTime(it.updated_at)}>{ago(it.updated_at)}</td>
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
