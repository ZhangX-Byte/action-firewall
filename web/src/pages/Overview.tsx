import { ArrowRight, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useWords } from '../i18n/words';
import { LiveState } from '../components/ActionRecord';
import { Art, ToolTile, type ArtName } from '../components/art';
import { formatTime, Note, PageHead, stateDotColor, useRows } from '../components/ui';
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
  const figures: [string, string | number, string][] = [
    [ui.sinceStart, shown(stats?.total), '#a1a1aa'],
    [O.allowedExecuted, shown(count('SUCCEEDED')), '#16a34a'],
    [O.deniedFailed, shown(count('REJECTED', 'FAILED')), '#dc2626'],
    [O.inProgress, shown(count(...RUNNING_STATES)), '#2563eb'],
    [ui.ruleTime, p95Ms, '#a1a1aa'],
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

      <section aria-label={ui.needsYou} className="swiss-matrix md:grid-cols-3">
        {waiting.map(({ state, label, hint, art }, i) => {
          const n = count(state);
          return (
            <Link
              key={state}
              to={`/inbox?state=${state}`}
              title={hint}
              className={`group relative flex items-center gap-3 bg-white px-4 py-3.5 transition-colors hover:bg-[#fafafa] ${
                n > 0 ? 'before:absolute before:inset-x-0 before:top-0 before:h-[2px] before:bg-accent-600 before:content-[""]' : ''
              }`}
            >
              <Art name={art} className={`h-8 w-8 shrink-0 ${n ? '' : 'opacity-65'}`} />
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-2">
                  <span className={`font-mono text-2xl font-semibold tracking-tight ${n ? 'text-slate-900' : 'text-slate-400'}`}>{shown(n)}</span>
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: n ? stateDotColor(state) : '#d4d4d8' }} aria-hidden="true" />
                </span>
                <span className="block truncate text-[13px] font-medium text-slate-700">{label}</span>
              </span>
              {n > 0 && (
                <span className={`inline-flex shrink-0 items-center gap-1 rounded-[5px] px-2.5 py-1 text-xs font-medium transition md:hidden xl:inline-flex ${
                  i === 0 ? 'bg-slate-900 text-white group-hover:bg-slate-800' : 'border border-border bg-white text-slate-700 group-hover:border-slate-400'
                }`}>
                  {ui.open}
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
              )}
            </Link>
          );
        })}
      </section>

      <dl className="swiss-matrix grid-cols-2 sm:grid-cols-3 lg:grid-cols-5">
        {figures.map(([label, value, dot], idx) => (
          <div key={label} className={`bg-white px-4 py-2.5 ${idx === figures.length - 1 ? 'col-span-2 sm:col-span-1' : ''}`}>
            <dt className="flex items-center gap-1.5 text-xs text-slate-500">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: dot }} aria-hidden="true" />
              <span className="truncate">{label}</span>
            </dt>
            <dd className="mt-1 whitespace-nowrap font-mono text-lg font-semibold text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>

      <section ref={card} className="card overflow-hidden">
        <div className="card-head">
          <h2 className="card-title">{O.recentTitle}</h2>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <label className="inline-flex min-h-6 cursor-pointer items-center gap-2 text-xs text-slate-600">
              <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} className="h-3.5 w-3.5 accent-accent-600" />
              {O.autoRefresh}
            </label>
            <button type="button" onClick={() => void load()} className="btn-quiet">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{t.common.refresh}
            </button>
            <Link to="/audit" className="btn-link">{t.playground.ledger.viewAll}</Link>
          </div>
        </div>
        {intents.length === 0 ? (
          <div className="px-4 py-10 text-center text-slate-500">
            <Art name="tray" className="mx-auto mb-2.5 h-9 w-9" />
            <p>{stats ? O.emptyIntents : loading ? O.loadingIntents : O.loadError}</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[46rem] text-left">
              <thead className="table-head">
                <tr>{[ui.what, ui.status, ui.why, ui.who, ui.when].map((name) => <th key={name}>{name}</th>)}</tr>
              </thead>
              <tbody className="table-body">
                {intents.slice(0, rows).map((it) => (
                  <tr key={it.action_id} onClick={() => navigate(pathOf(it))} className="cursor-pointer transition-colors hover:bg-[#fafafa]">
                    <td>
                      <Link to={pathOf(it)} onClick={(e) => e.stopPropagation()} title={it.action_id} className="flex items-center gap-2.5 whitespace-nowrap font-semibold text-slate-900 hover:text-accent-600">
                        <ToolTile tool={it.tool_name} className="h-7 w-7" />
                        <span>{tool(it.tool_name)}</span>
                        {amount(it.action?.arguments) && <span className="font-mono text-xs">{amount(it.action?.arguments)}</span>}
                      </Link>
                    </td>
                    <td><LiveState state={it.state} /></td>
                    <td className="text-slate-700" title={it.failure_reason}>{it.failure_reason ? reason(it.failure_reason) : it.state === 'PENDING_APPROVAL' && it.required_routes?.length ? `${ui.waitsFor}: ${it.required_routes.map(route).join(' + ')}` : '—'}</td>
                    <td className="font-mono text-xs text-slate-700">{it.actor_id}</td>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-500" title={formatTime(it.updated_at)}>{ago(it.updated_at)}</td>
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
