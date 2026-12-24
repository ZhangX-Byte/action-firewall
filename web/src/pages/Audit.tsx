import { ChevronDown, Download, Search } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { fill, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { money, useWords } from '../i18n/words';
import { CopyHash, formatTime, Note, PageHead, Section, StatusBadge, useRows } from '../components/ui';
import { ActionHistory, LiveState, PersonOf, ReconcileNote, ResolutionNote, RunningNote, Timeline } from '../components/ActionRecord';
import { Art, ToolTile } from '../components/art';
import { ActionChecks } from '../components/Checks';
import { movesByItself, nextRefresh } from '../execution';
import { explainError, explainFailure } from '../i18n/explain';
import type { AuditEvent, IntentDetailResponse, TimelineResponse } from '../types';
import { usePolling } from '../usePolling';

// Shown when the search is for exactly one action.
function SingleAction({ actionId }: { actionId: string }) {
  const { token } = useAuth();
  const { t } = useI18n();
  const { tool, amount, reason } = useWords();
  const [detail, setDetail] = useState<IntentDetailResponse>();

  const load = useCallback(async () => setDetail(await api.getIntent(token, actionId)), [token, actionId]);
  useEffect(() => {
    // An event may exist without an action, for example that of an invalid submission.
    load().catch(() => setDetail(undefined));
  }, [load]);

  const intent = detail?.intent;
  const { status, resume } = usePolling(
    intent && movesByItself(intent) ? [intent.version, intent.reconcile_count, intent.next_run_at].join('|') : '',
    (idle) => intent && nextRefresh(intent, Date.now(), idle),
    load,
  );
  if (!detail || !intent) return null;
  const failure = explainFailure(intent, t);
  return (
    <section className="card space-y-3 p-4 text-slate-700">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <ToolTile tool={intent.tool_name} className="h-8 w-8" />
        <h2 className="text-lg font-semibold tracking-[-0.02em] text-slate-900">{tool(intent.tool_name)} <span className="font-mono">{amount(intent.action?.arguments)}</span></h2>
        <LiveState state={intent.state} />
        {intent.failure_reason && <span title={intent.failure_reason}>{reason(intent.failure_reason)}</span>}
      </div>
      {failure && <p>{failure}</p>}
      <ResolutionNote detail={detail} />
      <RunningNote detail={detail} status={status} onRefresh={resume} />
      <ReconcileNote detail={detail} status={status} onRefresh={resume} />
      <ActionChecks detail={detail} />
      <div className="folds"><ActionHistory detail={detail} /></div>
    </section>
  );
}

// A chain that belongs to no action: that of a delegation, a policy or the anchors.
function OtherChain({ id, scope }: { id: string; scope?: 'installation' }) {
  const { token } = useAuth();
  const [chain, setChain] = useState<TimelineResponse>();
  useEffect(() => {
    let current = true;
    api.auditChain(token, id, scope).then((c) => { if (current) setChain(c); }, () => {});
    return () => { current = false; };
  }, [token, id, scope]);
  return chain ? <Timeline data={chain} /> : null;
}

export function Audit() {
  const { token, meta } = useAuth();
  const { t, lang } = useI18n();
  const { ui, state, tool: toolWord, reason, day } = useWords();
  const A = t.audit;
  const people = usePeople();
  const P = people.audit;
  const eventWords = t.execution.events as Record<string, string>;
  const { inspected } = useDemo();
  const [searchParams] = useSearchParams();
  const [actionId, setActionId] = useState(searchParams.get('action_id') || '');
  const admin = !!meta?.approver.policy_admin;
  const [wide, setWide] = useState(searchParams.get('scope') === 'installation');
  // Another person without the right may have signed in meanwhile.
  const scope = wide && admin ? 'installation' as const : undefined;
  const [error, setError] = useState('');
  const [actorId, setActorId] = useState('');
  const [tool, setTool] = useState('');
  const [decision, setDecision] = useState('');
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState<number>(); // undefined until it is known
  const [expanded, setExpanded] = useState<AuditEvent>();
  const [loading, setLoading] = useState(true);

  const [card, rows] = useRows(2.46, 6.9, lang + scope);
  const [page, setPage] = useState(0);
  const single = actionId.trim();
  // The events of one action belong together: they are shown at once.
  const size = single ? 100 : rows;

  const load = useCallback(async () => {
    if (!size) return;
    setLoading(true);
    try {
      const res = await api.audit(token, {
        action_id: actionId.trim() || undefined,
        actor_id: actorId.trim() || undefined,
        tool: tool.trim() || undefined,
        decision: decision || undefined,
        scope,
        limit: size,
        offset: page * size,
      });
      setError('');
      setExpanded(undefined);
      setEvents(res.events || []);
      if (meta?.demo_mode) inspected(res.events || []);
      setTotal(res.total || 0);
    } catch (e) {
      // Events of another search or scope would look like the answer.
      setEvents([]);
      setTotal(0);
      setError(explainError(e, t, P.loadErr));
    } finally {
      setLoading(false);
    }
  }, [token, actionId, actorId, tool, decision, scope, size, page, inspected, meta?.demo_mode, t, P]);

  useEffect(() => { setPage(0); }, [actionId, actorId, tool, decision, scope, size]);
  useEffect(() => {
    void load();
  }, [load]);

  // Newest first, one group for each day.
  const days: [string, AuditEvent[]][] = [];
  for (const ev of events) {
    const name = day(ev.occurred_at);
    if (days.at(-1)?.[0] !== name) days.push([name, []]);
    days.at(-1)![1].push(ev);
  }

  const pages = Math.ceil((total || 0) / size);
  const filters = {
    action_id: actionId.trim() || undefined,
    actor_id: actorId.trim() || undefined,
    tool: tool.trim() || undefined,
    decision: decision || undefined,
    scope,
  };

  return (
    <div className="space-y-3">
      <PageHead title={A.title} />

      {error && <Note kind="err">{error}</Note>}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load();
        }}
        className="card flex flex-wrap items-end gap-x-3 gap-y-2 px-4 py-2.5 [&>label]:min-w-[9rem] [&>label]:flex-1"
      >
        {admin && (
          <label className="label">{P.scope}
            <select value={scope || ''} title={scope && P.installationHint} onChange={(e) => { setWide(e.target.value !== ''); setActionId(''); }} className="input font-normal">
              <option value="">{P.tenant}</option>
              <option value="installation">{P.installation}</option>
            </select>
          </label>
        )}
        <label className="label">{ui.filterAction}
          <input value={actionId} onChange={(e) => setActionId(e.target.value)} className="input font-normal" />
        </label>
        <label className="label">{ui.filterPerson}
          <input value={actorId} onChange={(e) => setActorId(e.target.value)} className="input font-normal" />
        </label>
        <label className="label">{ui.filterTool}
          <input value={tool} onChange={(e) => setTool(e.target.value)} className="input font-normal" />
        </label>
        <label className="label">{ui.result}
          <select value={decision} onChange={(e) => setDecision(e.target.value)} className="input font-normal">
            <option value="">{A.allDecisions}</option>
            {['allow', 'deny', 'approve', 'quarantine'].map((d) => <option key={d} value={d}>{state(d)}</option>)}
          </select>
        </label>
        <button type="submit" className="btn-primary"><Search className="h-4 w-4" aria-hidden="true" />{t.common.search}</button>
        {(['csv', 'jsonl'] as const).map((format) => (
          <button key={format} type="button" onClick={() => void api.exportAudit(token, format, filters)} className="btn-quiet">
            <Download className="h-4 w-4" aria-hidden="true" />{format === 'csv' ? A.exportCSV : A.exportJSONL}
          </button>
        ))}
      </form>

      {single && events[0]?.action_id === single && (scope || single.includes(':')
        ? <OtherChain key={single} id={single} scope={scope} />
        : <SingleAction key={single} actionId={single} />)}

      <section ref={card} className="card overflow-hidden">
        {events.length === 0 && <div className="px-4 py-10 text-center text-slate-500"><Art name="tray" className="mx-auto mb-2.5 h-9 w-9" /><p>{loading ? A.searching : A.empty}</p></div>}
        {days.map(([name, list]) => (
          <section key={name}>
            <h2 className="border-b border-border bg-[#fafafa] px-4 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-[0.05em] text-slate-500">{name}</h2>
            {/* The line on the left says that each step follows from the one before it. */}
            <ol className="relative divide-y divide-border before:absolute before:bottom-5 before:left-[1.4375rem] before:top-5 before:w-px before:bg-border">
              {list.map((ev, i) => {
                const open = expanded === ev;
                const amount = ev.demo_summary?.amount_minor;
                return (
                  <li key={`${ev.event_hash}-${i}`} className={`relative ${open ? 'bg-[#fafafa]' : ''}`}>
                    <span className={`absolute left-[1.1875rem] top-[0.85rem] z-[1] h-2.5 w-2.5 rounded-full border bg-white ${open ? 'border-accent-600 bg-accent-600' : 'border-slate-300'}`} aria-hidden="true" />
                    <button type="button" aria-expanded={open} title={ev.event_type} onClick={() => setExpanded(open ? undefined : ev)}
                      className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 py-2 pl-11 pr-4 text-left transition-colors hover:bg-[#fafafa] lg:min-h-[2.4rem] lg:grid-cols-[4.5rem_minmax(0,2.4fr)_minmax(0,1fr)_7.5rem_minmax(0,0.9fr)_1rem] lg:py-1.5">
                      <time dateTime={ev.occurred_at} className="min-w-0 truncate font-mono text-xs tabular-nums text-slate-500">{new Date(ev.occurred_at).toLocaleTimeString(undefined, { hour12: false })}{ev.actor_id && <span className="lg:hidden"> · <PersonOf event={ev} /></span>}</time>
                      <span className="order-1 col-span-2 min-w-0 lg:order-none lg:col-span-1 lg:truncate">
                        <span className="font-semibold text-slate-900">{eventWords[ev.event_type] || people.events[ev.event_type] || ev.event_type}</span>
                        {ev.reason_code && <span className="ml-3 text-slate-600">{reason(ev.reason_code)}</span>}
                      </span>
                      <span className="order-2 flex min-w-0 items-center gap-2 font-medium text-slate-900 lg:order-none">
                        {ev.tool && <ToolTile tool={ev.tool} className="h-6 w-6" />}
                        <span className="min-w-0 truncate" title={ev.action_id}>{ev.tool ? toolWord(ev.tool) : ev.action_id.includes(':') ? ev.action_id.replace(/^(delegation:.{12}).+/, '$1…') : '—'}{amount !== undefined && <span className="font-mono"> {money(amount / 100, 'CNY', lang)}</span>}</span>
                      </span>
                      <span className="order-3 justify-self-end lg:order-none lg:justify-self-start"><StatusBadge value={ev.state || ev.decision} /></span>
                      <span className="hidden min-w-0 truncate font-mono text-xs text-slate-600 lg:block">{ev.actor_id ? <PersonOf event={ev} /> : '—'}</span>
                      <ChevronDown className={`col-start-2 row-start-1 h-4 w-4 justify-self-end text-slate-400 transition-transform lg:col-start-auto lg:row-start-auto ${open ? 'rotate-180' : ''}`} aria-hidden="true" />
                    </button>
                    {open && (
                      <div className="space-y-2.5 pb-3 pl-11 pr-4 pt-1">
                        <dl className="flex flex-wrap gap-x-8 gap-y-1 text-xs">
                          {([
                            [ui.actionId, <CopyHash value={ev.action_id} length={48} />],
                            [A.colTime, <span className="px-1 font-mono">{formatTime(ev.occurred_at)}</span>],
                            [ui.fingerprint, <CopyHash value={ev.event_hash} length={24} />],
                          ] as [string, React.ReactNode][]).map(([label, value]) => (
                            <div key={label} className="flex min-w-0 items-baseline gap-1.5"><dt className="shrink-0 text-slate-500">{label}</dt><dd className="min-w-0 [overflow-wrap:anywhere]">{value}</dd></div>
                          ))}
                        </dl>
                        <Section title={ui.technical}>
                          <pre className="max-h-72 overflow-auto rounded-[5px] border border-border bg-[#f4f4f5] p-3 font-mono text-xs text-slate-800">{JSON.stringify(ev, null, 2)}</pre>
                        </Section>
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          </section>
        ))}
        {events.length > 0 && (
          <div className="flex min-h-[3.25rem] flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2">
          <span className="text-slate-600">{fill(A.count, { n: total ?? '…' })}</span>
          {pages > 1 && <nav aria-label={ui.pages} className="flex items-center gap-2">
            <button type="button" className="btn-quiet" disabled={page === 0 || loading} onClick={() => setPage(page - 1)}>{ui.newer}</button>
            <span className="px-1 tabular-nums text-slate-600">{page + 1} / {pages}</span>
            <button type="button" className="btn-quiet" disabled={page + 1 >= pages || loading} onClick={() => setPage(page + 1)}>{ui.older}</button>
          </nav>}
          </div>
        )}
      </section>
    </div>
  );
}
