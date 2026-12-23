import { ChevronDown, ChevronRight, Download, Search } from 'lucide-react';
import { Fragment, useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { CopyHash, formatTime, Note, PageHead, StatusBadge } from '../components/ui';
import { ActionHistory, LiveState, PersonOf, ReconcileNote, ResolutionNote, RunningNote, Timeline } from '../components/ActionRecord';
import { ActionChecks } from '../components/Checks';
import { movesByItself, nextRefresh } from '../execution';
import { explainError, explainFailure } from '../i18n/explain';
import type { AuditEvent, IntentDetailResponse, TimelineResponse } from '../types';
import { usePolling } from '../usePolling';

// Shown when the search is for exactly one action.
function SingleAction({ actionId }: { actionId: string }) {
  const { token } = useAuth();
  const { t } = useI18n();
  const { tool, reason } = useWords();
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
    <section className="card space-y-4 p-6 text-slate-700">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold text-slate-900">{tool(intent.tool_name)}</h2>
        <LiveState state={intent.state} />
        {intent.failure_reason && <span title={intent.failure_reason}>{reason(intent.failure_reason)}</span>}
      </div>
      {failure && <p>{failure}</p>}
      <ResolutionNote detail={detail} />
      <RunningNote detail={detail} status={status} onRefresh={resume} />
      <ReconcileNote detail={detail} status={status} onRefresh={resume} />
      <ActionChecks detail={detail} />
      <ActionHistory detail={detail} />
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
  const { t } = useI18n();
  const { ui, state, tool: toolWord, reason } = useWords();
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
  const [total, setTotal] = useState(0);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.audit(token, {
        action_id: actionId.trim() || undefined,
        actor_id: actorId.trim() || undefined,
        tool: tool.trim() || undefined,
        decision: decision || undefined,
        scope,
        limit: 100,
      });
      setError('');
      setExpanded(null);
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
  }, [token, actionId, actorId, tool, decision, scope, inspected, meta?.demo_mode, t, P]);

  useEffect(() => {
    void load();
  }, [load]);

  const single = actionId.trim();
  const filters = {
    action_id: actionId.trim() || undefined,
    actor_id: actorId.trim() || undefined,
    tool: tool.trim() || undefined,
    decision: decision || undefined,
    scope,
  };

  return (
    <div className="space-y-5">
      <PageHead title={A.title} hint={`${A.subtitlePrefix}${total}${A.subtitleSuffix}`}>
        {(['csv', 'jsonl'] as const).map((format) => (
          <button key={format} type="button" onClick={() => void api.exportAudit(token, format, filters)} className="btn-quiet">
            <Download className="h-4 w-4" aria-hidden="true" />{format === 'csv' ? A.exportCSV : A.exportJSONL}
          </button>
        ))}
      </PageHead>

      {admin && (
        <div>
          <label className="label" htmlFor="audit-scope">{P.scope}</label>
          <select id="audit-scope" value={scope || ''} onChange={(e) => { setWide(e.target.value !== ''); setActionId(''); }} className="input sm:max-w-xs">
            <option value="">{P.tenant}</option>
            <option value="installation">{P.installation}</option>
          </select>
          {scope && <p className="mt-1 text-slate-500">{P.installationHint}</p>}
        </div>
      )}
      {error && <Note kind="err">{error}</Note>}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load();
        }}
        className="card grid items-end gap-4 p-5 sm:grid-cols-2 lg:grid-cols-[repeat(4,minmax(0,1fr))_auto]"
      >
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
      </form>

      {single && events[0]?.action_id === single && (scope || single.includes(':')
        ? <OtherChain key={single} id={single} scope={scope} />
        : <SingleAction key={single} actionId={single} />)}

      <section className="card overflow-hidden">
        {events.length === 0 ? <p className="px-5 py-14 text-center text-slate-500">{loading ? A.searching : A.empty}</p> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[60rem] text-left">
              <thead className="table-head">
                <tr>
                  <th className="w-10 px-4 py-3" />
                  {[A.colTime, ui.event, ui.what, ui.result, ui.filterPerson, ui.fingerprint].map((name) => <th key={name} className="px-4 py-3 font-medium">{name}</th>)}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {events.map((ev, idx) => {
                  const open = expanded === idx;
                  return (
                    <Fragment key={`${ev.event_hash || idx}-${idx}`}>
                      <tr onClick={() => setExpanded(open ? null : idx)} className={`cursor-pointer ${open ? 'bg-slate-50' : 'hover:bg-slate-50'}`}>
                        <td className="px-4 py-3.5">
                          <button type="button" aria-expanded={open} aria-label={ui.technical} className="block text-slate-400">
                            {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                          </button>
                        </td>
                        <td className="whitespace-nowrap px-4 py-3.5 text-slate-600">{formatTime(ev.occurred_at)}</td>
                        <td className="px-4 py-3.5" title={ev.event_type}>
                          <span className="font-medium text-slate-900">{eventWords[ev.event_type] || people.events[ev.event_type] || ev.event_type}</span>
                          {ev.reason_code && <span className="block text-slate-600" title={ev.reason_code}>{reason(ev.reason_code)}</span>}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3.5 text-slate-800" title={ev.action_id}>{ev.tool ? toolWord(ev.tool) : ev.action_id.includes(':') ? ev.action_id.replace(/^(delegation:.{12}).+/, '$1…') : '—'}</td>
                        <td className="px-4 py-3.5"><StatusBadge value={ev.state || ev.decision} /></td>
                        <td className="px-4 py-3.5 text-slate-700">{ev.actor_id ? <PersonOf event={ev} /> : '—'}</td>
                        <td className="px-4 py-3.5"><CopyHash value={ev.event_hash} length={8} /></td>
                      </tr>
                      {open && (
                        <tr className="bg-slate-50">
                          <td colSpan={7} className="px-5 pb-5">
                            <pre className="overflow-x-auto rounded-lg border border-border bg-white p-4 font-mono text-xs text-slate-700">{JSON.stringify(ev, null, 2)}</pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
