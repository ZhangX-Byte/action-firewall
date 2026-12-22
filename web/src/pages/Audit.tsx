import { ChevronDown, ChevronRight, Download, Search } from 'lucide-react';
import { Fragment, useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useDemo } from '../DemoContext';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { CopyHash, formatTime, StatusBadge } from '../components/ui';
import type { AuditEvent } from '../types';

export function Audit() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const A = t.audit;
  const { inspected } = useDemo();
  const [searchParams] = useSearchParams();
  const [actionId, setActionId] = useState(searchParams.get('action_id') || '');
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
        limit: 100,
      });
      setEvents(res.events || []);
      if (meta?.demo_mode) inspected(res.events || []);
      setTotal(res.total || 0);
    } finally {
      setLoading(false);
    }
  }, [token, actionId, actorId, tool, decision, inspected, meta?.demo_mode]);

  useEffect(() => {
    void load();
  }, [load]);

  const filters = {
    action_id: actionId.trim() || undefined,
    actor_id: actorId.trim() || undefined,
    tool: tool.trim() || undefined,
    decision: decision || undefined,
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">{A.title}</h1>
          <p className="text-xs text-slate-500">{A.subtitlePrefix}{total}{A.subtitleSuffix}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void api.exportAudit(token, 'jsonl', filters)}
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{A.exportJSONL}</span>
          </button>
          <button
            type="button"
            onClick={() => void api.exportAudit(token, 'csv', filters)}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{A.exportCSV}</span>
          </button>
        </div>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load();
        }}
        className="grid grid-cols-1 gap-2 rounded-lg border border-border bg-white p-3 shadow-sm sm:grid-cols-5"
      >
        <input
          value={actionId}
          onChange={(e) => setActionId(e.target.value)}
          placeholder="action_id"
          className="rounded-md border border-border px-2.5 py-1.5 font-mono text-xs focus:border-slate-400 focus:outline-none"
        />
        <input
          value={actorId}
          onChange={(e) => setActorId(e.target.value)}
          placeholder="actor_id"
          className="rounded-md border border-border px-2.5 py-1.5 font-mono text-xs focus:border-slate-400 focus:outline-none"
        />
        <input
          value={tool}
          onChange={(e) => setTool(e.target.value)}
          placeholder="tool_name"
          className="rounded-md border border-border px-2.5 py-1.5 font-mono text-xs focus:border-slate-400 focus:outline-none"
        />
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-md border border-border bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-slate-400 focus:outline-none"
        >
          <option value="">{A.allDecisions}</option>
          <option value="allow">ALLOW</option>
          <option value="deny">DENY</option>
          <option value="approve">APPROVE</option>
          <option value="quarantine">QUARANTINE</option>
        </select>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-md border border-border bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100"
        >
          <Search className="h-3.5 w-3.5" />
          <span>{t.common.search}</span>
        </button>
      </form>

      <section className="rounded-lg border border-border bg-white shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-slate-50/70 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              <tr>
                <th className="w-8 px-3 py-2.5" />
                <th className="px-3 py-2.5">{A.colTime}</th>
                <th className="px-3 py-2.5">{A.colEvent}</th>
                <th className="px-3 py-2.5">{A.colAction}</th>
                <th className="px-3 py-2.5">{A.colDecision}</th>
                <th className="px-3 py-2.5">{A.colState}</th>
                <th className="px-3 py-2.5">{A.colEventHash}</th>
                <th className="px-3 py-2.5">{A.colToken}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-500">
                    {loading ? A.searching : A.empty}
                  </td>
                </tr>
              ) : (
                events.map((ev, idx) => {
                  const open = expanded === idx;
                  return (
                    <Fragment key={`${ev.event_hash || idx}-${idx}`}>
                      <tr
                        onClick={() => setExpanded(open ? null : idx)}
                        className="cursor-pointer hover:bg-slate-50"
                      >
                        <td className="px-3 py-2.5 text-slate-400">
                          {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-500 whitespace-nowrap">{formatTime(ev.occurred_at)}</td>
                        <td className="px-3 py-2.5 font-mono text-slate-800">{ev.event_type}</td>
                        <td className="px-3 py-2.5">
                          <div className="font-mono text-slate-700">{ev.tool || '—'}</div>
                          <div className="font-mono text-[10px] text-slate-400">{ev.action_id.slice(0, 14)}…</div>
                        </td>
                        <td className="px-3 py-2.5"><StatusBadge value={ev.decision} /></td>
                        <td className="px-3 py-2.5"><StatusBadge value={ev.state} /></td>
                        <td className="px-3 py-2.5"><CopyHash value={ev.event_hash} /></td>
                        <td className="px-3 py-2.5">
                          {ev.token_id ? (
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                              {ev.token_id}
                            </span>
                          ) : ev.token_hash ? (
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                              sha256:{ev.token_hash.slice(0, 8)}
                            </span>
                          ) : (
                            <span className="text-slate-300">—</span>
                          )}
                        </td>
                      </tr>
                      {open && (
                        <tr className="bg-slate-50/70">
                          <td colSpan={8} className="px-4 py-3">
                            <pre className="overflow-x-auto rounded-md border border-border bg-white p-3 font-mono text-[11px] leading-relaxed text-slate-700">
                              {JSON.stringify(ev, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
