import { ArrowLeft, ArrowUpRight, ChevronRight, Lock, Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { useWords } from '../i18n/words';
import { explainError } from '../i18n/explain';
import { Note, StatusBadge, Tabs, formatTime } from '../components/ui';
import { ToolTile } from '../components/art';
import { WatchSeverityBadge } from '../components/WatchBuilder';
import type { ActionInfo, ActionSummary, IntentSummary } from '../types';

function Loaded({ ok }: {ok: boolean}) {
  const { t } = useI18n();
  return <span className="load-status"><i data-ok={ok}/>{ok ? t.console.loaded : t.console.unavailable}</span>;
}

export function Actions() {
  const { tool } = useParams();
  return tool ? <Definition key={tool} name={tool}/> : <Catalog/>;
}

function Catalog() {
  const { t } = useI18n();
  const c = t.console;
  const { tool, ui } = useWords();
  const { token } = useAuth();
  const [items, setItems] = useState<ActionSummary[]>();
  const [q, setQ] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    api.actions(token,ctrl.signal).then(r => {if(!ctrl.signal.aborted) setItems(r.items);}, e => {
      if (!ctrl.signal.aborted) setError(explainError(e,t,c.error));
    });
    return () => ctrl.abort();
  }, [token,t]);
  const rows = items?.filter(a => [a.tool, tool(a.tool), a.target_type].some(x => x.toLowerCase().includes(q.trim().toLowerCase())));
  return <div className="space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-4">
      <h1 className="page-title">{c.actions}</h1>
      <label className="finder"><Search size={15}/><input type="search" aria-label={c.find} placeholder={c.find} value={q} onChange={e => setQ(e.target.value)}/></label>
    </div>
    {error ? <Note kind="err">{error}</Note> : <section className="catalog">
      <div className="catalog-head"><span>{c.actions}</span><span>{ui.toolName}</span><span>{c.rules}</span><span>{ui.status}</span></div>
      {rows?.map(a => <Link key={a.tool} to={'/actions/' + encodeURIComponent(a.tool)}>
        <b><ToolTile tool={a.tool}/>{tool(a.tool)}</b><code>{a.tool}</code><span>{a.rule_count}</span><Loaded ok={a.loaded}/><ChevronRight size={15}/>
      </Link>)}
      {!rows?.length && <p className="empty">{rows ? c.noData : '…'}</p>}
    </section>}
  </div>;
}

function History({name}: {name: string}) {
  const {token} = useAuth();
  const { t } = useI18n();
  const c = t.console;
  const [rows,setRows] = useState<IntentSummary[]>();
  const [error,setError] = useState('');
  const {amount} = useWords();
  const link = '/inbox?view=all&tool_name=' + encodeURIComponent(name);
  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    api.queue(token,'all','',name,0,ctrl.signal).then(r => {if(!ctrl.signal.aborted) setRows(r.items);},e => {
      if (!ctrl.signal.aborted) setError(explainError(e,t,c.error));
    });
    return () => ctrl.abort();
  }, [name,token,t]);
  return <><Link className="btn-link" to={link}>{c.all} ↗</Link>
    {error && <Note kind="err">{error}</Note>}
    {rows?.map(it => <Link className="definition-row" key={it.action_id} to={link+'&action_id='+encodeURIComponent(it.action_id)}>
      <span>{formatTime(it.created_at)}</span><b>{it.action?.target.id ?? it.action_id}</b>
      <span>{it.actor_id} · {amount(it.action?.arguments)}</span><StatusBadge value={it.state}/><ChevronRight size={15}/>
    </Link>)}
    {rows?.length === 0 && <p className="empty">{c.noData}</p>}
  </>;
}

function Definition({ name }: { name: string }) {
  const { token } = useAuth();
  const { t } = useI18n();
  const { ui, tool, route, reason, targetType } = useWords();
  const c = t.console;
  const tabs = ['summary','params','facts','rules','settings','history'] as const;
  const [tab,setTab] = useState<typeof tabs[number]>('summary');
  const [data,setData] = useState<ActionInfo>();
  const [error,setError] = useState('');
  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    api.action(token,name,ctrl.signal).then(r => {if(!ctrl.signal.aborted) setData(r);},e => {
      if (!ctrl.signal.aborted) setError(explainError(e,t,c.error));
    });
    return () => ctrl.abort();
  }, [name,token,t]);
  if (error) return <Note kind="err">{error}</Note>;
  if (!data) return <p>…</p>;
  const policy = '/policies?tool='+encodeURIComponent(name);
  const watchPolicy = '/policies?tool='+encodeURIComponent(name)+'&track=watches';
  const watchCount = data.watch_count ?? data.public_watches?.length ?? 0;
  return <div className="space-y-5">
    <Link to="/actions" className="btn-link"><ArrowLeft size={14}/> {c.actions}</Link>
    <div className="flex flex-wrap items-center gap-3"><ToolTile tool={name}/><h1 className="page-title">{tool(name)}</h1><code>{name}</code><Loaded ok={data.loaded}/></div>
    <Tabs value={tab} onChange={setTab} label={c.actions} items={tabs.map(key => ({key,label:c[key]}))}/>
    <div className="definition">
      {tab==='summary' && <>
        {data.description && <p className="mb-4">{data.description}</p>}
        <div className="definition-row"><b>{ui.toolName}</b><code>{name} · v{data.tool_version}</code></div>
        <div className="definition-row"><b>{targetType(data.target_type)}</b><code>{data.target_type}</code></div>
        <Link className="definition-row" to={policy}><b>{c.rules} ({data.rule_count})</b><code>{data.policy_version || c.unavailable}</code><ArrowUpRight size={15}/></Link>
        <Link className="definition-row" to={watchPolicy}><b>{t.watches.watchTrack} ({watchCount})</b><code>{data.watch_version || '—'}</code><ArrowUpRight size={15}/></Link>
      </>}
      {tab==='params' && Object.entries(data.arguments.properties || {}).map(([k,v]) => <div className="definition-row" key={k}>
        <code>{k}</code><span>{v.type}</span><span>{data.arguments.required?.includes(k) ? c.required : c.optional}</span>
        <code>{Object.entries(v).filter(([a])=>a!=='type').map(([a,b])=>a+' = '+b).join(' · ')}</code>
      </div>)}
      {tab==='facts' && (data.facts.length ? data.facts.map(f => <div className="definition-row" key={f}><code>{f}</code></div>) : c.noData)}
      {tab==='rules' && <>
        <Link className="btn-link" to={policy}>{c.policies} ↗</Link>
        {data.rules.map(r => <div className="definition-row" key={r.id}><code>{r.id}</code><span>{reason(r.reason_code)}</span><StatusBadge value={r.decision}/></div>)}
        {!!data.public_watches?.length && <>
          <Link className="btn-link mt-4 inline-block" to={watchPolicy}>{t.watches.watchTrack} ↗</Link>
          {data.public_watches.map(w => (
            <div className="definition-row" key={w.id}>
              <code>{w.id}</code>
              <span>
                {w.name}
                {w.mandatory && <span className="ml-2 inline-flex items-center gap-1 font-mono text-xs text-slate-500"><Lock size={11}/>{t.watches.mandatoryBadge}</span>}
              </span>
              <WatchSeverityBadge severity={w.severity}/>
            </div>
          ))}
        </>}
      </>}
      {tab==='settings' && <>
        <div className="definition-row"><b>{c.distinct}</b>{data.distinct_approvers ? c.yes : c.no}</div>
        {data.approval_ttl && <div className="definition-row"><b>{c.ttl}</b>{data.approval_ttl}</div>}
        {data.rules.filter(r => r.approval_route).map(r => <div className="definition-row" key={r.id}>
          <code>{r.id}</code><b>{route(r.approval_route!)}</b>
          {(r.disallow_self_approval || data.allow_self_approval===false) && <span>{t.inbox.noSelfApproval}</span>}
        </div>)}
      </>}
      {tab==='history' && <History name={name}/>}
    </div>
  </div>;
}
