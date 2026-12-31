import { ArrowLeft, ArrowUpRight, CheckCircle2, ChevronRight, Database, FileCode2, FileText, Layers, Lock, Search, Server, ShieldCheck } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { useMemberLabels } from '../components/MemberApprovals';
import { useCatalog } from '../i18n/catalog';
import { NewAction, useCatalogError } from '../components/GateForm';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { ToolTile } from '../components/art';
import { CopyHash, Note, StatusBadge, Tabs, formatTime } from '../components/ui';
import { WatchSeverityBadge } from '../components/WatchBuilder';
import { fill, useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useGovernance } from '../i18n/governance';
import { useWords } from '../i18n/words';
import type { ActionInfo, ActionSummary, IntegrationStatus, IntentSummary, Scenario } from '../types';
import { scenarioTitlesForTool } from './Scenarios';
import { TeamHandoff } from '../components/TeamHandoff';
import { useWorkspaceText } from '../i18n/workspace';

function Loaded({ ok }: { ok: boolean }) {
  const { t } = useI18n();
  return (
    <span className="load-status whitespace-nowrap">
      <i data-ok={ok} />
      {ok ? t.console.loaded : t.console.unavailable}
    </span>
  );
}

function OriginBadge({ origin, policySource }: { origin?: ActionSummary['origin']; policySource?: 'console' | 'file' }) {
  const cat = useCatalog();
  const G = useGovernance().actions;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700">
        {origin === 'bundle' ? <FileCode2 size={11} aria-hidden="true" /> : <FileText size={11} aria-hidden="true" />}
        {origin === 'bundle' ? G.sourceBundle : origin === 'local_gate' ? cat('gate') : G.sourceFile}
      </span>
      {policySource === 'console' && (
        <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border border-emerald-200 bg-emerald-50/70 px-2 py-0.5 font-mono text-[11px] font-medium text-emerald-800">
          {G.sourceRelease}
        </span>
      )}
    </span>
  );
}

function IntegrationChip({ label, status }: { label: string; status?: IntegrationStatus }) {
  const G = useGovernance().actions;
  const ok = !!status?.configured;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 text-xs text-slate-700">
      <span
        className="h-1.5 w-1.5 shrink-0 rounded-full"
        style={{ background: ok ? '#16a34a' : '#a1a1aa' }}
        aria-hidden="true"
      />
      <span className="font-medium text-slate-800">{label}</span>
      <span className="font-mono text-[11px] text-slate-500">
        {ok ? (status?.protocol || G.configured) : G.notConfigured}
      </span>
    </span>
  );
}

export function Actions() {
  const { tool } = useParams();
  return tool ? <Definition key={tool} name={tool} /> : <Catalog />;
}

function Catalog() {
  const cat = useCatalog();
  const navigate = useNavigate();
  const { t } = useI18n();
  const c = t.console;
  const gov = useGovernance();
  const G = gov.actions;
  const SX = gov.scenarioUx;
  const { tool, route } = useWords();
  const { plan } = useMemberLabels();
  const { token, meta } = useAuth();
  const [items, setItems] = useState<ActionSummary[]>();
  const [scenarios, setScenarios] = useState<Scenario[] | null>();
  const [q, setQ] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    Promise.all([
      api.actions(token, ctrl.signal),
      api.scenarios(token, ctrl.signal).catch(() => null),
    ]).then(
      ([r, sc]) => {
        if (ctrl.signal.aborted) return;
        setItems(r.items);
        setScenarios(sc?.items ?? null);
      },
      (e) => {
        if (!ctrl.signal.aborted) setError(explainError(e, t, c.error));
      },
    );
    return () => ctrl.abort();
  }, [token, t, c.error]);

  const scenariosByTool = useMemo(() => {
    const map = new Map<string, string[]>();
    if (!items || !scenarios) return map;
    for (const a of items) {
      map.set(a.tool, scenarioTitlesForTool(a.tool, scenarios, !!meta?.demo_mode, cat));
    }
    return map;
  }, [items, scenarios, meta?.demo_mode, cat]);

  const query = q.trim().toLowerCase();
  const rows = items?.filter((a) =>
    [
      a.tool,
      tool(a.tool),
      a.target_type,
      a.description || '',
      ...(a.approval_routes || []),
      ...(scenariosByTool.get(a.tool) || []),
    ].some((x) => x.toLowerCase().includes(query)),
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <Link to="/scenarios" className="btn-link">
            <Layers size={14} className="mr-1" aria-hidden="true" />
            {scenarios && scenarios.length === 0 ? SX.groupByScenarioLink : cat('scenarios')}
          </Link>
          <h1 className="page-title">{c.actions}</h1>
          <p className="text-sm text-slate-600">{cat('catalog')}</p>
        </div>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <label className="finder min-w-0 flex-1 sm:w-72 sm:flex-auto">
            <Search size={15} />
            <input
              type="search"
              aria-label={c.find}
              placeholder={c.find}
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
          {(meta?.approver.policy_admin || (meta?.demo_mode && meta.approver.can_manage)) && (
            <NewAction
              scenarios={scenarios}
              disabled={scenarios === undefined}
              onCreated={(id, _, failed) => navigate('/actions/' + encodeURIComponent(id), {
                state: failed ? { attachFailedFor: id } : null,
              })}
            />
          )}
        </div>
      </div>

      {scenarios === null && <Note kind="warn">{cat('scenarioUnavailable')}</Note>}
      {error ? (
        <Note kind="err">{error}</Note>
      ) : (
        <section className="record-list" aria-label={c.actions}>
          {!rows ? (
            <p className="empty">…</p>
          ) : rows.length === 0 ? (
            <p className="empty">{c.noData}</p>
          ) : (
            <table className="action-table w-full text-left" aria-label={c.actions}>
              <thead className="table-head">
                <tr>
                  <th>{G.colAction}</th>
                  <th>{SX.colSourceAndScenario}</th>
                  <th>{G.colRules}</th>
                  <th>{G.colApprovals}</th>
                  <th>{G.colIntegrations}</th>
                  <th>{G.colStatus}</th>
                  <th className="w-10" aria-label={c.summary} />
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => {
                  const routes = [...(a.approval_routes || []).map(route), ...(a.approval_steps || []).map(plan)];
                  const detailHref = '/actions/' + encodeURIComponent(a.tool);
                  const name = a.origin === 'local_gate' && a.description ? a.description : tool(a.tool);
                  const toolScenarios = scenariosByTool.get(a.tool) || [];
                  return (
                    <tr key={a.tool} className="hover:bg-[#fafafa]">
                      <td className="action-name">
                        <Link to={detailHref} className="group flex items-start gap-2.5">
                          <ToolTile tool={a.tool} className="mt-0.5 h-8 w-8" />
                          <div className="min-w-0">
                            <span className="block font-semibold text-slate-900 group-hover:underline">
                              {name}
                            </span>
                            <span className="mt-0.5 block font-mono text-xs text-slate-500">
                              {a.tool}@v{a.tool_version}
                              <span className="action-target"> · {a.target_type}</span>
                            </span>
                            {a.description && a.description !== name && (
                              <span className="action-description mt-0.5 block text-xs text-slate-600">
                                {a.description}
                              </span>
                            )}
                          </div>
                        </Link>
                      </td>
                      <td className="action-origin">
                        <span className="compact-label">{SX.colSourceAndScenario}</span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <OriginBadge origin={a.origin} policySource={a.policy_source} />
                          {scenarios === null ? (
                            <span className="text-xs text-slate-500">{cat('scenarioUnavailable')}</span>
                          ) : toolScenarios.length > 0 ? (
                            toolScenarios.map((scTitle) => (
                              <span
                                key={scTitle}
                                className="inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700"
                              >
                                <Layers size={11} className="text-slate-400" aria-hidden="true" />
                                {scTitle}
                              </span>
                            ))
                          ) : (
                            <span className="inline-flex items-center whitespace-nowrap rounded-[4px] border border-dashed border-slate-300 bg-white px-2 py-0.5 text-[11px] text-slate-500">
                              {SX.standaloneBadge}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="action-rules">
                        <div className="space-y-1 text-xs">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-medium text-slate-800">
                            <span>{fill(G.ruleCountLabel, { n: a.rule_count })}</span>
                            <span>{fill(G.watchCountLabel, { n: a.watch_count ?? 0 })}</span>
                          </div>
                          {a.policy_version && (
                            <code className="block font-mono text-[11px] text-slate-500" title={a.policy_version}>
                              {a.policy_version.slice(0, 14)}
                            </code>
                          )}
                        </div>
                      </td>
                      <td className="action-routes">
                        <span className="compact-label">{G.colApprovals}</span>
                        {routes.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {routes.map((r) => (
                              <span
                                key={r}
                                title={r}
                                className="inline-flex rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-xs font-medium text-slate-700"
                              >
                                {r}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">{G.noApprovalRoutes}</span>
                        )}
                      </td>
                      <td className="action-integrations">
                        <div className="flex flex-wrap gap-1.5">
                          <IntegrationChip label={G.executorLabel} status={a.executor_status} />
                          <IntegrationChip label={G.factsLabel} status={a.facts_status} />
                        </div>
                      </td>
                      <td className="action-status">
                        <Loaded ok={a.loaded} />
                      </td>
                      <td className="action-open text-right">
                        <Link
                          to={detailHref}
                          aria-label={name}
                          className="inline-flex h-7 w-7 items-center justify-center rounded-[5px] text-slate-500 hover:bg-slate-100 hover:text-slate-900"
                        >
                          <ChevronRight size={15} />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}

function History({ name }: { name: string }) {
  const { token } = useAuth();
  const { t } = useI18n();
  const c = t.console;
  const G = useGovernance().actions;
  const [rows, setRows] = useState<IntentSummary[]>();
  const [error, setError] = useState('');
  const { amount } = useWords();
  const link = '/records?tool_name=' + encodeURIComponent(name);

  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    api.queue(token, 'all', '', name, 0, ctrl.signal).then(
      (r) => {
        if (!ctrl.signal.aborted) setRows(r.items);
      },
      (e) => {
        if (!ctrl.signal.aborted) setError(explainError(e, t, c.error));
      },
    );
    return () => ctrl.abort();
  }, [name, token, t, c.error]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="card-title">{G.recentExecutionsTitle}</h2>
        <div className="flex flex-wrap items-center gap-3">
          <Link className="btn-link" to={link}>
            {G.viewAllExecutions} ↗
          </Link>
          <Link className="btn-link" to={'/audit?tool=' + encodeURIComponent(name)}>
            {G.openAudit} ↗
          </Link>
        </div>
      </div>
      {error && <Note kind="err">{error}</Note>}
      {!rows ? (
        <p className="empty">…</p>
      ) : rows.length === 0 ? (
        <p className="empty">{G.noExecutionsYet}</p>
      ) : (
        <div className="divide-y divide-border rounded-[6px] border border-border">
          {rows.slice(0, 12).map((it) => (
            <Link
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm hover:bg-[#fafafa]"
              key={it.action_id}
              to={link + '&action_id=' + encodeURIComponent(it.action_id)}
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <strong className="font-mono text-xs font-semibold text-slate-900">
                    {it.action?.target.id ?? it.action_id}
                  </strong>
                  <span className="text-xs text-slate-500">{it.actor_id}</span>
                  {amount(it.action?.arguments) && (
                    <span className="font-mono text-xs text-slate-700">{amount(it.action?.arguments)}</span>
                  )}
                </div>
                <span className="block font-mono text-[11px] text-slate-500">{formatTime(it.created_at)}</span>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge value={it.state} />
                <ChevronRight size={15} className="text-slate-400" />
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

function Definition({ name }: { name: string }) {
  const w = useWorkspaceText();
  const { state } = useLocation();
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const gov = useGovernance();
  const G = gov.actions;
  const SX = gov.scenarioUx;
  const { ui, tool, route, reason, targetType } = useWords();
  const { plan } = useMemberLabels();
  const c = t.console;
  const tabs = ['summary', 'params', 'facts', 'rules', 'settings', 'history'] as const;
  const [tab, setTab] = useState<(typeof tabs)[number]>('summary');
  const cat = useCatalog();
  const [data, setData] = useState<ActionInfo>();
  const [scenarios, setScenarios] = useState<Scenario[] | null>(null);
  const [label,setLabel] = useState<string>();
  const [saving,setSaving] = useState(false);
  const [saveError,setSaveError] = useState('');
  const explain = useCatalogError();
  const [error, setError] = useState('');

  useEffect(() => {
    const ctrl = new AbortController();
    setError('');
    Promise.all([
      api.action(token, name, ctrl.signal),
      api.scenarios(token, ctrl.signal).catch(() => null),
    ]).then(
      ([r, sc]) => {
        if (ctrl.signal.aborted) return;
        setData(r);
        setScenarios(sc?.items ?? null);
      },
      (e) => {
        if (!ctrl.signal.aborted) setError(explainError(e, t, c.error));
      },
    );
    return () => ctrl.abort();
  }, [name, token, t, c.error]);

  const toolScenarios = useMemo(
    () => scenarioTitlesForTool(name, scenarios ?? [], !!meta?.demo_mode, cat),
    [name, scenarios, meta?.demo_mode, cat],
  );

  if (error) return <Note kind="err">{error}</Note>;
  if (!data) return <p className="empty">…</p>;

  const policyHref = '/policies?tool=' + encodeURIComponent(name);
  const watchHref = '/policies?tool=' + encodeURIComponent(name) + '&track=watches';
  const auditHref = '/audit?tool=' + encodeURIComponent(name);
  const queueHref = '/records?tool_name=' + encodeURIComponent(name);
  const watchCount = data.watch_count ?? data.public_watches?.length ?? 0;
  const properties = Object.entries(data.arguments.properties || {});
  const routes = [...(data.approval_routes || []).map(route), ...(data.approval_steps || []).map(plan)];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Link to="/actions" className="btn-link"><ArrowLeft size={14} className="mr-1"/>{cat('allActions')}</Link>
        <ChevronRight size={13} className="text-slate-400"/>
        <Link to="/scenarios" className="btn-link">
          {scenarios?.length === 0 ? SX.groupByScenarioLink : cat('scenarios')}
        </Link>
      </div>

      {state?.attachFailedFor === name && toolScenarios.length === 0 && (
        <Note kind="err">
          {cat('attachFailed')} <Link className="btn-link" to="/scenarios">{cat('scenarios')} →</Link>
        </Note>
      )}
      {scenarios === null && <Note kind="warn">{cat('scenarioUnavailable')}</Note>}

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <ToolTile tool={name} className="mt-0.5 h-10 w-10" />
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="page-title">{data.origin === 'local_gate' ? data.description : tool(name)}</h1>
              <code className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                {name}@v{data.tool_version}
              </code>
              <Loaded ok={data.loaded} />
              <OriginBadge origin={data.origin} policySource={data.policy_source} />
            </div>
            {data.origin !== 'local_gate' && data.description && <p className="text-sm text-slate-600">{data.description}</p>}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link to={policyHref} className="btn-primary">
            {G.openPolicies}
            <ArrowUpRight size={14} aria-hidden="true" />
          </Link>
          <Link to={watchHref} className="btn-quiet">
            {G.openWatches}
          </Link>
          <Link to={auditHref} className="btn-quiet">
            {G.openAudit}
          </Link>
          <Link to={queueHref} className="btn-quiet">
            {G.openQueue}
          </Link>
        </div>
      </div>

      {data.can_edit && data.revision && (label === undefined ?
        <button className="btn-quiet" onClick={()=>{setSaveError('');setLabel(data.description || '');}}>{cat('rename')}</button> :
        <form className="flex flex-wrap items-end gap-2" onSubmit={async e=>{
          e.preventDefault();
          if (!data.revision || saving) return;
          setSaving(true);setSaveError('');
          try {
            setData(await api.renameGate(token,name,label,data.revision));
            setLabel(undefined);
          } catch (err) {setSaveError(explain(err));} finally {setSaving(false);}
        }}>
          <label>{cat('name')}<input autoFocus required className="input" maxLength={52} value={label} onChange={e=>setLabel(e.target.value)}/></label>
          <button className="btn-primary" disabled={saving || !label.trim()}>{cat('saveName')}</button>
          <button className="btn-quiet" type="button" disabled={saving} onClick={()=>setLabel(undefined)}>{cat('cancel')}</button>
          {saveError && <Note kind="err">{saveError}</Note>}
        </form>)}
      {data.connection ? <section className="card space-y-2 p-4 text-sm [overflow-wrap:anywhere]">
        <h2 className="card-title">{w('evidence')}</h2>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <span>{w(data.connection.mode)}</span>
          <span>{w('received')} · {data.connection.last_received_at ? formatTime(data.connection.last_received_at) : w('noEvents')}</span>
          {data.connection.last_state && <StatusBadge value={data.connection.last_state}/>}
          <span>{w('query')} · {data.connection.supports_query ? c.yes : c.no}</span>
        </div>
        {!meta?.demo_mode && <p className="text-xs text-slate-600">{w('direct')}</p>}
      </section> : <Note kind="info">{data.origin === 'local_gate' ? cat('gateHelp') : cat('bundle')}</Note>}
      {!meta?.demo_mode && <TeamHandoff action={data}/>}

      <Tabs value={tab} onChange={setTab} label={c.actions} items={tabs.map((key) => ({ key, label: c[key] }))} />

      <div className="space-y-4">
        {tab === 'summary' && (
          <div className="grid gap-4 lg:grid-cols-2">
            <section className="card space-y-3 p-4">
              <h2 className="card-title flex items-center gap-2">
                <FileCode2 size={16} className="text-slate-500" aria-hidden="true" />
                {G.overviewCardTitle}
              </h2>
              <dl className="divide-y divide-border text-sm">
                <div className="flex flex-wrap items-baseline justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{ui.toolName}</dt>
                  <dd className="font-mono text-xs text-slate-900">{name} · v{data.tool_version}</dd>
                </div>
                <div className="flex flex-wrap items-baseline justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{targetType(data.target_type)}</dt>
                  <dd className="font-mono text-xs text-slate-900">{data.target_type}</dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{SX.colSourceAndScenario}</dt>
                  <dd className="flex flex-wrap items-center justify-end gap-1.5">
                    <OriginBadge origin={data.origin} policySource={data.policy_source} />
                    {scenarios === null ? (
                      <span className="text-xs text-slate-500">{cat('scenarioUnavailable')}</span>
                    ) : toolScenarios.length > 0 ? (
                      toolScenarios.map((scTitle) => (
                        <Link
                          key={scTitle}
                          to="/scenarios"
                          className="inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:border-slate-400 hover:text-slate-900"
                        >
                          <Layers size={11} className="text-slate-400" aria-hidden="true" />
                          {scTitle}
                        </Link>
                      ))
                    ) : (
                      <Link
                        to="/scenarios"
                        className="inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border border-dashed border-slate-300 bg-white px-2 py-0.5 text-[11px] text-slate-600 hover:border-slate-400 hover:text-slate-900"
                        title={SX.groupByScenarioLink}
                      >
                        <Layers size={11} className="text-slate-400" aria-hidden="true" />
                        {SX.standaloneBadge}
                      </Link>
                    )}
                  </dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{G.policyVersionLabel}</dt>
                  <dd className="flex items-center gap-2">
                    {data.policy_version ? <CopyHash value={data.policy_version} length={16} /> : <span className="text-xs text-slate-500">{c.unavailable}</span>}
                    <Link to={policyHref} className="btn-link text-xs">
                      {fill(G.ruleCountLabel, { n: data.rule_count })} ↗
                    </Link>
                  </dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{t.watches.watchTrack}</dt>
                  <dd className="flex items-center gap-2">
                    {data.watch_version ? <CopyHash value={data.watch_version} length={16} /> : <span className="font-mono text-xs text-slate-400">—</span>}
                    <Link to={watchHref} className="btn-link text-xs">
                      {fill(G.watchCountLabel, { n: watchCount })} ↗
                    </Link>
                  </dd>
                </div>
                {(data.has_limits || data.has_inspector) && (
                  <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                    <dt className="text-slate-500">{c.checks}</dt>
                    <dd className="flex flex-wrap gap-1.5">
                      {data.has_limits && (
                        <span className="rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-xs font-medium text-slate-700">
                          {G.limitsBadge}
                        </span>
                      )}
                      {data.has_inspector && (
                        <span className="rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-xs font-medium text-slate-700">
                          {G.sqlInspectBadge}
                        </span>
                      )}
                    </dd>
                  </div>
                )}
              </dl>
            </section>

            <section className="card space-y-3 p-4">
              <h2 className="card-title flex items-center gap-2">
                <Server size={16} className="text-slate-500" aria-hidden="true" />
                {G.governanceCardTitle}
              </h2>
              <dl className="divide-y divide-border text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{G.executorLabel}</dt>
                  <dd className="flex flex-wrap items-center gap-1.5">
                    <IntegrationChip label={G.executorLabel} status={data.executor_status} />
                    {data.executor_status?.supports_query && (
                      <span className="rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 font-mono text-[11px] text-slate-600">
                        {G.supportsQuery}
                      </span>
                    )}
                  </dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{G.factsLabel}</dt>
                  <dd><IntegrationChip label={G.factsLabel} status={data.facts_status} /></dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{G.colApprovals}</dt>
                  <dd className="flex flex-wrap gap-1.5">
                    {routes.length > 0 ? routes.map((r) => (
                      <span key={r} title={r} className="rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 text-xs font-medium text-slate-800">
                        {r}
                      </span>
                    )) : <span className="text-xs text-slate-400">{G.noApprovalRoutes}</span>}
                  </dd>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{G.notifyChannelsLabel}</dt>
                  <dd className="flex flex-wrap gap-1.5">
                    {data.notify_channels?.length ? data.notify_channels.map((ch) => (
                      <code key={ch} className="rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 font-mono text-xs text-slate-700">
                        #{ch}
                      </code>
                    )) : <span className="text-xs text-slate-400">{G.noneConfigured}</span>}
                  </dd>
                </div>
              </dl>
              <p className="text-xs text-slate-500">{G.redactedHint}</p>
            </section>
          </div>
        )}

        {tab === 'params' && (
          <section className="card overflow-hidden">
            <div className="card-head">
              <h2 className="card-title">{c.params}</h2>
              <span className="text-xs text-slate-500">{G.paramsUnitNote}</span>
            </div>
            {properties.length === 0 ? (
              <p className="empty">{G.noParams}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[36rem] text-left">
                  <thead className="table-head">
                    <tr>
                      <th>{c.params}</th>
                      <th>{cat('type')}</th>
                      <th>{G.requiredFlag}</th>
                      <th>{G.constraintsLabel}</th>
                    </tr>
                  </thead>
                  <tbody className="table-body">
                    {properties.map(([k, v]) => {
                      const req = !!data.arguments.required?.includes(k);
                      const constraints = Object.entries(v)
                        .filter(([a]) => a !== 'type')
                        .map(([a, b]) => `${a} = ${Array.isArray(b) ? b.join(', ') : String(b)}`)
                        .join(' · ');
                      return (
                        <tr key={k}>
                          <td className="font-mono text-xs font-semibold text-slate-900">{k}</td>
                          <td className="font-mono text-xs text-slate-700">{v.type}</td>
                          <td>
                            <span
                              className={`inline-flex rounded-[4px] border px-2 py-0.5 text-xs font-medium ${
                                req
                                  ? 'border-slate-900 bg-slate-900 text-white'
                                  : 'border-border bg-[#fafafa] text-slate-600'
                              }`}
                            >
                              {req ? G.requiredFlag : G.optionalFlag}{data.key_arguments?.includes(k) && ' · '+cat('key')}
                            </span>
                          </td>
                          <td className="font-mono text-xs text-slate-600">{constraints || '—'}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {tab === 'facts' && (
          <section className="card overflow-hidden">
            <div className="card-head">
              <h2 className="card-title flex items-center gap-2">
                <Database size={15} className="text-slate-500" aria-hidden="true" />
                {c.facts}
              </h2>
              <IntegrationChip label={G.factsLabel} status={data.facts_status} />
            </div>
            {data.facts.length === 0 ? (
              <p className="empty">{G.noFacts}</p>
            ) : (
              <ul className="divide-y divide-border">
                {data.facts.map((f) => (
                  <li key={f} className="flex items-center justify-between gap-3 px-4 py-3 text-sm">
                    <code className="font-mono text-xs font-semibold text-slate-900">{f}</code>
                    <span className="font-mono text-xs text-slate-500">facts[{JSON.stringify(f)}]</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        {tab === 'rules' && (
          <div className="space-y-4">
            <section className="card overflow-x-auto">
              <div className="card-head">
                <h2 className="card-title">{c.rules} ({data.rules.length})</h2>
                <Link className="btn-link" to={policyHref}>
                  {G.openPolicies} ↗
                </Link>
              </div>
              {data.rules.length === 0 ? (
                <p className="empty">{c.noData}</p>
              ) : (
                <table className="w-full min-w-[40rem] text-left">
                  <thead className="table-head">
                    <tr>
                      <th>{t.policies.colReason}</th>
                      <th>{t.policies.colDecision}</th>
                      <th>{ui.whoApproves}</th>
                      <th>{ui.notifies}</th>
                      <th>{t.policies.colRuleId}</th>
                    </tr>
                  </thead>
                  <tbody className="table-body">
                    {data.rules.map((r) => (
                      <tr key={r.id}>
                        <td className="font-medium text-slate-900" title={r.reason_code}>
                          {reason(r.reason_code)}
                        </td>
                        <td><StatusBadge value={r.decision} /></td>
                        <td className="text-xs text-slate-800">
                          {r.approval_steps ? plan(r.approval_steps) : r.approval_route ? route(r.approval_route) : '—'}
                          {r.disallow_self_approval && (
                            <span className="ml-2 text-slate-500">{t.policies.noSelfApproval}</span>
                          )}
                        </td>
                        <td className="font-mono text-xs text-slate-600">{r.notify?.join(', ') || '—'}</td>
                        <td className="font-mono text-xs text-slate-500">{r.id}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>

            <section className="card overflow-x-auto">
              <div className="card-head">
                <h2 className="card-title">{t.watches.watchTrack} ({watchCount})</h2>
                <Link className="btn-link" to={watchHref}>
                  {G.openWatches} ↗
                </Link>
              </div>
              {!data.public_watches?.length ? (
                <p className="empty">{c.noData}</p>
              ) : (
                <table className="w-full min-w-[36rem] text-left">
                  <thead className="table-head">
                    <tr>
                      <th>{t.watches.colWatch}</th>
                      <th>{t.watches.severityLabel}</th>
                      <th>{t.watches.ruleIdLabel}</th>
                    </tr>
                  </thead>
                  <tbody className="table-body">
                    {data.public_watches.map((w) => (
                      <tr key={w.id}>
                        <td className="font-medium text-slate-900">
                          {w.name}
                          {w.mandatory && (
                            <span className="ml-2 inline-flex items-center gap-1 rounded-[4px] border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                              <Lock size={10} aria-hidden="true" />
                              {t.watches.mandatoryBadge}
                            </span>
                          )}
                        </td>
                        <td><WatchSeverityBadge severity={w.severity} /></td>
                        <td className="font-mono text-xs text-slate-500">{w.id}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </div>
        )}

        {tab === 'settings' && (
          <section className="card space-y-3 p-4">
            <h2 className="card-title flex items-center gap-2">
              <ShieldCheck size={16} className="text-slate-500" aria-hidden="true" />
              {c.settings}
            </h2>
            <dl className="divide-y divide-border text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                <dt className="text-slate-500">{c.distinct}</dt>
                <dd className="inline-flex items-center gap-1.5 font-medium text-slate-900">
                  {data.distinct_approvers && <CheckCircle2 size={14} className="text-emerald-600" aria-hidden="true" />}
                  {data.distinct_approvers ? c.yes : c.no}
                </dd>
              </div>
              {data.approval_ttl && (
                <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{c.ttl}</dt>
                  <dd className="font-mono text-xs text-slate-900">{data.approval_ttl}</dd>
                </div>
              )}
              {data.rules
                .filter((r) => r.approval_route || r.approval_steps)
                .map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                    <dt className="space-x-2">
                      <span className="font-medium text-slate-900">{r.approval_steps ? plan(r.approval_steps) : route(r.approval_route!)}</span>
                      <code className="font-mono text-xs text-slate-500">{r.id}</code>
                    </dt>
                    <dd className="text-xs text-slate-600">
                      {r.disallow_self_approval || data.allow_self_approval === false
                        ? t.inbox.noSelfApproval
                        : c.yes}
                    </dd>
                  </div>
                ))}
            </dl>
          </section>
        )}

        {tab === 'history' && (
          <section className="card p-4">
            <History name={name} />
          </section>
        )}
      </div>
    </div>
  );
}
