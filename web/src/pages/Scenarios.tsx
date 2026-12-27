import { ArrowUpRight, Bell, Blocks, History, Layers, Pencil, Plus, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { ToolTile } from '../components/art';
import { localizeScenarioTitle, NewAction, useCatalogError } from '../components/GateForm';
import { Note } from '../components/ui';
import { useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { useGovernance } from '../i18n/governance';
import { useWords } from '../i18n/words';
import type { ActionSummary, Scenario } from '../types';

export function ungroupedActionsOf(scenarios: Scenario[], actions: ActionSummary[]): ActionSummary[] {
  const assigned = new Set<string>();
  for (const sc of scenarios) {
    for (const tool of sc.tools) {
      assigned.add(tool);
    }
  }
  return actions.filter((a) => !assigned.has(a.tool));
}

export function scenarioTitlesForTool(
  toolName: string,
  scenarios: Scenario[],
  demoMode: boolean,
  cat: ReturnType<typeof useCatalog>,
): string[] {
  const titles: string[] = [];
  for (const sc of scenarios) {
    if (sc.tools.includes(toolName)) {
      const title = localizeScenarioTitle(sc, demoMode, cat);
      if (!titles.includes(title)) titles.push(title);
    }
  }
  return titles;
}

export function Scenarios() {
  const { token } = useAuth();
  return <Workspace key={token} />;
}

function Workspace() {
  const { token, meta } = useAuth();
  const c = useCatalog();
  const SX = useGovernance().scenarioUx;
  const { t } = useI18n();
  const { tool } = useWords();
  const explain = useCatalogError();
  const [data, setData] = useState<Awaited<ReturnType<typeof api.scenarios>>>();
  const [actions, setActions] = useState<ActionSummary[]>([]);
  const [draft, setDraft] = useState<Scenario>();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>();
  const [unlinked, setUnlinked] = useState('');
  const [refresh, reload] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    Promise.all([api.scenarios(token, ctrl.signal), api.actions(token, ctrl.signal)]).then(
      ([list, catalog]) => {
        if (ctrl.signal.aborted) return;
        setData(list);
        setActions(catalog.items);
      },
      (e) => {
        if (!ctrl.signal.aborted) setError(e);
      },
    );
    return () => ctrl.abort();
  }, [token, refresh]);

  const byTool = useMemo(() => new Map(actions.map((a) => [a.tool, a])), [actions]);
  const ungrouped = useMemo(() => ungroupedActionsOf(data?.items || [], actions), [data?.items, actions]);

  const label = (id: string) => {
    const action = byTool.get(id);
    return action?.origin === 'local_gate' && action.description ? action.description : tool(id);
  };
  const title = (item: Scenario) => localizeScenarioTitle(item, !!meta?.demo_mode, c);

  function edit(item: Scenario) {
    setError(undefined);
    setDraft({ ...item, name: title(item) });
    dialog.current?.showModal();
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!draft || !data || saving) return;
    const original = data.items.find(item => item.id === draft.id);
    // Editing membership must not replace a localized preset with its translation.
    const name = original && draft.name.trim() === title(original) ? original.name : draft.name;
    setSaving(true);
    setError(undefined);
    try {
      const saved = await api.saveScenario(token, { ...draft, name });
      const items = original ? data.items.map(item => item.id === saved.id ? saved : item) : [saved, ...data.items];
      setData({ ...data, items });
      if (saved.tools.includes(unlinked)) setUnlinked('');
      dialog.current?.close();
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  }

  async function assignToScenario(item: Scenario, id: string) {
    if (saving || item.tools.includes(id)) return;
    setSaving(true);
    setError(undefined);
    try {
      await api.saveScenario(token, { ...item, tools: [...item.tools, id] });
      if (unlinked === id) setUnlinked('');
    } catch (err) {
      setError(err);
    } finally {
      reload((n) => n + 1);
      setSaving(false);
    }
  }

  const handleActionCreated = (id: string, _attachedScenarioId?: string, attachFailed?: boolean) => {
    if (attachFailed) setUnlinked(id);
    reload((n) => n + 1);
  };

  const canAssignUngrouped = Boolean(data?.can_edit && data.items.length > 0);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 className="page-title">{c('scenarios')}</h1>
          <p className="text-sm text-slate-600">{SX.pageSubtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link className="btn-quiet" to="/actions"><Blocks size={15}/>{c('allActions')}</Link>
          <Link className="btn-quiet" to="/policies"><SlidersHorizontal size={15}/>{c('allRules')}</Link>
          {data?.can_create_action && (
            <NewAction
              quiet
              disabled={saving}
              scenarios={data.items}
              onCreated={handleActionCreated}
            />
          )}
          {data?.can_edit && (
            <button className="btn-primary" disabled={saving} onClick={() => edit({name:'', description:'', tools:[]})}>
              <Plus size={15} />{c('create')}
            </button>
          )}
        </div>
      </header>
      {data && !data.can_edit && <Note kind="info">{meta?.demo_mode ? c('demoAdmin') : c('manager')}</Note>}
      {!!error && !draft && <Note kind="err">{explain(error)}</Note>}
      {unlinked && <Note kind="err">{label(unlinked)} · {c('attachFailed')}</Note>}
      {!data && !error ? <p className="empty">…</p> : null}

      {data?.items.length === 0 && (
        actions.length > 0 ? (
          <section className="card flex flex-wrap items-start justify-between gap-4 bg-[#fafafa] p-4" aria-label={SX.zeroScenarioBestPracticeTitle}>
            <div className="flex min-w-0 flex-1 basis-64 items-start gap-3">
              <Layers size={18} className="mt-0.5 shrink-0 text-slate-600" aria-hidden="true" />
              <div className="min-w-0 space-y-1">
                <h2 className="text-sm font-semibold text-slate-900">{SX.zeroScenarioBestPracticeTitle}</h2>
                <p className="text-xs leading-5 text-slate-600">{SX.zeroScenarioBestPracticeBody}</p>
              </div>
            </div>
            {data.can_edit && (
              <button
                type="button"
                className="btn-quiet shrink-0 bg-white"
                disabled={saving}
                onClick={() => edit({ name: '', description: '', tools: [] })}
              >
                <Plus size={15} />
                {SX.createFirstScenarioBtn}
              </button>
            )}
          </section>
        ) : (
          <div className="card flex min-h-60 flex-col items-center justify-center gap-3 p-6 text-center">
            <Layers size={28} className="text-slate-400" />
            <span className="text-sm font-medium text-slate-800">{c('noScenario')}</span>
            <p className="max-w-lg text-xs leading-5 text-slate-500">{SX.zeroScenarioBestPracticeBody}</p>
          </div>
        )
      )}

      {data?.items.map(item => (
        <section key={item.id} className="scenario-group" aria-label={title(item)}>
          <header>
            <div className="min-w-0">
              <h2>{title(item)} <span>{item.tools.length}</span></h2>
              {item.description && <p className="mt-1 break-words text-[13px] text-slate-600">{item.description}</p>}
            </div>
            {data.can_edit && (
              <button className="scenario-link" disabled={saving} onClick={() => edit(item)}>
                <Pencil size={14}/>{c('edit')}
              </button>
            )}
          </header>
          {item.tools.map(id => {
            const action = byTool.get(id);
            const key = encodeURIComponent(id);
            return (
              <div key={id} className="scenario-action">
                <Link className="group flex min-w-0 items-center gap-3" to={'/actions/' + key}>
                  <ToolTile tool={id} className="h-9 w-9 shrink-0"/>
                  <span className="min-w-0">
                    <b className="block break-words font-medium group-hover:underline">{label(id)}</b>
                    <code className="block truncate text-xs text-slate-500" title={id}>{id}</code>
                  </span>
                  <ArrowUpRight className="shrink-0 text-slate-400 group-hover:text-slate-800" size={14}/>
                </Link>
                <Link className="scenario-link" to={'/policies?tool=' + key}>
                  <ShieldCheck size={15}/>{c('rules')}<b>{action?.loaded ? action.rule_count : '–'}</b>
                </Link>
                <Link className="scenario-link" to={'/policies?tool=' + key + '&track=watches'}>
                  <Bell size={15}/>{c('watches')}<b>{action?.watch_count ?? '–'}</b>
                </Link>
                <Link className="scenario-link" to={'/inbox?view=all&tool_name=' + key}>
                  <History size={15}/>{t.console.history}
                </Link>
              </div>
            );
          })}
          {!item.tools.length && <p className="px-5 py-4 text-sm text-slate-500">{c('none')}</p>}
          {data.can_create_action &&
            <footer>
              <NewAction
                key={`${item.id}-${item.revision}`}
                inline
                disabled={saving}
                scenarios={data.items}
                defaultScenarioId={item.id}
                onCreated={handleActionCreated}
              />
            </footer>}
        </section>
      ))}

      {data && ungrouped.length > 0 && (
        <section className="scenario-group" aria-label={SX.ungroupedTitle}>
          <header>
            <div className="min-w-0">
              <h2>{SX.ungroupedTitle} <span>{ungrouped.length}</span></h2>
              <p className="mt-1 break-words text-[13px] text-slate-600">{SX.ungroupedSubtitle}</p>
            </div>
          </header>
          {ungrouped.map((action) => {
            const id = action.tool;
            const key = encodeURIComponent(id);
            return (
              <div key={id} className={'scenario-action' + (canAssignUngrouped ? ' with-assign' : '')}>
                <Link className="group flex min-w-0 items-center gap-3" to={'/actions/' + key}>
                  <ToolTile tool={id} className="h-9 w-9 shrink-0" />
                  <span className="min-w-0">
                    <b className="block break-words font-medium group-hover:underline">{label(id)}</b>
                    <code className="block truncate text-xs text-slate-500" title={id}>{id}</code>
                  </span>
                  <ArrowUpRight className="shrink-0 text-slate-400 group-hover:text-slate-800" size={14} />
                </Link>
                <Link className="scenario-link" to={'/policies?tool=' + key}>
                  <ShieldCheck size={15} />{c('rules')}<b>{action.loaded ? action.rule_count : '–'}</b>
                </Link>
                <Link className="scenario-link" to={'/policies?tool=' + key + '&track=watches'}>
                  <Bell size={15} />{c('watches')}<b>{action.watch_count ?? '–'}</b>
                </Link>
                <Link className="scenario-link" to={'/inbox?view=all&tool_name=' + key}>
                  <History size={15} />{t.console.history}
                </Link>
                {canAssignUngrouped && (
                  <select
                    aria-label={`${SX.assignToScenarioPlaceholder} · ${label(id)}`}
                    disabled={saving}
                    value=""
                    onChange={(e) => {
                      const target = data.items.find((sc) => sc.id === e.target.value);
                      if (target) void assignToScenario(target, id);
                    }}
                    className="input !mt-0 !min-h-[1.875rem] w-full max-w-[13rem] !py-1 text-xs"
                  >
                    <option value="">{SX.assignToScenarioPlaceholder}</option>
                    {data.items.map((sc) => (
                      <option key={sc.id} value={sc.id}>
                        {title(sc)}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            );
          })}
          {data.can_create_action && (
            <footer>
              <NewAction
                inline
                disabled={saving}
                scenarios={data.items}
                defaultScenarioId=""
                onCreated={handleActionCreated}
              />
            </footer>
          )}
        </section>
      )}
      <dialog ref={dialog} className="m-auto w-[min(36rem,94vw)] rounded-lg border border-border bg-white p-0 text-slate-900 backdrop:bg-black/25"
        aria-labelledby="scenario-title" onCancel={e => {if (saving) e.preventDefault()}}
        onClose={() => {setError(undefined);setDraft(undefined)}}>
        {draft && (
          <form onSubmit={save} className="space-y-4 p-5 text-sm">
            <h2 id="scenario-title" className="text-base font-semibold">{draft.id ? c('edit') : c('create')}</h2>
            <fieldset className="space-y-4" disabled={saving}>
              <label className="block">
                {c('name')}
                <input className="input" autoFocus required maxLength={52} value={draft.name}
                  onChange={e => setDraft({...draft,name:e.target.value})}/>
              </label>
              <label className="block">
                {c('description')}
                <textarea className="input" rows={2} maxLength={300} value={draft.description}
                  onChange={e => setDraft({...draft,description:e.target.value})}/>
              </label>
              <fieldset>
                <legend className="font-medium">{c('linked')}</legend>
                <p className="mb-2 mt-1 text-xs text-slate-500">{c('empty')}</p>
                {!!actions.length && <div className="max-h-[32vh] divide-y divide-border overflow-auto rounded-md border border-border">
                  {actions.map(a => (
                    <label key={a.tool} className="flex cursor-pointer items-center gap-3 p-3 hover:bg-slate-50">
                      <input type="checkbox" checked={draft.tools.includes(a.tool)}
                        onChange={e => setDraft({...draft, tools:e.target.checked ? [...draft.tools,a.tool] : draft.tools.filter(id => id !== a.tool)})}/>
                      <span className="min-w-0 break-all">{label(a.tool)}
                        <code className="ml-2 text-xs text-slate-500">{a.tool}</code>
                      </span>
                    </label>
                  ))}
                </div>}
              </fieldset>
            </fieldset>
            {!!error && <Note kind="err">{explain(error)}</Note>}
            <div className="flex justify-end gap-2">
              <button type="button" disabled={saving} className="btn-quiet" onClick={() => dialog.current?.close()}>{c('cancel')}</button>
              <button disabled={saving || !draft.name.trim()} className="btn-primary">{c('save')}</button>
            </div>
          </form>
        )}
      </dialog>
    </div>
  );
}
