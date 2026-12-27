import { Plus, Trash2 } from 'lucide-react';
import { useId, useRef, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { explainError } from '../i18n/explain';
import { useGovernance } from '../i18n/governance';
import type { GateInput, Scenario } from '../types';
import { Note } from './ui';

export function useCatalogError() {
  const c = useCatalog();
  const { t } = useI18n();
  return (error: unknown) =>
    error instanceof ApiError && error.status === 409
      ? c('conflict')
      : error instanceof ApiError && error.status === 400
        ? c('invalid')
        : explainError(error, t, t.console.error);
}

export function localizeScenarioTitle(item: Scenario, demoMode: boolean, cat: ReturnType<typeof useCatalog>): string {
  if (demoMode && item.id?.startsWith('sc_demo_eng_') && item.name === 'Engineering & Operations') return cat('engineering');
  if (demoMode && item.id?.startsWith('sc_demo_pay_') && item.name === 'Payments & Finance') return cat('payments');
  return item.name;
}

const initialGate = (): GateInput => ({
  name: '',
  key: '',
  target_type: '',
  fields: [{ name: 'request_id', type: 'string', required: true, key: true }],
});

export function NewAction({
  onCreated,
  inline,
  quiet,
  disabled,
  scenarios,
  defaultScenarioId = '',
}: {
  onCreated: (tool: string, attachedScenarioId?: string, attachFailed?: boolean) => void;
  inline?: boolean;
  quiet?: boolean;
  disabled?: boolean;
  scenarios?: Scenario[] | null;
  defaultScenarioId?: string;
}) {
  const { token, meta } = useAuth();
  const c = useCatalog();
  const SX = useGovernance().scenarioUx;
  const explain = useCatalogError();
  const dialog = useRef<HTMLDialogElement>(null);
  const [gate, setGate] = useState<GateInput>(initialGate);
  const selectorId = useId();
  const [selectedScenarioId, setSelectedScenarioId] = useState(defaultScenarioId);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const canCreate = meta?.approver.policy_admin || (meta?.demo_mode && meta.approver.can_manage);

  const openModal = () => {
    setError('');
    setSelectedScenarioId(defaultScenarioId);
    dialog.current?.showModal();
  };

  const closeModal = () => {
    dialog.current?.close();
  };

  const change = (index: number, patch: Partial<GateInput['fields'][number]>) =>
    setGate({ ...gate, fields: gate.fields.map((f, i) => (i === index ? { ...f, ...patch } : f)) });

  async function save(e: FormEvent) {
    e.preventDefault();
    if (saving || !canCreate) return;
    if (!gate.fields.some((f) => f.key) || new Set(gate.fields.map((f) => f.name)).size !== gate.fields.length) {
      setError(c('invalid'));
      return;
    }
    setSaving(true);
    setError('');
    try {
      const { tool } = await api.createGate(token, gate);
      let attachedId: string | undefined;
      let attachFailed = false;

      if (selectedScenarioId) {
        const target = scenarios?.find((s) => s.id === selectedScenarioId);
        if (!target) {
          attachFailed = true;
        } else if (!target.tools.includes(tool)) {
          try {
            await api.saveScenario(token, { ...target, tools: [...target.tools, tool] });
            attachedId = selectedScenarioId;
          } catch {
            // Creation succeeded independently; never silently overwrite concurrent scenario edits.
            attachFailed = true;
          }
        }
      }

      setGate(initialGate());
      closeModal();
      onCreated(tool, attachedId, attachFailed);
    } catch (err) {
      setError(explain(err));
    } finally {
      setSaving(false);
    }
  }

  const buttonClass = inline ? 'scenario-link' : quiet ? 'btn-quiet' : 'btn-primary';

  return (
    <>
      <button type="button" disabled={disabled} className={buttonClass} onClick={openModal}>
        <Plus size={15} />
        {c('newAction')}
      </button>
      <dialog
        ref={dialog}
        aria-label={c('newAction')}
        onCancel={(e) => {
          if (saving) e.preventDefault();
        }}
        className="m-auto max-h-[90dvh] w-[min(42rem,94vw)] rounded-lg border border-border bg-white p-0 text-slate-900 backdrop:bg-black/25"
      >
        <form onSubmit={save} className="space-y-4 p-5 text-sm">
          <div>
            <h2 className="text-lg font-semibold">{c('newAction')}</h2>
            <p className="mt-1 text-xs leading-5 text-slate-600">{c('gateHelp')}</p>
          </div>
          {!canCreate ? (
            <Note kind="info">{meta?.demo_mode ? c('demoAdmin') : c('admin')}</Note>
          ) : (
            <fieldset disabled={saving} className="space-y-3">
              <div className="rounded-[5px] border border-border bg-[#fafafa] p-3">
                <label className="block text-xs font-semibold text-slate-800" htmlFor={selectorId}>
                  {SX.optionalScenarioLabel}
                </label>
                {scenarios && scenarios.length > 0 ? (
                  <>
                    <select
                      id={selectorId}
                      value={selectedScenarioId}
                      onChange={(e) => setSelectedScenarioId(e.target.value)}
                      className="input mt-1.5 bg-white text-sm"
                    >
                      <option value="">{SX.noScenarioOption}</option>
                      {scenarios.map((sc) => (
                        <option key={sc.id} value={sc.id}>
                          {localizeScenarioTitle(sc, !!meta?.demo_mode, c)}
                        </option>
                      ))}
                    </select>
                    <p className="mt-1.5 text-xs leading-5 text-slate-500">{SX.scenarioBestPracticeHint}</p>
                  </>
                ) : (
                  <p className="mt-1 text-xs leading-5 text-slate-600">{scenarios ? SX.noScenariosYetHint : c('scenarioUnavailable')}</p>
                )}
              </div>

              <label className="block">
                {c('name')}
                <input
                  className="input"
                  required
                  maxLength={52}
                  value={gate.name}
                  onChange={(e) => setGate({ ...gate, name: e.target.value })}
                />
              </label>
              <div className="grid gap-2 sm:grid-cols-2">
                <label>
                  {c('identifier')}
                  <input
                    className="input font-mono"
                    required
                    pattern="[a-z][a-z0-9_]{0,39}"
                    placeholder="deploy_check"
                    value={gate.key}
                    onChange={(e) => setGate({ ...gate, key: e.target.value })}
                  />
                </label>
                <label>
                  {c('target')}
                  <input
                    className="input font-mono"
                    required
                    pattern="[a-z][a-z0-9_]{0,63}"
                    placeholder="build"
                    value={gate.target_type}
                    onChange={(e) => setGate({ ...gate, target_type: e.target.value })}
                  />
                </label>
              </div>
              <p className="text-xs text-slate-500">{c('keyHint')}</p>
              {gate.fields.map((f, i) => (
                <div key={i} className="flex flex-wrap items-end gap-3 border-t border-border pt-3 text-xs">
                  <label className="min-w-28 flex-1">
                    {c('field')}
                    <input
                      className="input font-mono"
                      required
                      pattern="[a-z][a-z0-9_]{0,63}"
                      value={f.name}
                      onChange={(e) => change(i, { name: e.target.value })}
                    />
                  </label>
                  <label>
                    {c('type')}
                    <select className="input" value={f.type} onChange={(e) => change(i, { type: e.target.value })}>
                      {['string', 'integer', 'number', 'boolean'].map((type) => (
                        <option key={type}>{type}</option>
                      ))}
                    </select>
                  </label>
                  <label className="flex h-9 items-center gap-1">
                    <input
                      type="checkbox"
                      checked={f.required}
                      disabled={f.key}
                      onChange={(e) => change(i, { required: e.target.checked })}
                    />
                    {c('required')}
                  </label>
                  <label className="flex h-9 items-center gap-1">
                    <input
                      type="checkbox"
                      checked={f.key}
                      onChange={(e) =>
                        change(i, { key: e.target.checked, required: e.target.checked || f.required })
                      }
                    />
                    {c('key')}
                  </label>
                  <button
                    className="btn-quiet"
                    type="button"
                    aria-label={c('remove')}
                    disabled={gate.fields.length === 1}
                    onClick={() => setGate({ ...gate, fields: gate.fields.filter((_, j) => i !== j) })}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))}
              <button
                type="button"
                className="btn-quiet"
                disabled={gate.fields.length >= 32}
                onClick={() =>
                  setGate({
                    ...gate,
                    fields: [...gate.fields, { name: '', type: 'string', key: false, required: true }],
                  })
                }
              >
                <Plus size={13} />
                {c('add')}
              </button>
              <p className="text-xs leading-5 text-slate-500">
                {c('keyHelp')} {c('bundle')}
              </p>
            </fieldset>
          )}
          {error && <Note kind="err">{error}</Note>}
          <div className="flex justify-end gap-2 border-t border-border pt-4">
            <button type="button" disabled={saving} className="btn-quiet" onClick={closeModal}>
              {c('cancel')}
            </button>
            {canCreate && (
              <button disabled={saving} className="btn-primary">
                {c('newAction')}
              </button>
            )}
          </div>
        </form>
      </dialog>
    </>
  );
}
