import { Plus, Trash2 } from 'lucide-react';
import { useRef, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { explainError } from '../i18n/explain';
import type { GateInput } from '../types';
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

export function NewAction({ onCreated, inline, disabled }: { onCreated: (tool: string) => void; inline?: boolean; disabled?: boolean }) {
  const { token, meta } = useAuth();
  const c = useCatalog();
  const explain = useCatalogError();
  const dialog = useRef<HTMLDialogElement>(null);
  const [gate, setGate] = useState<GateInput>({
    name: '',
    key: '',
    target_type: '',
    fields: [{ name: 'request_id', type: 'string', required: true, key: true }],
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const canCreate = meta?.approver.policy_admin || (meta?.demo_mode && meta.approver.can_manage);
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
      dialog.current?.close();
      onCreated(tool);
    } catch (err) {
      setError(explain(err));
    } finally {
      setSaving(false);
    }
  }
  return (
    <>
      <button type="button" disabled={disabled} className={inline ? 'scenario-link' : 'btn-primary'} onClick={() => dialog.current?.showModal()}>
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
            <button type="button" disabled={saving} className="btn-quiet" onClick={() => dialog.current?.close()}>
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
