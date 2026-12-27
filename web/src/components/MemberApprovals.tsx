import { Plus, Trash2, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../api';
import { useAuth, useDisplayPerson } from '../AuthContext';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import type { ApprovalStep, RouteView } from '../types';

export function useMemberDirectory(enabled = true) {
  const { token } = useAuth();
  const [directory, setDirectory] = useState<Awaited<ReturnType<typeof api.members>>>();
  const [error, setError] = useState(false);
  const [revision, reload] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const ctrl = new AbortController();
    setError(false);
    setDirectory(undefined);
    api.members(token, ctrl.signal).then(
      data => { if (!ctrl.signal.aborted) setDirectory(data); },
      () => { if (!ctrl.signal.aborted) setError(true); },
    );
    return () => ctrl.abort();
  }, [token, enabled, revision]);
  return { data: directory, error, retry: () => reload(n => n + 1) };
}

export function useMemberLabels() {
  const c = useCatalog();
  const name = useDisplayPerson();
  const plan = (steps: ApprovalStep[]) => steps.map(step =>
    step.members.map(name).join(c(step.mode === 'any' ? 'or' : 'and')),
  ).join(' → ');
  const slot = (r: Pick<RouteView, 'members' | 'step'>) => fill(c('step'), { n: r.step || 1 }) + ' · ' + r.members?.map(name).join(c('or'));
  return { name, plan, slot };
}

export const firstStep = (): ApprovalStep => ({ mode: 'any', members: [] });

export function MemberApprovals({ steps, onChange, source }: {
  steps: ApprovalStep[];
  onChange: (next: ApprovalStep[]) => void;
  source: ReturnType<typeof useMemberDirectory>;
}) {
  const c = useCatalog();
  const { t } = useI18n();
  const { name } = useMemberLabels();
  const { data: directory, error, retry } = source;
  const used = steps.flatMap(s => s.members);
  const choices = used.length >= 64 ? [] : directory?.members.filter(m => m.can_approve && !used.includes(m.id)) || [];
  const update = (i: number, patch: Partial<ApprovalStep>) =>
    onChange(steps.map((step, idx) => i === idx ? { ...step, ...patch } : step));
  return <div className="member-steps">
    {error && <p role="alert">{c('memberLoadError')} <button type="button" className="btn-link" onClick={retry}>{t.common.refresh}</button></p>}
    {directory && !directory.complete && <p className="text-xs text-slate-500">{c('directoryPartial')}</p>}
    {steps.map((step, i) => {
      const label = fill(c('step'), { n: i + 1 });
      const add = (id: string) => { if (id && !used.includes(id)) update(i, { members: [...step.members, id] }); };
      return <div className="member-step" key={i}>
        <div className="flex flex-wrap items-center gap-2">
          <b>{steps.length === 1 ? c('approvers') : label}</b>
          {step.members.length > 1 && <div role="group" aria-label={label} className="review-toggle">
            {(['any', 'all'] as const).map(mode => <button type="button" key={mode} aria-pressed={step.mode === mode}
              onClick={() => update(i, { mode })}>{c(mode === 'any' ? 'anyMember' : 'allMembers')}</button>)}
          </div>}
          {steps.length > 1 && <button type="button" aria-label={c('removeStep') + ' · ' + label} title={c('removeStep')} className="icon-button ml-auto"
            onClick={() => onChange(steps.filter((_, index) => i !== index))}><Trash2 size={14}/></button>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {step.members.map(id => <button type="button" className="review-chip" key={id} title={id}
            aria-label={c('removeMember') + ' ' + name(id)}
            onClick={() => update(i, { members: step.members.filter(v => v !== id) })}>{name(id)}<X size={13}/></button>)}
          <select aria-label={label + ' · ' + c('approvers')} disabled={!choices.length} className="input !w-auto max-w-full !bg-white"
            value="" onChange={e => add(e.target.value)}>
            <option value="" disabled>{!directory ? t.common.connecting : choices.length ? c('choosePerson') : c('noEligible')}</option>
            {choices.map(p => <option key={p.id} value={p.id}>{name(p.id)}</option>)}
          </select>
          {directory && !directory.complete && used.length < 64 && <AddByID key={used.join('|')} blocked={[...used, ...directory.members.filter(m => !m.can_approve).map(m => m.id)]} add={add}/>}
        </div>
      </div>;
    })}
    {directory && (choices.length > 0 || !directory.complete) &&
      <button type="button" className="btn-link inline-flex items-center gap-1 justify-self-start"
        disabled={steps.some(s => s.members.length === 0) || used.length >= 64}
        onClick={() => onChange([...steps, firstStep()])}><Plus size={14}/>{c('addStep')}</button>}
  </div>;
}

function AddByID({ blocked, add }: { blocked: string[]; add: (id: string) => void }) {
  const c = useCatalog();
  const [value, setValue] = useState('');
  return <div className="flex max-w-full items-center gap-2">
    <input className="input !w-36 min-w-0" placeholder={c('memberId')} aria-label={c('memberId')} value={value} onChange={e => setValue(e.target.value.trim())} />
    <button type="button" className="btn-quiet" disabled={!/^[a-zA-Z0-9_.:-]{1,128}$/.test(value) || blocked.includes(value)} onClick={() => add(value)}>{c('addId')}</button>
  </div>;
}
