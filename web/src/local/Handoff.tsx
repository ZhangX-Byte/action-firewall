import { useState } from 'react';
import { Download } from 'lucide-react';
import { handoffFile, portableReminder, type HandoffItem } from '../handoff';
import { useWorkspaceText } from '../i18n/workspace';
import { useI18n } from '../i18n';
import type { LocalReminderRule } from './api';

// No event object is passed in, even when opened from a record.
export function LocalHandoff({ reminder }: { reminder?: LocalReminderRule }) {
  const w = useWorkspaceText();
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [record, setRecord] = useState(!reminder);
  const [watch, setWatch] = useState(!!reminder);
  const [notify, setNotify] = useState(!!reminder?.desktop_notify);
  const [rule, setRule] = useState<'' | 'approve' | 'deny' | 'quarantine'>('');
  const items: HandoffItem[] = [];
  if (record) items.push({kind:'record', condition:'none'});
  if (watch) {
    const condition = reminder ? portableReminder(reminder).condition : 'remap';
    items.push({kind:'watch', condition, ...(notify ? {notify:true} : {})});
  }
  if (rule) items.push({kind:rule, condition:'remap'});
  const content = items.length ? handoffFile(items) : '';
  function save() {
    if (!content) return;
    const url = URL.createObjectURL(new Blob([content], {type:'application/json'}));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'action-firewall-handoff.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  if (!open) return <button type="button" className="btn-quiet text-xs" onClick={() => setOpen(true)}><Download size={13}/>{w('export')}</button>;
  return <section className="w-full min-w-0 space-y-3 rounded-md border border-border p-4 text-sm">
    <header className="flex flex-wrap items-center justify-between gap-2"><strong>{w('export')}</strong>
      <button className="btn-link" onClick={() => setOpen(false)}>{t.console.close}</button></header>
    <p className="text-slate-600">{w('exclude')}</p>
    <div className="flex flex-wrap gap-4">
      <label><input type="checkbox" checked={record} onChange={e => setRecord(e.target.checked)}/> {w('record')}</label>
      <label><input type="checkbox" checked={watch} onChange={e => setWatch(e.target.checked)}/> {w('watch')}</label>
      {watch && <label><input type="checkbox" checked={notify} onChange={e => setNotify(e.target.checked)}/> {w('notify')}</label>}
    </div>
    <label className="block">{w('proposal')}<select className="input" value={rule} onChange={e => setRule(e.target.value as typeof rule)}>
      <option value="">—</option>{(['approve','deny','quarantine'] as const).map(x => <option key={x} value={x}>{w(x)}</option>)}
    </select></label>
    {content && <><h3 className="font-medium">{w('final')}</h3><pre className="whitespace-pre-wrap break-all bg-[#fafafa] p-3 text-xs">{content}</pre></>}
    <button type="button" disabled={!content} className="btn-primary" onClick={save}>{w('download')}</button>
  </section>;
}
