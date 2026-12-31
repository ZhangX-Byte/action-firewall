import { useEffect, useRef, useState } from 'react';
import { useAuth } from '../AuthContext';
import { parseHandoff, type HandoffItem } from '../handoff';
import { useWorkspaceText } from '../i18n/workspace';
import type { ActionInfo } from '../types';
import { Editor } from './RecordRule';
import { Note } from './ui';

export function TeamHandoff({ action }: { action: ActionInfo }) {
  const { meta } = useAuth();
  const w = useWorkspaceText();
  const [items, setItems] = useState<HandoffItem[]>([]);
  const [selected, setSelected] = useState(-1);
  const [invalid, setInvalid] = useState(false);
  const seq = useRef(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => () => { ++seq.current; }, []);
  if (!meta || meta.demo_mode || !action.loaded || !action.connection || action.connection.mode === 'demo') return null;
  const read = async (file?: File) => {
    const turn = ++seq.current;
    setItems([]); setSelected(-1); setInvalid(false);
    if (!file) return;
    try {
      if (file.size > 16384) throw new Error();
      const list = parseHandoff(await file.text());
      if (turn !== seq.current) return;
      setItems(list);
      if (list.length === 1) setSelected(0);
    } catch { if (turn === seq.current) setInvalid(true); }
  };
  const item = items[selected];
  return <details className="card space-y-3 p-4 text-sm [overflow-wrap:anywhere]">
    <summary className="cursor-pointer font-medium">{w('receive')}</summary>
    <p>{w('teamOnly')}</p>
    <p className="font-mono text-xs">{meta.approver.tenant_id} / {action.tool} · <span title={action.policy_version}>
      {action.policy_version && action.policy_version.length > 18 ? action.policy_version.slice(0,15)+'…' : action.policy_version}
    </span></p>
    <button type="button" className="btn-quiet" onClick={() => input.current?.click()}>{w(items.length ? 'replaceFile' : 'pickFile')}</button>
    <input type="file" ref={input} aria-label={w('receive')} hidden accept=".json,application/json"
      onChange={e => { void read(e.target.files?.[0]); e.target.value = ''; }}/>
    {invalid && <Note kind="err">{w('invalid')}</Note>}
    {items.length > 0 && <label className="block">{w('choose')}
      <select className="input" value={selected} onChange={e => setSelected(Number(e.target.value))}>
        <option value={-1}>—</option>
        {items.map((x,i) => <option key={i} value={i}>{i+1} · {w(x.kind)}{x.condition !== 'none' ? ' · '+w(x.condition) : ''}{x.notify ? ' · '+w('notify') : ''}</option>)}
      </select>
    </label>}
    {item && (item.kind === 'record' ? <Note kind="info">{w('inspect')}</Note>
      : item.kind === 'watch' && !meta.approver.watch_admin ? <Note kind="warn">{w('watchAdmin')}</Note>
      : <Editor key={selected} watching={item.kind === 'watch'} close={() => setSelected(-1)}
          target={{tool:action.tool, tenant:meta.approver.tenant_id, kind:item.kind, notify:!!item.notify}}/>)}
  </details>;
}
