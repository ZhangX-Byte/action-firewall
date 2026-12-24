import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, ChevronUp, RotateCcw, X } from 'lucide-react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { api } from '../api';
import { demoLaunch, sampleLabels, scenarios, type Sample } from '../demoLaunch';
import { useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { Accounts } from './Accounts';
import { Note } from './ui';

export function DemoBar({ onRefresh }: { onRefresh: () => void }) {
  const { meta, token, refreshMeta, switchDemoRole, loading } = useAuth();
  const { t, workspaceFull } = useI18n();
  const c = t.console;
  const navigate = useNavigate();
  const location = useLocation();
  const launch = demoLaunch('#' + location.pathname + location.search);
  const dialog = useRef<HTMLDialogElement>(null);
  const [pending, setPending] = useState('');
  const [error, setError] = useState('');
  const [confirm, setConfirm] = useState(false);
  const submitted = useRef(false);
  const alive = useRef(true);
  const labels = sampleLabels(t.samples.scenarios);
  const busy = !!pending || loading;

  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  useEffect(() => {
    if (launch && launch.workspace === meta?.demo_workspace) dialog.current?.showModal();
  }, [launch?.id, meta?.demo_workspace]);

  const reset = async () => {
    setPending('reset');
    setError('');
    try {
      await api.demoReset(token);
      if (!alive.current) return;
      navigate('/inbox', {replace:true});
      onRefresh();
      await refreshMeta();
    } catch(e) { if (alive.current) setError(explainError(e,t,c.error)); }
    finally { if (alive.current) {setPending(''); setConfirm(false);} }
  };
  const submit = async (id: Sample) => {
    if (busy || scenarios[id].workspace !== meta?.demo_workspace) return;
    setPending(id);
    setError('');
    try {
      const run = await api.demoTrigger(token,id);
      if (!alive.current) return;
      const last = run.steps.at(-1);
      const actionId = run.pending_action_id || last?.response.action_id;
      if (!actionId) {
        setError([c.notCreated, last?.http_status, last?.response.error].filter(Boolean).join(' · '));
        return;
      }
      submitted.current = true;
      dialog.current?.close();
      navigate('/inbox?view=all&action_id=' + encodeURIComponent(actionId));
      onRefresh();
    } catch(e) { if (alive.current) setError(explainError(e,t,c.error)); }
    finally { if (alive.current) setPending(''); }
  };
  return <footer className="demo-bar">
    <b><i/>{c.demo}</b>
    {error && !dialog.current?.open && <div className="bar-error" role="alert">{error}<button aria-label={c.close} onClick={() => setError('')}><X size={14}/></button></div>}
    {confirm ? <>
      <span>{c.confirmReset}</span>
      <button disabled={busy} onClick={() => void reset()}>{pending ? '…' : c.reset}</button>
      <button disabled={busy} onClick={() => setConfirm(false)}>{t.common.cancel}</button>
    </> : <>
      <button disabled={busy} onClick={() => {setError('');dialog.current?.showModal();}}>{c.generate}<ChevronUp size={14}/></button>
      <button disabled={busy} onClick={() => setConfirm(true)}><RotateCcw size={13}/>{c.reset}</button>
    </>}
    <dialog className="generator" ref={dialog} aria-label={c.generate} onClose={() => {
      if (!alive.current) return;
      setError('');
      if (!submitted.current && launch) navigate('/inbox',{replace:true});
      submitted.current = false;
    }} onClick={e => {if (e.target === dialog.current && !busy) dialog.current.close();}} onCancel={e => {if (busy) e.preventDefault();}}>
      <div>
        <header><h2>{c.generate}</h2><button className="icon-button" aria-label={c.close} disabled={busy} onClick={() => dialog.current?.close()}><X size={17}/></button></header>
        {error && <Note kind="err">{error}</Note>}
        {meta?.demo_workspaces?.map(ws => <section key={ws.id}>
          {ws.id === meta.demo_workspace ? <>
            <h3>{workspaceFull(ws.id, ws.label)}</h3>
            {(Object.keys(labels) as Sample[]).filter(id => scenarios[id].workspace === ws.id).map(id =>
              <button className="sample" key={id} aria-current={launch?.id === id} disabled={busy} onClick={() => void submit(id)}>
                <span>{labels[id]}<small>{scenarios[id].target}</small></span>
                {pending === id ? '…' : <ArrowUpRight size={16}/>}
              </button>)}
          </> : <details className="mt-4">
            <summary className="cursor-pointer py-2 text-sm">{c.otherTeam} · {workspaceFull(ws.id, ws.label)}</summary>
            <Accounts workspace={ws.id} onSelect={(role, workspace) => {
              if (busy) return;
              if (launch?.workspace !== workspace) navigate('/inbox', {replace:true});
              void switchDemoRole(role, workspace);
            }}/>
          </details>}
        </section>)}
      </div>
    </dialog>
  </footer>;
}
