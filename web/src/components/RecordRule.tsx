import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Bell, SlidersHorizontal } from 'lucide-react';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { useWords } from '../i18n/words';
import { useWorkspaceText } from '../i18n/workspace';
import type { HandoffItem } from '../handoff';
import { recordFields, storedUnits } from '../recordRule';
import type { ActionInfo, IntentSummary, RuleImpact, TenantWatchView } from '../types';
import { useMemberDirectory, useMemberLabels } from './MemberApprovals';
import { ReportView } from './ReleaseReport';
import { RuleDiff } from './RuleDiff';
import { Note } from './ui';

type Kind = Exclude<HandoffItem['kind'], 'record'>;
type Target = { tool: string; tenant: string; kind: Kind; notify: boolean };

export function RecordRule({ it }: { it: IntentSummary }) {
  const { meta, loading } = useAuth();
  const c = useCatalog();
  const [track, setTrack] = useState<'watch' | 'policy'>();
  if (loading || !meta || meta.approver.tenant_id !== it.tenant_id) return null;
  return <div className="min-w-0 space-y-3 text-sm [overflow-wrap:anywhere]">
    <div className="flex flex-wrap gap-2">
      {meta.approver.watch_admin && <button className="btn-quiet" aria-expanded={track === 'watch'}
        onClick={() => setTrack(track === 'watch' ? undefined : 'watch')}><Bell size={14}/>{c('follow')}</button>}
      <button className="btn-quiet" aria-expanded={track === 'policy'}
        onClick={() => setTrack(track === 'policy' ? undefined : 'policy')}><SlidersHorizontal size={14}/>{c('decide')}</button>
    </div>
    {track && <Editor key={`${it.tenant_id}:${it.action_id}:${track}`} it={it} watching={track === 'watch'} close={() => setTrack(undefined)}/>}
  </div>;
}

type EditorProps = { watching: boolean; close: () => void } &
  ({ it: IntentSummary; target?: never } | { it?: never; target: Target });

export function Editor({ it, target, watching, close }: EditorProps) {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const c = useCatalog();
  const words = useWords();
  const labels = useMemberLabels();
  const navigate = useNavigate();
  const tool = it?.tool_name ?? target!.tool;
  const tenant = it?.tenant_id ?? target!.tenant;
  const w = useWorkspaceText();
  const [action, setAction] = useState<ActionInfo>();
  const [watch, setWatch] = useState<TenantWatchView>();
  const [kind, setKind] = useState<Kind>(target?.kind ?? (watching ? 'watch' : 'approve'));
  const [currency, setCurrency] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [recover, setRecover] = useState('');
  const [fieldKey, setField] = useState('');
  const [value, setValue] = useState('');
  const [op, setOp] = useState('>=');
  const [decimals, setDecimals] = useState('');
  const [reviewer, setReviewer] = useState('');
  const [channel, setChannel] = useState('');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState<string[]>([]);
  const [preview, setPreview] = useState<RuleImpact>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState(false);
  const [id] = useState(() => 'rule-' + Array.from(crypto.getRandomValues(new Uint8Array(6)), n => n.toString(16).padStart(2,'0')).join(''));
  const active = useRef<AbortController>();
  const directory = useMemberDirectory(!watching && action?.policy_scope === 'workspace');
  const [loadError, setLoadError] = useState(false);
  useEffect(() => {
    const ctrl = new AbortController();
    setAction(undefined); setWatch(undefined); setPreview(undefined); setLoadError(false); setBusy(false);
    Promise.all([api.action(token, tool, ctrl.signal), watching ? api.watch(token, tool, ctrl.signal) : undefined])
      .then(([a, w]) => {
        if (ctrl.signal.aborted) return;
        if (a.tool !== tool || !a.loaded || (a.policy_scope !== 'shared' && a.policy_scope !== 'workspace') ||
            (watching && (!w || w.tool !== tool || w.tenant_id !== tenant || w.scope !== 'workspace'))) throw new Error();
        setAction(a); setWatch(w);
      }).catch(() => { if (!ctrl.signal.aborted) setLoadError(true); });
    return () => { ctrl.abort(); active.current?.abort(); };
  }, [token, tool, tenant, watching]);
  if (!action) return <p role="status">{loadError ? t.console.error : t.common.connecting}</p>;
  const fields = recordFields(action, it).filter(f => kind !== 'allow' || f.source === 'facts' && f.kind !== 'string');
  const f = fields.find(x => x.source + ':' + x.name === fieldKey);
  const number = f?.kind === 'integer';
  const code = f?.needsCurrency ? currency : f?.currency;
  const normalized = number ? storedUnits(value, (f?.needsCurrency || f?.currency) && !decimals ? -1 : Number(decimals)) : value;
  const scope = watching ? watch?.scope : action.policy_scope;
  const isShared = scope === 'shared';
  const choices = [
    ...(action.approval_routes || []).map(route => ({ id: 'r:' + route, label: words.route(route) })),
    ...(directory.data?.members || []).filter(m => m.can_approve).map(m => ({ id: 'm:' + m.id, label: labels.name(m.id) })),
  ];
  const all = watching || !!target && kind !== 'allow';
  const valid = (all && fieldKey === 'all' || f && normalized && (!f.needsCurrency || /^[A-Z]{3}$/.test(currency))) &&
    (watching ? (target || name.trim()) && (!channel || watch?.authorized_channels.some(x => x.id === channel)) : kind !== 'approve' || choices.some(x => x.id === reviewer));
  const reset = () => { active.current?.abort(); setPreview(undefined); setAck([]); setError(''); setBusy(false); setConfirmed(false); };
  const findings = preview?.watch?.findings || [];
  const canPublish = preview?.watch?.business_decisions_changed === 0 && findings.every(x => ack.includes(x)) && reason.trim();
  const run = async (save: boolean) => {
    if (!valid || busy || active.current && !active.current.signal.aborted || !action.policy_version || !meta || meta.approver.tenant_id !== tenant ||
      (save && !preview?.yaml) || target && (meta.demo_mode || target.kind !== kind || (save && (!confirmed || watching || !preview?.handoff_id)))) return;
    active.current?.abort();
    const ctrl = active.current = new AbortController();
    setBusy(true); setError('');
    try {
      if (!save) {
        setPreview(undefined); setAck([]);
        const result = await api.impact(token, {
          tool, ...(it ? {action_id:it.action_id} : {handoff:true}), policy_version: action.policy_version, policy_seq: action.policy_seq ?? 0,
          change: { ...(it && {id}), kind, source: f?.source ?? 'all', ...(f ? {field: f.name, operator: number ? op : '==', value: normalized, currency: code} : {}),
            ...(watch ? { watch_version: watch.watch_version, watch_seq: watch.seq, channel, ...(it && {name}) } : {}),
            ...(kind === 'approve' ? (reviewer.startsWith('m:') ? { member: reviewer.slice(2) } : { route: reviewer.slice(2) }) : {}) },
        }, ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (result.tenant_id !== tenant || result.tool !== tool || result.scope !== scope ||
          (target && !watching && action.can_release && (!/^rel_h_[a-f0-9]{32}$/.test(result.handoff_id || '') || !result.preview_id || !result.yaml)) ||
          (result.yaml && !result.base_yaml)
          || (watching ? !result.watch : !result.report)) throw new Error();
        setPreview(result);
      } else if (it && preview?.watch && preview.yaml && watching && canPublish) {
        const rep = preview.watch;
        const res = await api.publishWatch(token, tool, { watches_yaml: preview.yaml, expected_seq: rep.base_seq, reason,
          acknowledged_report_hash: rep.report_hash, acknowledged_findings: ack, report: rep, report_signature: rep.report_signature });
        if (ctrl.signal.aborted) return;
        if (res.head?.watch_version !== rep.candidate_watch_version || res.head.tenant_id !== it.tenant_id || res.head.tool_name !== tool) throw new Error();
        setLive(true);
      } else if (!watching && preview?.yaml && preview.preview_id && action.can_release) {
        const { release, tenant_id } = await api.createRelease(token, { tool, yaml: preview.yaml, preview_id: preview.preview_id, handoff_id: preview.handoff_id }, ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (release.tool !== tool || release.state !== 'DRAFT' || !release.release_id ||
          (target && (release.release_id !== preview.handoff_id || release.author !== meta.approver.approver_id || tenant_id !== tenant))) throw new Error();
        navigate('/policies?' + new URLSearchParams({ tool, release: release.release_id }));
      }
    } catch (err) {
      if (!ctrl.signal.aborted) {
        setPreview(undefined);
        if (save && target && preview?.handoff_id && (!(err instanceof ApiError) || err.code === 'handoff_exists' || err.status >= 500)) {
          setRecover(preview.handoff_id);
          setError(c('uncertain'));
        } else if (err instanceof ApiError && (err.code === 'impact_busy' || err.code === 'preview_busy')) {
          setError(t.releases.errors[err.code]);
        } else {
          setError(err instanceof ApiError && err.status === 409 ? c('previewAgain') : save ? c('uncertain') : c('invalidChange'));
        }
      }
    } finally { if (active.current === ctrl) { active.current = undefined; if (!ctrl.signal.aborted) setBusy(false); } }
  };
  const lookup = async () => {
    if (!recover || busy || !target || !meta || meta.approver.tenant_id !== tenant || active.current) return;
    const ctrl = active.current = new AbortController();
    setBusy(true);
    try {
      const {release, tenant_id} = await api.release(token,tool,recover,ctrl.signal);
      if (ctrl.signal.aborted) return;
      if (tenant_id !== tenant || release.tool !== tool || release.release_id !== recover || !release.author || !release.state) throw new Error();
      navigate('/policies?' + new URLSearchParams({ tool, release: recover }));
    } catch {
      if (!ctrl.signal.aborted) setError(w('notFound'));
    } finally { if (active.current === ctrl) { active.current = undefined; if (!ctrl.signal.aborted) setBusy(false); } }
  };
  const W = t.watches;
  const rep = preview?.watch;
  const answers = t.releases.report.answers;
  if (live) return <Note kind="ok">{c('liveWatch')} <Link className="btn-link" to="/alerts">{t.console.alerts} →</Link></Note>;
  return <section className="space-y-3 rounded-md border border-border bg-white p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <strong>{words.tool(tool)} · {watching ? c('follow') : c('decide')}</strong>
      <button type="button" disabled={busy} onClick={close} className="btn-link">{t.console.close}</button>
    </div>
    <p className={isShared ? 'text-amber-900' : 'text-slate-600'}>{isShared ? c('scopeAll') : `${c('scopeHere')} · ${tenant}`}</p>
    {!watching && !action.can_release && <Note kind="warn">{c('previewOnly')}</Note>}
    <fieldset disabled={busy || !!recover} className="grid min-w-0 gap-3 sm:grid-cols-2" onChange={reset}>
      {target ? <p>{c('handling')} · <b>{w(target.kind)}</b></p> : watching ? <label>{W.ruleNameLabel}<input className="input" value={name} onChange={e => setName(e.target.value)} maxLength={64}/></label>
        : <label>{c('handling')}<select className="input" value={kind} onChange={e => {
          setKind(e.target.value as Kind); setField(''); setValue(''); setDecimals(''); setReviewer('');
        }}>
          {(['approve','deny','allow'] as const).map(k => <option key={k} value={k}>{answers[k]}</option>)}
        </select></label>}
      <label>{c('compare')}<select className="input" value={fieldKey} onChange={e => {
        setField(e.target.value); setValue(''); setDecimals(''); setCurrency(''); setOp('>=');
      }}>
        <option value="">—</option>
        {all && <option value="all">{c('allCalls')}</option>}
        {fields.map(x => <option key={x.source + x.name} value={x.source + ':' + x.name}>
          {x.source === 'facts' ? c('verified') : c('input')} · {words.field(x.name)} {x.currency}
        </option>)}
      </select></label>
      {!fields.length && !all && <p>{c('noFields')}</p>}
      {f?.needsCurrency && <label>{w('currency')}<input className="input" maxLength={3} value={currency} onChange={e => setCurrency(e.target.value.toUpperCase())}/></label>}
      {f && <label>{c('threshold')} {code}<span className="flex gap-2">
        {number && <select aria-label={c('compare')} className="input !w-20" value={op} onChange={e => setOp(e.target.value)}>
          {['>=','>','==','<=','<','!='].map(x => <option key={x}>{x}</option>)}
        </select>}
        {f.kind === 'boolean' || f.choices?.length ? <select className="input" value={value} onChange={e => setValue(e.target.value)}>
          <option value="">—</option>{(f.kind === 'boolean' ? ['true','false'] : f.choices || []).map(v => <option key={v} value={v}>{f.kind === 'boolean' ? words.value(f.name, v === 'true') : v}</option>)}
        </select> : <input className="input" inputMode={number ? 'decimal' : 'text'} maxLength={128} value={value} onChange={e => setValue(e.target.value)}/>}
      </span></label>}
      {(f?.currency || f?.needsCurrency) && <label>{c('units')} {code}<select className="input" value={decimals} onChange={e => setDecimals(e.target.value)}>
        <option value="">—</option>{[0,1,2,3].map(n => <option key={n} value={n}>{10**n}</option>)}
      </select>{normalized && <small>{f.name} {op} {normalized}</small>}</label>}
      {watching && target?.notify && !watch?.authorized_channels.length && <Note kind="warn">{w('missingChannel')}</Note>}
      {watching && (!target || target.notify) && <label>{c('recipient')}<select className="input" value={channel} onChange={e => setChannel(e.target.value)}>
        <option value="">{c('inApp')}</option>{watch?.authorized_channels.map(ch => <option key={ch.id} value={ch.id}>{ch.id} · {ch.type}</option>)}
      </select></label>}
      {kind === 'approve' && <label>{c('approver')}<select className="input" value={reviewer} onChange={e => setReviewer(e.target.value)}>
        <option value="">—</option>{choices.map(x => <option key={x.id} value={x.id}>{x.label}</option>)}
      </select><small>{choices.length ? c('noSelf') : directory.error ? c('memberLoadError') : c('noEligible')}</small></label>}
    </fieldset>
    {error && <Note kind="err">{error}</Note>}
    {recover && <div className="flex flex-wrap items-center gap-2"><code className="break-all">{recover}</code>
      <button disabled={busy} className="btn-quiet" onClick={() => void lookup()}>{w('lookup')}</button></div>}
    {!preview && !recover && <button disabled={busy || !valid} onClick={() => void run(false)} className="btn-primary">{busy ? t.common.connecting : c('impact')}</button>}
    {preview?.yaml && preview.base_yaml && <RuleDiff before={preview.base_yaml} after={preview.yaml}
      inherited={!!watch?.mandatory_rules.length && watch.source === 'file'}/>}
    {preview?.report && <>
      <p>{fill(c('sample'), { days: preview.window_days || 7, n: preview.report.replayed + Object.values(preview.report.skipped || {}).reduce((a,b)=>a+b,0), ok: preview.report.replayed })}</p>
      <ReportView report={preview.report} tenant={tenant}/>
      {target && action.can_release && preview.handoff_id && <>
        <code className="block break-all text-xs">{preview.handoff_id}</code>
        <label className="block"><input type="checkbox" checked={confirmed} disabled={busy} onChange={e => setConfirmed(e.target.checked)}/> {w('verify')}</label>
      </>}
      {action.can_release && preview.preview_id && <button className="btn-primary" disabled={busy || (!!target && !confirmed)} onClick={() => void run(true)}>{c('draftNext')}</button>}
    </>}
    {rep && <>
      <p>{fill(c('sample'), { days: rep.window_days || 7, n: rep.total_samples, ok: rep.replayed_samples })}</p>
      <p>{W.metrics.alertsAdded}: {rep.alerts_added} · {W.metrics.businessChanged}: {rep.business_decisions_changed} · {W.metrics.evalErrors}: {rep.evaluation_errors}</p>
      {!rep.replayed_samples ? <Note kind="warn">{t.releases.report.nothing}</Note> : !rep.alerts_added && <p>{c('noNewAlerts')}</p>}
      <p>{c('noDelivery')} {c('grouped')}</p>
      {Object.entries(rep.skipped_samples || {}).map(([k,v]) => <p key={k}>{W.metrics.skipped} · {k}: {v}</p>)}
      {!!rep.cases?.length && <details><summary>{c('impact')}</summary>{rep.cases.filter(x=>x.changed).map((x,i) => <p key={i}>{x.case} · {x.added?.map(h=>h.watch_name).join(', ')}</p>)}</details>}
      {target ? <>
        {findings.map(x => <p key={x}>{W.findingLabels[x] || x}</p>)}
        <p>{w('previewWatch')} <Link className="btn-link" to={'/policies?' + new URLSearchParams({tool,track:'watches'})}>{W.watchTrack} →</Link></p>
      </> : <>
      {findings.map(x => <label key={x} className="block"><input type="checkbox" checked={ack.includes(x)} onChange={e=>setAck(e.target.checked ? [...ack,x] : ack.filter(y=>y!==x))}/> {W.findingLabels[x] || x}</label>)}
      <label className="block">{W.publishReasonLabel}<input className="input" value={reason} onChange={e=>setReason(e.target.value)}/></label>
      <button disabled={busy || !canPublish} className="btn-primary" onClick={()=>void run(true)}>{W.publishBtn}</button>
      </>}
    </>}
  </section>;
}
