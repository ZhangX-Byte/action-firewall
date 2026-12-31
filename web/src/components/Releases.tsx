import { Check, CheckCircle2, Info, Link2, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { explainReleaseError } from '../i18n/explain';
import { findLiveHit, nextSteps, obstacle, PATH, reasonRequired, sharedWithOthers, validationTooOld, type MatchProgress, type ReleaseStep } from '../releases';
import type { ActivePolicy, PolicyActivation, PolicyRelease, ReleaseState, ShadowCount, WaitingActions } from '../types';
import { usePolling } from '../usePolling';
import { HEADING, word } from './Checks';
import { ReportView, ShadowView } from './ReleaseReport';
import { RuleDiff } from './RuleDiff';
import { CopyHash, Section, formatTime } from './ui';

const PRIMARY = 'btn-primary';
const SECONDARY = 'btn-quiet';
const DANGER = 'btn-danger';

const BADGE_DOT: Record<ReleaseState, string> = {
  DRAFT: '#a1a1aa',
  VALIDATED: '#2563eb',
  SHADOW: '#2563eb',
  APPROVED: '#d97706',
  ACTIVE: '#16a34a',
  RETIRED: '#a1a1aa',
  REJECTED: '#dc2626',
};

function ReleaseBadge({ state }: { state: ReleaseState }) {
  const { t } = useI18n();
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: BADGE_DOT[state] || BADGE_DOT.DRAFT }} />
      {word(t.releases.states, state)}
    </span>
  );
}

function CopyLink() {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const Icon = copied ? Check : Link2;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // the address bar has it as well
    }
  };
  return (
    <button type="button" onClick={() => void copy()} className={SECONDARY}>
      <Icon className="h-4 w-4" aria-hidden="true" /><span role="status">{copied ? t.releases.linkCopied : t.releases.copyLink}</span>
    </button>
  );
}

// What becomes of the actions that wait, if this release replaces the policy in use.
function Affected({ release, policy, waiting }: { release: PolicyRelease; policy: ActivePolicy; waiting?: WaitingActions }) {
  const { t } = useI18n();
  const c = useCatalog();
  const R = t.releases;
  // The page shows the version of the file while the release in use does not fit.
  if (!policy.unavailable && release.policy_version === policy.policy_version) return <p>{R.waitingSame}</p>;
  const total = waiting && waiting.pending + waiting.permitted + waiting.quarantined;
  const lines: [number, string][] = waiting ? [[waiting.pending, R.waitingPending], [waiting.permitted, R.waitingPermitted], [waiting.quarantined, R.waitingQuarantined]] : [];
  return (
    <div className="space-y-1">
      {total === undefined ? <p>{R.waitingUnknown}</p> : total === 0 ? <p>{R.waitingNone}</p> : (
        <>
          <p className="font-medium text-slate-900">{fill(R.waitingTitle, { n: total })}</p>
          <ul className="list-disc space-y-0.5 pl-4">{lines.filter(([n]) => n > 0).map(([n, text]) => <li key={text}>{fill(text, { n })}</li>)}</ul>
        </>
      )}
      {sharedWithOthers(policy) && <p>{R.waitingOthers}</p>}
      {policy.policy_scope !== 'workspace' && !sharedWithOthers(policy) && <p>{c('scopeUnknown')}</p>}
    </div>
  );
}

export interface StepInput {
  reason?: string;
  acknowledged_report?: string;
}

interface StepsProps {
  release: PolicyRelease;
  policy: ActivePolicy;
  me: string;
  waiting?: WaitingActions;
  shadowing?: string;
  busy: boolean;
  now?: number;
  initial?: ReleaseStep;
  onStep: (step: ReleaseStep, input: StepInput) => void;
}

// These ask for more before they are sent.
const ASKS: ReleaseStep[] = ['approve', 'reject', 'activate', 'rollback'];

const replacesRules = (step: ReleaseStep) => step === 'activate' || step === 'rollback';

const focusOnMount = (el: HTMLElement | null) => el?.focus();

// Has to get another key for another revision or activation, so that nothing is
// acknowledged or replaced that was not shown.
export function ReleaseSteps({ release, policy, me, waiting, shadowing, busy, now = Date.now(), initial, onStep }: StepsProps) {
  const { t } = useI18n();
  const R = t.releases;
  const [open, setOpen] = useState<ReleaseStep | undefined>(initial);
  const [reason, setReason] = useState('');
  const [accepted, setAccepted] = useState<string[]>([]);
  const steps = nextSteps(release);
  if (!steps.length) return null;
  const findings = release.findings || [];
  const findingText: Record<string, string> = {
    LOOSENED: fill(R.ackLoosened, { n: release.report?.loosened.total ?? 0 }),
    RULES_LOOSENED: R.ackRules,
    PARTIAL: R.ackPartial,
    NOTHING_REPLAYED: R.ackNothing,
  };
  const show = (step?: ReleaseStep) => {
    setOpen(step);
    setReason('');
    setAccepted([]);
  };
  const confirm = (step: ReleaseStep) => onStep(step, {
    ...(reason.trim() && { reason: reason.trim() }),
    ...(step === 'approve' && { acknowledged_report: release.report_hash }),
  });
  const total = waiting && waiting.pending + waiting.permitted + waiting.quarantined;
  return (
    <section>
      <h4 className={HEADING}>{R.stepsTitle}</h4>
      {!steps.some(replacesRules) && <p className="mt-1 text-slate-500">{fill(R.waitingUnchanged, { n: total ?? '—' })}</p>}
      <ul className="mt-2 divide-y divide-border rounded-[5px] border border-border">
        {steps.map((step, i) => {
          const { button, effect } = R.steps[step];
          const label = step === 'validate' && release.state !== 'DRAFT' ? R.validateAgain : button;
          const inTheWay = obstacle(step, release, policy, me, shadowing);
          const replaces = replacesRules(step);
          const mustSay = reasonRequired(step, release.state);
          const look = step === 'reject' ? DANGER : i === 0 ? PRIMARY : SECONDARY;
          const ready = !busy && !inTheWay && (!mustSay || !!reason.trim()) && (step !== 'approve' || findings.every((f) => accepted.includes(f)));
          return (
            <li key={step} className="space-y-1.5 px-3 py-2.5 text-sm text-slate-600">
              {open === step && !inTheWay ? <strong className="block font-semibold text-slate-900">{label}</strong> : (
                <div className="flex flex-wrap gap-2">
                  <button type="button" disabled={busy || !!inTheWay} aria-describedby={`effect-${step}${inTheWay ? ` obstacle-${step}` : ''}`}
                    aria-expanded={ASKS.includes(step) ? false : undefined} onClick={() => (ASKS.includes(step) ? show(step) : confirm(step))} className={look}>
                    {label}
                  </button>
                  {inTheWay === 'sameAuthor' && <CopyLink />}
                </div>
              )}
              <p id={`effect-${step}`}>
                {fill(effect, { tool: release.tool })}
                {step === 'validate' && release.state === 'APPROVED' && ` ${R.validateTakesBack}`}
              </p>
              {replaces && <Affected release={release} policy={policy} waiting={waiting} />}
              {inTheWay && (
                <p id={`obstacle-${step}`} className="flex items-start gap-2 rounded-[5px] border border-border border-l-2 border-l-[#d97706] bg-[#fafafa] px-3 py-2 text-slate-800">
                  <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" /><span className="min-w-0 [overflow-wrap:anywhere]">{fill(R.obstacles[inTheWay], { id: shadowing || '' })}</span>
                </p>
              )}
              {step === 'approve' && !inTheWay && validationTooOld(release, now) && <p className="font-medium text-amber-900">{R.tooOld}</p>}
              {open === step && !inTheWay && (
                <div role="group" aria-label={label} tabIndex={-1} ref={focusOnMount} className="space-y-2 rounded-[5px] border border-border bg-[#fafafa] p-3">
                  {replaces && <p className="font-semibold text-slate-900">{R.confirmActivate}</p>}
                  {step === 'approve' && findings.map((f) => (
                    <label key={f} className="flex cursor-pointer items-start gap-2 text-slate-900">
                      <input type="checkbox" className="mt-0.5 accent-accent-600" checked={accepted.includes(f)}
                        onChange={(e) => setAccepted(e.target.checked ? [...accepted, f] : accepted.filter((x) => x !== f))} />
                      <span>{findingText[f] || fill(R.ackOther, { code: f })}</span>
                    </label>
                  ))}
                  <label className="block">
                    {step === 'approve' && mustSay && <span className="mb-1 block text-slate-700">{R.skipShadow}</span>}
                    <span className="label">{mustSay ? R.reasonLabel : R.reasonOptional}</span>
                    <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={512} required={mustSay} aria-describedby={`reason-${step}`}
                      className="input" />
                    <span id={`reason-${step}`} className="mt-1 block text-xs text-slate-500">{R.reasonHint}</span>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" disabled={!ready} onClick={() => confirm(step)} className={step === 'reject' ? DANGER : PRIMARY}>{step === 'activate' ? R.confirmBtn : label}</button>
                    <button type="button" disabled={busy} onClick={() => show()} className={SECONDARY}>{t.common.cancel}</button>
                  </div>
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Path({ state }: { state: ReleaseState }) {
  const { t } = useI18n();
  const at = PATH.indexOf(state);
  if (at < 0) return null;
  return (
    <ol aria-label={t.releases.pathAria} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1 text-sm">
      {PATH.map((s, i) => (
        <li key={s} aria-current={i === at ? 'step' : undefined}
          className={`inline-flex items-center gap-1 ${i === at ? 'font-semibold text-accent-700' : i < at ? 'text-slate-600' : 'text-slate-500'}`}>
          {i > 0 && <span aria-hidden="true" className="mr-0.5 text-slate-300">›</span>}
          {i < at && <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />}
          {t.releases.states[s]}
        </li>
      ))}
    </ol>
  );
}

export function ActivationHistory({ items, policy, nameOf = (id) => id, onSelect }: { items: PolicyActivation[]; policy: ActivePolicy; nameOf?: (id: string) => string; onSelect: (id: string) => void }) {
  const { t } = useI18n();
  const R = t.releases;
  if (!items.length) return null;
  return (
    <Section title={R.historyTitle}>
      <div className="overflow-x-auto rounded-[5px] border border-border bg-white">
        <table className="w-full min-w-[32rem] text-left text-sm">
          <thead className="border-b border-border bg-[#fafafa] font-mono text-[11px] font-medium uppercase tracking-[0.05em] text-slate-500">
            <tr>{[R.colSeq, R.colPolicy, R.colTime, R.colPerson, R.colReason].map((label) => <th key={label} className="px-3 py-2">{label}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-border">
            {items.map((a) => (
              <tr key={a.seq}>
                <td className="px-3 py-2">{a.seq}</td>
                <td className="px-3 py-2">
                  {a.release_id
                    ? <button type="button" onClick={() => onSelect(a.release_id!)} className="btn-link whitespace-nowrap" title={a.release_id}>{nameOf(a.release_id)}</button>
                    : R.policyFile}
                  {a.seq === policy.seq && <span className="ml-1.5 whitespace-nowrap font-medium text-emerald-700">{R.inUse}</span>}
                </td>
                <td className="whitespace-nowrap px-3 py-2">{formatTime(a.activated_at)}</td>
                <td className="px-3 py-2">{a.activated_by}</td>
                <td className="min-w-40 px-3 py-2 text-slate-700">{a.reason || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

interface Props {
  policy: ActivePolicy;
  selected: string;
  savedId?: string; // a draft that the editor has just stored
  onSelect: (id: string) => void;
  onWrite: (yaml?: string) => void;
  onActivated: () => Promise<void>;
}

interface Shown {
  tool: string;
  list: { total: number; items: PolicyRelease[]; activations?: PolicyActivation[] };
  shadowing?: string; // the release in SHADOW, which the list may not reach
  waiting?: WaitingActions;
  detail?: { release: PolicyRelease; shadow_stats: ShadowCount[] };
}

const PAGE = 5;

function FirstMatch({ release, since }: { release: PolicyRelease; since: string }) {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const c = useCatalog();
  const [page, setPage] = useState<MatchProgress>();
  const [state, setState] = useState<'idle' | 'loading' | 'error'>('idle');
  const request = useRef<AbortController>();
  const tenant = meta?.approver.tenant_id || '';
  useEffect(() => {
    setPage(undefined);
    setState('idle');
    return () => request.current?.abort();
  }, [token, tenant, release.tool, release.release_id, release.policy_version, since]);
  const search = async () => {
    request.current?.abort();
    const ctrl = request.current = new AbortController();
    const prev = page?.done ? undefined : page;
    setPage(prev);
    setState('loading');
    try {
      await findLiveHit(tenant, release, since, prev?.offset || 0, ctrl.signal, offset =>
        api.audit(token, { tool: release.tool, event_type: 'action.evaluated', oldest_since: since, offset, limit: 100 }, ctrl.signal), setPage);
      if (!ctrl.signal.aborted) setState('idle');
    } catch {
      if (!ctrl.signal.aborted) setState('error');
    }
  };
  return <div aria-live="polite" className="flex flex-wrap items-center gap-2">
    {state === 'loading'
      ? <button className="btn-quiet" type="button" onClick={() => { request.current?.abort(); setState('idle'); }}>{c('cancel')}</button>
      : <button className="btn-quiet" type="button" disabled={!tenant} onClick={() => void search()}>{page && !page.done ? c('continueHits') : c('checkHits')}</button>}
    {page && !page.done && <span>{c('checkedHits').replace('{count}', String(page.offset))}</span>}
    {state === 'error' ? <span role="alert">{t.console.error}</span> : page?.done && state === 'idle' && (
      page.id ? <Link className="btn-link" to={'/records?action_id=' + encodeURIComponent(page.id)}>{c('firstHit')} →</Link> : <span>{c('noHit')}</span>
    )}
  </div>;
}

export function Releases({ policy, selected, savedId, onSelect, onWrite, onActivated }: Props) {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const R = t.releases;
  const { tool } = policy;
  const [shown, setShown] = useState<Shown>();
  const [limit, setLimit] = useState(PAGE);
  const [busy, setBusy] = useState<ReleaseStep>();
  const [notice, setNotice] = useState<{ kind: 'ok' | 'info' | 'err'; text: string; id: string }>();
  const latest = useRef(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const wantsFocus = useRef(false);

  const load = useCallback(async () => {
    const seq = ++latest.current;
    const [list, shadows, waiting, detail] = await Promise.all([
      api.releases(token, { tool, limit }),
      api.releases(token, { tool, state: 'SHADOW', limit: 1 }),
      api.waiting(token, tool).catch(() => undefined),
      selected ? api.release(token, tool, selected).catch((e) => {
        if (e instanceof ApiError && e.status === 404) return undefined; // a link to another tool
        throw e;
      }) : undefined,
    ]);
    if (seq === latest.current) setShown({ tool, list, shadowing: shadows.items[0]?.release_id, waiting, detail });
    return seq === latest.current ? detail : undefined;
  }, [token, tool, selected, limit]);

  const fail = useCallback((e: unknown) => setNotice({ kind: 'err', text: explainReleaseError(e, t, R.loadError), id: selected }), [t, R.loadError, selected]);

  useEffect(() => {
    load().catch(fail);
    return () => { latest.current++; };
  }, [load, policy.seq, policy.policy_version]);

  const current = shown?.tool === tool ? shown : undefined;
  const detail = current?.detail?.release.release_id === selected ? current.detail : undefined;
  const release = detail?.release;
  const activation = current?.list.activations?.find(a => a.seq === policy.seq && a.release_id === release?.release_id);

  useEffect(() => {
    if (!release || !wantsFocus.current) return;
    wantsFocus.current = false;
    heading.current?.focus();
  }, [release?.release_id]);

  const select = (id: string) => {
    wantsFocus.current = true;
    setNotice(undefined);
    onSelect(id);
  };
  useEffect(() => { if (savedId) wantsFocus.current = true; }, [savedId]);

  usePolling(release?.state === 'SHADOW' && !busy ? release.release_id : '', () => 10_000, async () => {
    const after = await load();
    if (release && after && after.release.revision !== release.revision) setNotice({ kind: 'info', text: R.changedMeanwhile, id: release.release_id });
  });

  const run = async (step: ReleaseStep, input: StepInput) => {
    if (!release) return;
    const id = release.release_id;
    const replaces = replacesRules(step);
    setBusy(step);
    setNotice(undefined);
    try {
      if (replaces) await api.activateRelease(token, release, step, policy.seq || 0, input);
      else await api.changeRelease(token, release, step, input);
      setNotice({ kind: 'ok', text: R.done[step], id });
    } catch (e) {
      setNotice({ kind: 'err', text: explainReleaseError(e, t, R.loadError), id });
    } finally {
      // Whatever happened, the page may show an old state.
      await Promise.all([load(), onActivated()]).catch(() => {});
      setBusy(undefined);
      // The button is gone, and what came of it is far above.
      heading.current?.focus({ preventScroll: true });
      result.current?.scrollIntoView({ block: 'nearest' });
    }
  };

  const message = notice?.id === selected ? notice : savedId && savedId === release?.release_id && release.state === 'DRAFT' ? { kind: 'ok' as const, text: R.draftSaved } : undefined;
  const items = current?.list.items || [];
  const total = current?.list.total || 0;
  // The newest comes first, and none is ever removed.
  const nameOf = (id: string) => {
    const i = items.findIndex((it) => it.release_id === id);
    return i < 0 ? R.oneVersion : fill(R.versionN, { n: total - i });
  };
  return (
    <section className="overflow-hidden card" aria-label={R.title}>
      <div className="card-head">
        <h2 className="card-title">{R.title}</h2>
        <button type="button" onClick={() => onWrite()} className={SECONDARY}>{R.newRelease}</button>
      </div>
      <div className="border-t border-border px-4 py-3">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[15rem_minmax(0,1fr)] 2xl:grid-cols-[17rem_minmax(0,1fr)]">
          <div className="min-w-0 space-y-2">
            {total > 0 && <h3 className={HEADING}>{fill(R.listTitle, { n: total })}</h3>}
            {current && !items.length && <p className="text-sm text-slate-600">{R.empty}</p>}
            {items.length > 0 && (
              <ul className="divide-y divide-border overflow-hidden rounded-[5px] border border-border bg-white">
                {items.map((it) => (
                  <li key={it.release_id}>
                    <button type="button" aria-current={it.release_id === selected} onClick={() => select(it.release_id)}
                      className={`relative w-full px-3 py-2 text-left transition-colors ${it.release_id === selected ? 'bg-[#fafafa] before:absolute before:inset-y-1.5 before:left-0 before:w-[2px] before:bg-accent-600 before:content-[""]' : 'hover:bg-[#fafafa]'}`}>
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate text-sm font-semibold text-slate-900" title={it.release_id}>{nameOf(it.release_id)}</span><ReleaseBadge state={it.state} />
                      </span>
                      <span className="mt-1 flex justify-between gap-2 text-xs text-slate-500">
                        <span className="truncate">{fill(R.by, { person: it.author })}</span><span className="shrink-0">{formatTime(it.created_at)}</span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {total > items.length && <button type="button" onClick={() => setLimit(limit + 20)} className={SECONDARY}>{R.older}</button>}
            <ActivationHistory items={current?.list.activations || []} policy={policy} nameOf={nameOf} onSelect={select} />
          </div>

          <div className="min-w-0 space-y-3 text-sm">
            <div ref={result} aria-live="polite" className="scroll-mt-20">
              {busy && <p className="flex items-center gap-2 text-slate-600"><RefreshCw className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />{R.working}</p>}
              {!busy && message && (
                <p className={`flex items-start gap-2 rounded-[5px] border border-border border-l-2 bg-[#fafafa] px-3.5 py-2.5 leading-relaxed text-slate-900 [overflow-wrap:anywhere] ${
                  message.kind === 'ok' ? 'border-l-[#16a34a]' : message.kind === 'info' ? 'border-l-[#d97706]' : 'border-l-[#dc2626]'}`}>
                  {message.kind === 'ok' ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#16a34a]" aria-hidden="true" /> : <Info className={`mt-0.5 h-4 w-4 shrink-0 ${message.kind === 'info' ? 'text-[#d97706]' : 'text-[#dc2626]'}`} aria-hidden="true" />}
                  {message.text}
                </p>
              )}
            </div>
            {current && selected && !detail && !busy && <p className="text-slate-600">{R.errors.not_found}</p>}
            {current && !selected && items.length > 0 && <p className="py-8 text-center text-slate-500">{R.select}</p>}
            {release && (
              <>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <h3 ref={heading} tabIndex={-1} className="card-title focus:outline-none">{nameOf(release.release_id)}</h3>
                      <ReleaseBadge state={release.state} />
                    </div>
                    <CopyLink />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-0.5">
                    <Path state={release.state} />
                    <p className="flex flex-wrap items-center gap-x-2 text-slate-500">
                      <span>{fill(R.by, { person: release.author })}</span><span>{formatTime(release.created_at)}</span>
                      <CopyHash value={release.release_id} />
                    </p>
                  </div>
                  <p className="leading-relaxed text-slate-800">{fill(word(R.stateHints, release.state), { person: release.reviewer || '—' })}</p>
                  {activation && release.state === 'ACTIVE' && !policy.unavailable && policy.policy_version === release.policy_version &&
                    release.report?.rules?.some(r => r.rule_id && (r.kind === 'added' || r.kind === 'changed')) &&
                    <FirstMatch key={activation.seq} release={release} since={activation.activated_at}/>}
                  {(release.reviewer || release.review_reason) && (
                    <p className="text-slate-600 [overflow-wrap:anywhere]">
                      {['ACTIVE', 'RETIRED'].includes(release.state) && release.reviewer && `${fill(R.approvedBy, { person: release.reviewer })} `}
                      {release.review_reason && fill(R.reasonGiven, { reason: release.review_reason })}
                    </p>
                  )}
                </div>
                {/* What was found out, and beside it what one can do about it. */}
                <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_18rem] 2xl:grid-cols-[minmax(0,1fr)_21rem]">
                  <div className="min-w-0 space-y-3 empty:hidden">
                    {release.yaml && policy.yaml && release.yaml !== policy.yaml && <RuleDiff before={policy.yaml} after={release.yaml}/>}
                    {release.report && (['VALIDATED', 'SHADOW', 'APPROVED'].includes(release.state)
                      ? <section><h4 className={`mb-1.5 ${HEADING}`}>{R.report.title}</h4><ReportView key={release.report_hash} report={release.report} tenant={meta?.approver.tenant_id || ''} /></section>
                      : <Section title={R.report.title}><ReportView report={release.report} tenant={meta?.approver.tenant_id || ''} /></Section>)}
                    {release.shadow_since && <ShadowView stats={detail.shadow_stats || []} since={release.shadow_since} live={release.state === 'SHADOW'} />}
                  </div>
                  <ReleaseSteps key={`${release.release_id} ${release.revision} ${policy.seq}`} release={release} policy={policy} me={meta?.approver.approver_id || ''} waiting={current?.waiting}
                  shadowing={current?.shadowing} busy={!!busy} onStep={(step, input) => void run(step, input)} />
                </div>
                <Section title={R.textTitle}>
                  <pre tabIndex={0} aria-label={R.textTitle} className="max-h-96 overflow-auto rounded-[5px] border border-border bg-[#f4f4f5] p-3 font-mono text-xs leading-relaxed text-slate-900">{release.yaml}</pre>
                  <button type="button" onClick={() => onWrite(release.yaml)} className={`mt-2 ${SECONDARY}`}>{R.useText}</button>
                </Section>
              </>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
