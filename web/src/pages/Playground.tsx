import { ArrowRight, Check, ChevronDown, Loader2, RotateCcw, Terminal } from 'lucide-react';
import { useRef, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { demoLaunch, recommendation } from '../demoLaunch';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { useI18n } from '../i18n';
import { Art, FlowSchematic, type ArtName } from '../components/art';
import { ActionInspector, LiveLedger } from '../components/Inspector';
import { Note, PageHead } from '../components/ui';
import './playground.css';

function Guide({ isEngineering }: { isEngineering: boolean }) {
  const { guide } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const done = [!!guide.id, guide.approved, guide.inspected];
  const count = done.filter(Boolean).length;
  const query = '?action_id=' + encodeURIComponent(guide.id);
  const steps = isEngineering
    ? [P.tourEngStep1, P.tourEngStep2, P.tourEngStep3]
    : [P.tourComStep1, P.tourComStep2, P.tourComStep3];
  if (count === 0 || count === done.length) return null;

  return (
    <section aria-label={P.tourTitle}>
      <ol className="swiss-matrix md:grid-cols-3">
        {steps.map((label, i) => {
          const now = count === i;
          return (
            <li
              key={i}
              aria-current={now ? 'step' : undefined}
              className={`relative flex items-center gap-2.5 bg-white px-3.5 py-2.5 text-xs ${
                now
                  ? 'font-medium text-slate-900 before:absolute before:inset-y-0 before:left-0 before:w-[2px] before:bg-accent-600 before:content-[""]'
                  : 'text-slate-600'
              }`}
            >
              <span
                className={`grid h-5 w-5 shrink-0 place-items-center rounded-[4px] border font-mono text-[11px] font-semibold ${
                  done[i]
                    ? 'border-border bg-[#fafafa] text-[#16a34a]'
                    : now
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-border bg-white text-slate-500'
                }`}
              >
                {done[i] ? <Check className="h-3.5 w-3.5" aria-label={P.completedAria} /> : `0${i + 1}`}
              </span>
              {i === 1 && !guide.approved ? (
                <Link className="underline decoration-slate-300 underline-offset-4 hover:text-slate-900 hover:decoration-slate-900" to={'/inbox' + query}>{label}</Link>
              ) : i === 2 && guide.approved ? (
                <span>
                  <Link className="underline decoration-slate-300 underline-offset-4 hover:text-slate-900 hover:decoration-slate-900" to={'/audit' + query}>{label}</Link>
                  {!isEngineering && <> <Link className="underline decoration-slate-300 underline-offset-4 hover:text-slate-900" to="/policies">{P.orReplay400}</Link></>}
                </span>
              ) : (
                <span>{label}</span>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

// Website .pill grammar: pure white surface + 1px hairline border + 6px status dot.
const TAG_DOTS: Record<string, string> = {
  ALLOW: '#16a34a',
  DENY: '#dc2626',
  APPROVE: '#d97706',
  QUARANTINE: '#7c3aed',
  UNKNOWN: '#d97706',
  '404': '#2563eb',
  '409': '#dc2626',
};

function Scenarios({ onRun, isEngineering }: { onRun: (id: string) => void; isEngineering: boolean }) {
  const { run, active, busy, reset } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const S = P.scenarios;
  const selected = active || run?.scenario;
  const [expanded, setExpanded] = useState(false);

  const basics: { id: string; title: string; text: string; art: ArtName; tag: string; variants?: [string, string][] }[] = isEngineering
    ? [
        { id: 'sql_staging_allow', title: S.sql_staging_allow_title, text: S.sql_staging_allow_text, art: 'allowed', tag: 'ALLOW' },
        {
          id: 'sql_bypass_subquery_deny',
          title: S.sql_bypass_subquery_deny_title,
          text: S.sql_bypass_subquery_deny_text,
          art: 'blocked',
          tag: 'DENY',
          variants: [
            ['sql_bypass_cte_deny', S.sql_bypass_cte_variant],
            ['sql_bypass_for_update_deny', S.sql_bypass_for_update_variant],
          ],
        },
        { id: 'ci_merge_pr_412', title: S.ci_merge_pr_412_title, text: S.ci_merge_pr_412_text, art: 'gate', tag: 'APPROVE' },
      ]
    : [
        { id: 'allow_refund', title: S.allow_refund_title, text: S.allow_refund_text, art: 'allowed', tag: 'ALLOW' },
        {
          id: 'prompt_injection_deny',
          title: S.prompt_injection_deny_title,
          text: S.prompt_injection_deny_text,
          art: 'blocked',
          tag: 'DENY',
          variants: [['spoofed_identity_rejected', S.spoofed_identity_variant]],
        },
        { id: 'pending_approval', title: S.pending_approval_title, text: S.pending_approval_text, art: 'gate', tag: 'APPROVE' },
      ];

  const advanced: { id: string; title: string; art: ArtName; tag: string; variants?: [string, string][] }[] = isEngineering
    ? [
        { id: 'sql_prod_approve', title: S.sql_prod_approve_title, art: 'database', tag: 'APPROVE' },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, art: 'held', tag: '404' },
      ]
    : [
        { id: 'dual_approval', title: S.dual_approval_title, art: 'handover', tag: 'APPROVE' },
        { id: 'if_match_conflict', title: S.if_match_conflict_title, art: 'records', tag: '409' },
        { id: 'downstream_timeout_unknown', title: S.downstream_timeout_unknown_title, art: 'unknown', tag: 'UNKNOWN' },
        { id: 'frequency_quarantine', title: S.frequency_quarantine_title, art: 'frequent', tag: 'QUARANTINE' },
        {
          id: 'settlement_partial_allow',
          title: S.settlement_partial_allow_title,
          art: 'settlement',
          tag: 'ALLOW',
          variants: [['settlement_overdraw_deny', S.settlement_overdraw_variant]],
        },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, art: 'held', tag: '404' },
      ];

  const control = (id: string) => ({
    onClick: () => onRun(id), disabled: busy, 'aria-pressed': selected === id, 'data-scenario': id,
  });

  const groupBox = (id: string, variants?: [string, string][]) => {
    const groupSelected = selected === id || !!variants?.some(([vid]) => selected === vid);
    return `overflow-hidden rounded-[5px] border bg-white transition ${groupSelected ? 'border-slate-900' : 'border-border hover:border-slate-400'}`;
  };
  const mainBtn = (id: string) =>
    `relative flex w-full items-start gap-2.5 px-3 py-2.5 text-left transition-colors disabled:cursor-wait ${
      selected === id
        ? 'before:absolute before:inset-y-1.5 before:left-0 before:w-[2px] before:bg-accent-600 before:content-[""]'
        : 'hover:bg-[#fafafa]/60'
    }`;
  const variantList = (variants?: [string, string][]) =>
    variants && variants.length > 0 ? (
      <div className="divide-y divide-border/80 border-t border-border bg-[#fafafa]">
        {variants.map(([vid, label]) => (
          <button
            key={vid}
            type="button"
            title={label}
            {...control(vid)}
            className={`relative flex w-full items-center gap-1.5 px-3 py-1.5 pl-9 text-left font-mono text-[11px] transition-colors disabled:cursor-wait ${
              selected === vid
                ? 'bg-white font-semibold text-slate-900 before:absolute before:inset-y-1 before:left-0 before:w-[2px] before:bg-accent-600 before:content-[""]'
                : 'text-slate-600 hover:bg-white hover:text-slate-900'
            }`}
          >
            <span className="shrink-0 text-slate-400" aria-hidden="true">↳</span>
            <span className="min-w-0 flex-1 break-words">{label}</span>
          </button>
        ))}
      </div>
    ) : null;
  const end = (id: string, tag: string) => active === id
    ? <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-600 motion-safe:animate-spin" aria-hidden="true" />
    : (
      <span className="inline-flex shrink-0 items-center gap-1.5 rounded-[4px] border border-border bg-white px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800">
        <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: TAG_DOTS[tag] || '#a1a1aa' }} aria-hidden="true" />
        {tag}
      </span>
    );

  return (
    <section className="card overflow-hidden">
      <div className="card-head">
        <h2 className="card-title">{P.startHere}</h2>
        <button type="button" className="btn-quiet !min-h-7 !px-2.5 !py-1 !text-xs" disabled={busy} onClick={() => void reset()}>
          <RotateCcw className={`h-3.5 w-3.5 ${active === 'reset' ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{P.resetDemo}
        </button>
      </div>
      <div className="space-y-2 p-2.5">
        {basics.map(({ id, title, text, art, tag, variants }) => (
          <div key={id} className={groupBox(id, variants)}>
            <button type="button" {...control(id)} className={mainBtn(id)}>
              <Art name={art} className="mt-0.5 h-6 w-6" />
              <span className="min-w-0 flex-1">
                <span className="flex items-start justify-between gap-2">
                  <span className="text-[13px] font-semibold leading-snug text-slate-900">{title}</span>
                  {end(id, tag)}
                </span>
                <span className="mt-0.5 line-clamp-2 block text-xs text-slate-500">{text}</span>
              </span>
            </button>
            {variantList(variants)}
          </div>
        ))}
      </div>
      <div className="border-t border-border bg-[#fafafa] text-xs font-medium text-slate-600">
        <button type="button" className="flex w-full items-center justify-between px-3.5 py-3 xl:hidden"
          aria-expanded={expanded} aria-controls="more-scenarios" onClick={() => setExpanded(v => !v)}>
          {P.advancedEdgeCases} ({advanced.length})
          <ChevronDown className={`h-4 w-4 ${expanded ? 'rotate-180' : ''}`} aria-hidden="true" />
        </button>
        <div className="hidden px-3.5 py-2 font-mono uppercase tracking-wide xl:block">{P.advancedEdgeCases}</div>
      </div>
      <div id="more-scenarios" className={`space-y-1.5 p-2.5 ${expanded ? '' : 'hidden xl:block'}`}>
        {advanced.map(({ id, title, art, tag, variants }) => (
          <div key={id} className={groupBox(id, variants)}>
            <button type="button" {...control(id)} className={mainBtn(id)}>
              <Art name={art} className="h-5 w-5" />
              <span className="min-w-0 flex-1 text-xs font-medium text-slate-900">{title}</span>
              {end(id, tag)}
            </button>
            {variantList(variants)}
          </div>
        ))}
      </div>
    </section>
  );
}

export function Playground() {
  const { meta } = useAuth();
  const { trigger, error, run, active } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const inspector = useRef<HTMLDivElement>(null);
  const isEngineering = (meta?.demo_workspace || 'tenant_engineering') === 'tenant_engineering';

  const onRun = async (id: string) => {
    await trigger(id);
    if (window.matchMedia('(max-width: 1279px)').matches) inspector.current?.scrollIntoView({ block: 'start' });
  };

  const location = useLocation();
  const launch = isLive ? demoLaunch('#' + location.pathname + location.search) : undefined;
  const first = recommendation(P, isEngineering, launch);

  return (
    <div className="space-y-3">
      <PageHead title={`${P.titlePrefix} ${isEngineering ? t.workspaces.engineeringFull : t.workspaces.commerceFull}`} />
      <Guide isEngineering={isEngineering} />
      <div className="lab-stage">
        <Scenarios key={meta?.demo_workspace} onRun={onRun} isEngineering={isEngineering} />
        <div ref={inspector} className="min-w-0 scroll-mt-3 space-y-3 sm:scroll-mt-40 xl:scroll-mt-20 max-xl:order-first">
          {error && <Note kind="err">{error}</Note>}
          <section className="card overflow-hidden" aria-live="polite" aria-busy={!!active}>
            <div className="card-head">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-slate-900" aria-hidden="true" />
                <h2 className="card-title">{P.actionInspector}</h2>
                <span className="hidden font-mono text-xs text-slate-500 sm:inline">
                  sandbox://action-firewall/{isEngineering ? 'engineering' : 'payments'}
                </span>
              </div>
              {(active || run) && (
                <span className="font-mono text-xs text-slate-500">
                  {active ? P.working : `${run!.steps.length} ${P.submittedSuffix}`}
                </span>
              )}
            </div>
            {run ? (
              <div className="pt-4">
                <ActionInspector run={run} />
              </div>
            ) : (
              <div className="bg-dots space-y-5 p-4 sm:p-6">
                <div className="flex flex-wrap items-end justify-between gap-4 border-border xl:border-b xl:pb-5">
                  <div className="min-w-0 max-w-2xl">
                    <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                      <span className="h-1.5 w-1.5 rounded-full bg-accent-600" aria-hidden="true" />
                      {isEngineering ? 'tenant_engineering' : 'tenant_commerce'}
                    </span>
                    <h3 className="mt-2.5 text-lg font-semibold tracking-[-0.025em] text-slate-900 sm:text-xl">{first.title}</h3>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{first.body}</p>
                  </div>
                  <button className="btn-primary shrink-0" disabled={!!active} onClick={() => onRun(first.id)}>
                    {first.cta}
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
                <div className="hidden xl:block"><FlowSchematic mode={isEngineering ? 'engineering' : 'commerce'} /></div>
              </div>
            )}
          </section>
        </div>
        <LiveLedger initialTarget={first.target} />
      </div>
    </div>
  );
}
