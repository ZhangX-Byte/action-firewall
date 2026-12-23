import { ArrowRight, Check, Loader2, RotateCcw } from 'lucide-react';
import { useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { useI18n } from '../i18n';
import { Art, type ArtName } from '../components/art';
import { ActionInspector, LiveLedger } from '../components/Inspector';
import { Note, PageHead } from '../components/ui';
import './playground.css';

// What comes next, while the first scenario is under way: before that its own button says
// it, afterwards there is nothing left to do.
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
    <section className="card flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2" aria-label={P.tourTitle}>
        <ol className="grid min-w-0 flex-1 basis-full gap-2 md:grid-cols-3 xl:basis-0">
          {steps.map((label, i) => {
            const now = count === i;
            return (
              <li key={i} aria-current={now ? 'step' : undefined}
                className={`flex items-center gap-2 rounded-lg px-3 py-1.5 ${now ? 'bg-accent-100 font-bold text-accent-900' : 'bg-slate-50 text-slate-700'}`}>
                <span className={`grid h-5 w-5 shrink-0 place-items-center rounded-full text-xs font-semibold ${done[i] ? 'bg-emerald-600 text-white' : now ? 'bg-accent-600 text-white' : 'bg-slate-200 text-slate-600'}`}>
                  {done[i] ? <Check className="h-3.5 w-3.5" aria-label={P.completedAria} /> : i + 1}
                </span>
                {i === 1 && !guide.approved ? <Link className="underline underline-offset-4" to={'/inbox' + query}>{label}</Link>
                  : i === 2 && guide.approved ? <span><Link className="underline underline-offset-4" to={'/audit' + query}>{label}</Link>{!isEngineering && <> <Link className="underline underline-offset-4" to="/policies">{P.orReplay400}</Link></>}</span>
                  : <span>{label}</span>}
              </li>
            );
          })}
        </ol>
    </section>
  );
}

function Scenarios({ onRun, isEngineering }: { onRun: (id: string) => void; isEngineering: boolean }) {
  const { run, active, busy, reset } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const S = P.scenarios;
  const selected = active || run?.scenario;

  const basics: { id: string; title: string; text: string; art: ArtName }[] = isEngineering
    ? [
        { id: 'sql_staging_allow', title: S.sql_staging_allow_title, text: S.sql_staging_allow_text, art: 'allowed' },
        { id: 'sql_bypass_subquery_deny', title: S.sql_bypass_subquery_deny_title, text: S.sql_bypass_subquery_deny_text, art: 'blocked' },
        { id: 'ci_merge_pr_412', title: S.ci_merge_pr_412_title, text: S.ci_merge_pr_412_text, art: 'gate' },
      ]
    : [
        { id: 'allow_refund', title: S.allow_refund_title, text: S.allow_refund_text, art: 'allowed' },
        { id: 'prompt_injection_deny', title: S.prompt_injection_deny_title, text: S.prompt_injection_deny_text, art: 'blocked' },
        { id: 'pending_approval', title: S.pending_approval_title, text: S.pending_approval_text, art: 'gate' },
      ];

  const advanced: { id: string; title: string; art: ArtName }[] = isEngineering
    ? [
        { id: 'sql_prod_approve', title: S.sql_prod_approve_title, art: 'database' },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, art: 'held' },
      ]
    : [
        { id: 'dual_approval', title: S.dual_approval_title, art: 'handover' },
        { id: 'if_match_conflict', title: S.if_match_conflict_title, art: 'records' },
        { id: 'downstream_timeout_unknown', title: S.downstream_timeout_unknown_title, art: 'unknown' },
        { id: 'frequency_quarantine', title: S.frequency_quarantine_title, art: 'frequent' },
        { id: 'settlement_partial_allow', title: S.settlement_partial_allow_title, art: 'settlement' },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, art: 'held' },
      ];

  const control = (id: string) => ({
    onClick: () => onRun(id), disabled: busy, 'aria-pressed': selected === id, 'data-scenario': id,
  });

  const row = (id: string) => `flex w-full items-center gap-2.5 px-2.5 py-1.5 text-left disabled:cursor-wait ${selected === id ? 'pick-on' : 'pick'}`;
  const variant = (id: string, label: string) => (
    <button key={id} {...control(id)} className={`block w-full rounded-lg py-0.5 pl-[3.25rem] pr-3 text-left text-sm transition-colors ${selected === id ? 'bg-accent-100 font-semibold text-accent-800' : 'text-accent-700 hover:underline'}`}>{label}</button>
  );
  const end = (id: string) => active === id
    ? <Loader2 className="h-4 w-4 shrink-0 text-accent-600 motion-safe:animate-spin" aria-hidden="true" />
    : null;
  const tile = (art: ArtName, size: string) => <span className={`tile ${size}`}><Art name={art} className="h-[84%] w-[84%]" /></span>;

  return (
    <section className="card p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 pl-1.5"><h2 className="card-title">{P.startHere}</h2>
        <button type="button" className="btn-quiet" disabled={busy} onClick={() => void reset()}>
          <RotateCcw className={`h-4 w-4 ${active === 'reset' ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{P.resetDemo}
        </button>
      </div>
      <div className="space-y-1.5">
        {basics.map(({ id, title, text, art }) => (
          <div key={id}>
            <button {...control(id)} className={row(id)}>
              {tile(art, 'h-8 w-8')}
              <span className="min-w-0 flex-1">
                <span className="block font-bold text-slate-900">{title}</span>
                <span className="line-clamp-2 text-xs text-slate-600">{text}</span>
              </span>
              {end(id)}
            </button>
            {id === 'sql_bypass_subquery_deny' && <>{variant('sql_bypass_cte_deny', S.sql_bypass_cte_variant)}{variant('sql_bypass_for_update_deny', S.sql_bypass_for_update_variant)}</>}
            {id === 'prompt_injection_deny' && variant('spoofed_identity_rejected', S.spoofed_identity_variant)}
          </div>
        ))}
      </div>
      <h3 className="px-1.5 pb-1.5 pt-2.5 font-bold text-slate-900">{P.advancedEdgeCases}</h3>
      <div className="space-y-1.5">
        {advanced.map(({ id, title, art }) => (
          <div key={id}>
            <button {...control(id)} className={row(id)}>
              {tile(art, 'h-6 w-6 !rounded-lg')}
              <span className="min-w-0 flex-1 text-sm font-semibold text-slate-900">{title}</span>
              {end(id)}
            </button>
            {id === 'settlement_partial_allow' && variant('settlement_overdraw_deny', S.settlement_overdraw_variant)}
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

  const first = isEngineering
    ? { id: 'ci_merge_pr_412', title: P.suggestedEngTitle, body: P.suggestedEngBody, cta: P.suggestedEngCta }
    : { id: 'pending_approval', title: P.suggestedComTitle, body: P.suggestedComBody, cta: P.suggestedComCta };

  return (
    <div className="space-y-3">
      <PageHead title={`${P.titlePrefix} ${isEngineering ? t.workspaces.engineeringFull : t.workspaces.commerceFull}`} />
      <Guide isEngineering={isEngineering} />
      <div className="lab-stage">
        <Scenarios onRun={onRun} isEngineering={isEngineering} />
        <div ref={inspector} className="min-w-0 scroll-mt-28 space-y-3">
          {error && <Note kind="err">{error}</Note>}
          <section className="card" aria-live="polite" aria-busy={!!active}>
            <div className="card-head"><h2 className="card-title">{P.actionInspector}</h2>{(active || run) && <span className="text-slate-600">{active ? P.working : `${run!.steps.length} ${P.submittedSuffix}`}</span>}</div>
            {run ? <ActionInspector run={run} /> : (
              <div className="px-4 pb-4">
                <div className="flex flex-col-reverse gap-x-6 gap-y-3 md:flex-row md:items-center">
                  <div className="min-w-0 flex-1">
                    <h3 className="text-xl font-extrabold text-slate-900">{first.title}</h3>
                    <p className="mt-1 text-slate-700">{first.body}</p>
                    <button className="btn-primary mt-3" disabled={!!active} onClick={() => onRun(first.id)}>{first.cta}<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
                  </div>
                  {/* The whole picture, never a part of it. */}
                  {isEngineering
                    ? <Art name="heroCode" className="h-44 w-auto self-center rounded-xl 2xl:h-52" />
                    : <Art name="stage" className="h-auto w-full rounded-xl md:w-[54%]" />}
                </div>
              </div>
            )}
          </section>
        </div>
        <LiveLedger />
      </div>
    </div>
  );
}
