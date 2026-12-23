import {
  ArrowRight, BadgeCheck, Check, ChevronDown, ChevronRight, CirclePause, Clock3, Database,
  Gauge, GitPullRequest, Layers3, Loader2, Lock, RotateCcw, ShieldBan, Users, WalletCards,
} from 'lucide-react';
import { useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { useI18n } from '../i18n';
import { isLive } from '../live';
import { ActionInspector, LiveLedger } from '../components/Inspector';
import { Note, PageHead } from '../components/ui';
import './playground.css';

function Guide({ onRun, isEngineering }: { onRun: (id: string) => void; isEngineering: boolean }) {
  const { guide, busy, collapsed, setCollapsed } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const done = [!!guide.id, guide.approved, guide.inspected];
  const count = done.filter(Boolean).length;
  const query = '?action_id=' + encodeURIComponent(guide.id);
  const steps = isEngineering
    ? [P.tourEngStep1, P.tourEngStep2, P.tourEngStep3]
    : [P.tourComStep1, P.tourComStep2, P.tourComStep3];
  const firstScenario = isEngineering ? 'ci_merge_pr_412' : 'pending_approval';

  return (
    <section className="card px-5 py-4" aria-label={P.tourTitle}>
      <button className="flex items-center gap-2 text-base font-semibold" aria-expanded={!collapsed} onClick={() => setCollapsed(!collapsed)}>
        <ChevronDown className={`h-4 w-4 text-slate-500 transition-transform ${collapsed ? '-rotate-90' : ''}`} aria-hidden="true" />
        {P.tourTitle}<span className="text-sm font-normal text-slate-500">{count} / 3</span>
      </button>
      {!collapsed && (
        <ol className="mt-3 grid gap-3 md:grid-cols-3">
          {steps.map((label, i) => {
            const now = count === i;
            return (
              <li key={i} aria-current={now ? 'step' : undefined}
                className={`flex items-center gap-3 rounded-lg px-4 py-3 ${now ? 'bg-accent-50 font-medium text-accent-900' : 'bg-slate-50 text-slate-600'}`}>
                <span className={`grid h-7 w-7 shrink-0 place-items-center rounded-full text-sm font-semibold ${done[i] ? 'bg-emerald-600 text-white' : now ? 'bg-accent-600 text-white' : 'bg-slate-200 text-slate-600'}`}>
                  {done[i] ? <Check className="h-4 w-4" aria-label={P.completedAria} /> : i + 1}
                </span>
                {i === 0 && !guide.id ? <button className="text-left underline-offset-4 hover:underline" disabled={busy} onClick={() => onRun(firstScenario)}>{label}</button>
                  : i === 1 && guide.id && !guide.approved ? <Link className="underline underline-offset-4" to={'/inbox' + query}>{label}</Link>
                  : i === 2 && guide.approved ? <span><Link className="underline underline-offset-4" to={'/audit' + query}>{label}</Link>{!isEngineering && <> <Link className="underline underline-offset-4" to="/policies">{P.orReplay400}</Link></>}</span>
                  : <span>{label}</span>}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

function Scenarios({ onRun, isEngineering }: { onRun: (id: string) => void; isEngineering: boolean }) {
  const { run, active, busy } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const S = P.scenarios;
  const selected = active || run?.scenario;

  const basics = isEngineering
    ? [
        { id: 'sql_staging_allow', title: S.sql_staging_allow_title, text: S.sql_staging_allow_text, icon: BadgeCheck, color: 'bg-emerald-50 text-emerald-700' },
        { id: 'sql_bypass_subquery_deny', title: S.sql_bypass_subquery_deny_title, text: S.sql_bypass_subquery_deny_text, icon: ShieldBan, color: 'bg-rose-50 text-rose-700' },
        { id: 'ci_merge_pr_412', title: S.ci_merge_pr_412_title, text: S.ci_merge_pr_412_text, icon: GitPullRequest, color: 'bg-amber-50 text-amber-700' },
      ]
    : [
        { id: 'allow_refund', title: S.allow_refund_title, text: S.allow_refund_text, icon: BadgeCheck, color: 'bg-emerald-50 text-emerald-700' },
        { id: 'prompt_injection_deny', title: S.prompt_injection_deny_title, text: S.prompt_injection_deny_text, icon: ShieldBan, color: 'bg-rose-50 text-rose-700' },
        { id: 'pending_approval', title: S.pending_approval_title, text: S.pending_approval_text, icon: CirclePause, color: 'bg-amber-50 text-amber-700' },
      ];

  const advanced = isEngineering
    ? [
        { id: 'sql_prod_approve', title: S.sql_prod_approve_title, icon: Database },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, icon: Lock },
      ]
    : [
        { id: 'dual_approval', title: S.dual_approval_title, icon: Users },
        { id: 'if_match_conflict', title: S.if_match_conflict_title, icon: Layers3 },
        { id: 'downstream_timeout_unknown', title: S.downstream_timeout_unknown_title, icon: Clock3 },
        { id: 'frequency_quarantine', title: S.frequency_quarantine_title, icon: Gauge },
        { id: 'settlement_partial_allow', title: S.settlement_partial_allow_title, icon: WalletCards },
        { id: 'cross_tenant_probe', title: S.cross_tenant_probe_title, icon: Lock },
      ];

  const control = (id: string) => ({
    onClick: () => onRun(id), disabled: busy, 'aria-pressed': selected === id, 'data-scenario': id,
  });

  const row = (id: string) => `flex w-full items-start gap-3.5 px-5 py-4 text-left transition-colors disabled:cursor-wait ${selected === id ? 'bg-accent-50' : 'hover:bg-slate-50'}`;
  const variant = (id: string, label: string) => (
    <button key={id} {...control(id)} className={`block w-full py-2 pl-[4.4rem] pr-5 text-left text-sm transition-colors last:pb-4 ${selected === id ? 'bg-accent-50 font-medium text-accent-800' : 'text-accent-700 hover:underline'}`}>{label}</button>
  );
  const end = (id: string) => active === id
    ? <Loader2 className="mt-1 h-4 w-4 shrink-0 text-accent-600 motion-safe:animate-spin" aria-hidden="true" />
    : <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />;

  return (
    <section className="card overflow-hidden">
      <div className="card-head"><h2 className="card-title">{P.startHere}</h2><span className="text-slate-500">{P.threeScenarios}</span></div>
      <div className="divide-y divide-slate-100">
        {basics.map(({ id, title, text, icon: Icon, color }) => (
          <div key={id}>
            <button {...control(id)} className={row(id)}>
              <span className={`grid h-9 w-9 shrink-0 place-items-center rounded-lg ${color}`}><Icon className="h-5 w-5" aria-hidden="true" /></span>
              <span className="min-w-0 flex-1">
                <span className="block text-base font-medium text-slate-900">{title}</span>
                <span className="mt-0.5 block text-slate-600">{text}</span>
              </span>
              {end(id)}
            </button>
            {id === 'sql_bypass_subquery_deny' && <>{variant('sql_bypass_cte_deny', S.sql_bypass_cte_variant)}{variant('sql_bypass_for_update_deny', S.sql_bypass_for_update_variant)}</>}
            {id === 'prompt_injection_deny' && variant('spoofed_identity_rejected', S.spoofed_identity_variant)}
          </div>
        ))}
      </div>
      <h3 className="border-y border-border bg-slate-50 px-5 py-2.5 text-sm font-medium text-slate-600">{P.advancedEdgeCases}</h3>
      <div className="divide-y divide-slate-100">
        {advanced.map(({ id, title, icon: Icon }) => (
          <div key={id}>
            <button {...control(id)} className={row(id)}>
              <span className="grid h-6 w-9 shrink-0 place-items-center text-slate-500"><Icon className="h-4 w-4" aria-hidden="true" /></span>
              <span className="min-w-0 flex-1 text-slate-800">{title}</span>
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
  const { meta, switchDemoWorkspace } = useAuth();
  const { trigger, error, run, active, busy, reset } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const inspector = useRef<HTMLDivElement>(null);
  const isEngineering = (meta?.demo_workspace || 'tenant_engineering') === 'tenant_engineering';

  const onRun = async (id: string) => {
    await trigger(id);
    if (window.matchMedia('(max-width: 1279px)').matches) inspector.current?.scrollIntoView({ block: 'start' });
  };

  const first = isEngineering
    ? { id: 'ci_merge_pr_412', eyebrow: P.suggestedEngEyebrow, title: P.suggestedEngTitle, body: P.suggestedEngBody, cta: P.suggestedEngCta }
    : { id: 'pending_approval', eyebrow: P.suggestedComEyebrow, title: P.suggestedComTitle, body: P.suggestedComBody, cta: P.suggestedComCta };

  return (
    <div className="space-y-5">
      <PageHead
        title={`${P.titlePrefix} ${isEngineering ? t.workspaces.engineeringFull : t.workspaces.commerceFull}`}
        hint={isEngineering ? P.subtitleEng : P.subtitleCom}
      >
        <button type="button" disabled={!!active} className="btn-quiet" onClick={() => void switchDemoWorkspace(isEngineering ? 'tenant_commerce' : 'tenant_engineering')}>
          {P.switchToPrefix} {isEngineering ? t.workspaces.commerceFull : t.workspaces.engineeringFull}
        </button>
        <button className="btn-quiet" disabled={busy} onClick={() => void reset()}>
          <RotateCcw className={`h-4 w-4 ${active === 'reset' ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{P.resetDemo}
        </button>
      </PageHead>
      <Guide onRun={onRun} isEngineering={isEngineering} />
      <div className="lab-stage">
        <Scenarios onRun={onRun} isEngineering={isEngineering} />
        <div ref={inspector} className="min-w-0 scroll-mt-28 space-y-3">
          {error && <Note kind="err">{error}</Note>}
          <section className="card" aria-live="polite" aria-busy={!!active}>
            <div className="card-head"><h2 className="card-title">{P.actionInspector}</h2><span className="text-slate-500">{active ? P.working : run ? `${run.steps.length} ${P.submittedSuffix}` : P.ready}</span></div>
            {run ? <ActionInspector run={run} /> : (
              <div className="p-6 sm:p-8">
                <p className="font-medium text-accent-700">{first.eyebrow}</p>
                <h3 className="mt-1 text-xl font-semibold text-slate-900">{first.title}</h3>
                <p className="mt-3 max-w-[42rem] text-base text-slate-700">{first.body}</p>
                <button className="btn-primary mt-5 text-base" disabled={!!active} onClick={() => onRun(first.id)}>{first.cta}<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
                <ol className="lab-flow mt-8 border-t border-border pt-8">
                  <li><strong>{P.flowStep1Title}</strong><p className="text-slate-600">{isEngineering ? P.flowStep1Eng : P.flowStep1Com}</p></li>
                  <li><strong>{P.flowStep2Title}</strong><p className="text-slate-600">{P.flowStep2Desc}</p></li>
                  <li><strong>{P.flowStep3Title}</strong><p className="text-slate-600">{isEngineering ? P.flowStep3Eng : P.flowStep3Com}</p></li>
                </ol>
              </div>
            )}
          </section>
          <p className="text-xs text-slate-500">{P.syntheticData} {isLive ? P.modeTabOnly : meta?.storage_mode === 'mysql' ? P.modeSharedMysql : P.modeInMemory}</p>
        </div>
        <LiveLedger />
      </div>
    </div>
  );
}
