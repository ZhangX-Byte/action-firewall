import {
  ArrowRight, BadgeCheck, Check, ChevronDown, ChevronRight, CirclePause, Clock3, Database,
  Gauge, GitPullRequest, Layers3, Lock, Play, RotateCcw, ShieldBan, Users, WalletCards,
} from 'lucide-react';
import { useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { useI18n } from '../i18n';
import { isLive } from '../live';
import { ActionInspector, LiveLedger } from '../components/Inspector';
import './playground.css';

function Guide({ onRun, isEngineering }: { onRun: (id: string) => void; isEngineering: boolean }) {
  const { guide, busy, active, reset, collapsed, setCollapsed } = useDemo();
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
    <section className="lab-guide" aria-label={P.tourTitle}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button className="flex items-center gap-2 font-semibold" aria-expanded={!collapsed} onClick={() => setCollapsed(!collapsed)}>
          <ChevronDown size={16} className={collapsed ? '-rotate-90' : ''} />
          {P.tourTitle} <span className="lab-count">{count} / 3</span>
        </button>
        <button className="lab-reset" disabled={busy} onClick={() => void reset()}>
          <RotateCcw size={14} className={active === 'reset' ? 'animate-spin' : ''} />{P.resetDemo}
        </button>
      </div>
      {!collapsed && (
        <ol className="mt-3 grid gap-2 md:grid-cols-3">
          {steps.map((label, i) => (
            <li key={i} className={done[i] ? 'done' : count === i ? 'current' : ''} aria-current={count === i ? 'step' : undefined}>
              <span className="lab-number">{done[i] ? <Check size={15} aria-label={P.completedAria} /> : i + 1}</span>
              {i === 0 && !guide.id ? <button className="hover:underline" disabled={busy} onClick={() => onRun(firstScenario)}>{label} →</button>
                : i === 1 && guide.id && !guide.approved ? <Link to={'/inbox' + query}>{label} →</Link>
                : i === 2 && guide.approved ? <span><Link to={'/audit' + query}>{label}</Link>{!isEngineering && <> <Link to="/policies">{P.orReplay400}</Link></>}</span>
                : <span>{label}</span>}
            </li>
          ))}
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
        { id: 'sql_staging_allow', title: S.sql_staging_allow_title, text: S.sql_staging_allow_text, icon: BadgeCheck, color: 'green' },
        { id: 'sql_bypass_subquery_deny', title: S.sql_bypass_subquery_deny_title, text: S.sql_bypass_subquery_deny_text, icon: ShieldBan, color: 'red' },
        { id: 'ci_merge_pr_412', title: S.ci_merge_pr_412_title, text: S.ci_merge_pr_412_text, icon: GitPullRequest, color: 'gold' },
      ]
    : [
        { id: 'allow_refund', title: S.allow_refund_title, text: S.allow_refund_text, icon: BadgeCheck, color: 'green' },
        { id: 'prompt_injection_deny', title: S.prompt_injection_deny_title, text: S.prompt_injection_deny_text, icon: ShieldBan, color: 'red' },
        { id: 'pending_approval', title: S.pending_approval_title, text: S.pending_approval_text, icon: CirclePause, color: 'gold' },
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

  return (
    <section className="lab-panel">
      <h2>{P.startHere} <span className="lab-meta">{P.threeScenarios}</span></h2>
      <div className="grid gap-3 p-3">
        {basics.map(({ id, title, text, icon: Icon, color }) => (
          <div className={'scenario ' + color} key={id}>
            <button {...control(id)}>
              <span className="flex items-center gap-2"><Icon size={18} /><strong>{title}</strong><Play className="ml-auto" size={13} /></span>
              <span className="mt-1.5 block text-xs leading-relaxed text-slate-600">{text}</span>
            </button>
            {id === 'sql_bypass_subquery_deny' && (
              <div className="flex flex-col">
                <button {...control('sql_bypass_cte_deny')} className="variant">{S.sql_bypass_cte_variant}</button>
                <button {...control('sql_bypass_for_update_deny')} className="variant">{S.sql_bypass_for_update_variant}</button>
              </div>
            )}
            {id === 'prompt_injection_deny' && <button {...control('spoofed_identity_rejected')} className="variant">{S.spoofed_identity_variant}</button>}
          </div>
        ))}
      </div>
      <details className="lab-options">
        <summary>{P.advancedEdgeCases} ({advanced.length})</summary>
        {advanced.map(({ id, title, icon: Icon }) => (
          <div key={id}>
            <button {...control(id)}><Icon size={15} />{title}<ChevronRight className="ml-auto" size={14} /></button>
            {id === 'settlement_partial_allow' && <button className="variant" {...control('settlement_overdraw_deny')}>{S.settlement_overdraw_variant}</button>}
          </div>
        ))}
      </details>
    </section>
  );
}

export function Playground() {
  const { meta, switchDemoWorkspace } = useAuth();
  const { trigger, error, run, active } = useDemo();
  const { t } = useI18n();
  const P = t.playground;
  const inspector = useRef<HTMLDivElement>(null);
  const isEngineering = (meta?.demo_workspace || 'tenant_engineering') === 'tenant_engineering';

  const onRun = async (id: string) => {
    await trigger(id);
    if (window.matchMedia('(max-width: 1023px)').matches) inspector.current?.scrollIntoView({ block: 'start' });
  };

  return (
    <div className="lab">
      <header className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            {P.titlePrefix} {isEngineering ? t.workspaces.engineeringFull : t.workspaces.commerceFull}
          </h1>
          <p className="mt-1 text-slate-600">
            {isEngineering ? P.subtitleEng : P.subtitleCom}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
          <button
            type="button"
            disabled={!!active}
            onClick={() => void switchDemoWorkspace(isEngineering ? 'tenant_commerce' : 'tenant_engineering')}
            className="rounded-md border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-xs font-medium text-indigo-800 hover:bg-indigo-100 whitespace-nowrap"
          >
            {P.switchToPrefix} {isEngineering ? t.workspaces.commerceFull : t.workspaces.engineeringFull} →
          </button>
          <span className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            {P.syntheticData} {isLive ? P.modeTabOnly : meta?.storage_mode === 'mysql' ? P.modeSharedMysql : P.modeInMemory}
          </span>
        </div>
      </header>
      <Guide onRun={onRun} isEngineering={isEngineering} />
      <div className="lab-stage">
        <Scenarios onRun={onRun} isEngineering={isEngineering} />
        <div ref={inspector} className="min-w-0 scroll-mt-28">
          {error && <p role="alert" className="mb-2 rounded-lg bg-amber-50 p-3 text-amber-900">{error}</p>}
          <section className="lab-panel" aria-live="polite" aria-busy={!!active}>
            <h2>{P.actionInspector} <span className="lab-meta">{active ? P.working : run ? `REST · ${run.steps.length} ${P.submittedSuffix}` : P.ready}</span></h2>
            {run ? <ActionInspector run={run} /> : (
              <div className="p-5">
                {isEngineering ? (
                  <div className="lab-preview">
                    <div className="lab-symbol"><GitPullRequest size={24} /></div>
                    <p className="text-xs font-medium text-teal-700">{P.suggestedEngEyebrow}</p>
                    <h3 className="text-lg font-semibold tracking-tight">{P.suggestedEngTitle}</h3>
                    <p className="my-3 leading-relaxed text-slate-600">{P.suggestedEngBody}</p>
                    <button className="lab-cta" disabled={!!active} onClick={() => onRun('ci_merge_pr_412')}>{P.suggestedEngCta} <ArrowRight size={15} /></button>
                  </div>
                ) : (
                  <div className="lab-preview">
                    <div className="lab-symbol"><CirclePause size={24} /></div>
                    <p className="text-xs font-medium text-teal-700">{P.suggestedComEyebrow}</p>
                    <h3 className="text-lg font-semibold tracking-tight">{P.suggestedComTitle}</h3>
                    <p className="my-3 leading-relaxed text-slate-600">{P.suggestedComBody}</p>
                    <button className="lab-cta" disabled={!!active} onClick={() => onRun('pending_approval')}>{P.suggestedComCta} <ArrowRight size={15} /></button>
                  </div>
                )}
                <ol className="lab-flow">
                  <li><strong>{P.flowStep1Title}</strong><p>{isEngineering ? P.flowStep1Eng : P.flowStep1Com}</p></li>
                  <li><strong>{P.flowStep2Title}</strong><p>{P.flowStep2Desc}</p></li>
                  <li><strong>{P.flowStep3Title}</strong><p>{isEngineering ? P.flowStep3Eng : P.flowStep3Com}</p></li>
                </ol>
              </div>
            )}
          </section>
        </div>
        <LiveLedger />
      </div>
    </div>
  );
}
