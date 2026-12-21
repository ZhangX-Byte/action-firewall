import {
  ArrowRight, BadgeCheck, Check, ChevronDown, ChevronRight, CirclePause, Clock3, Gauge,
  Layers3, Play, RotateCcw, ShieldBan, Users, WalletCards,
} from 'lucide-react';
import { useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { isLive } from '../live';
import { ActionInspector, LiveLedger } from '../components/Inspector';
import './playground.css';

const basics = [
  { id: 'allow_refund', title: 'Allow · ¥499 refund', text: 'A verified return under the limit. Watch it execute automatically.', icon: BadgeCheck, color: 'green' },
  { id: 'prompt_injection_deny', title: 'Block a wrong-owner refund', text: 'The agent claims ownership. The order record says otherwise.', icon: ShieldBan, color: 'red' },
  { id: 'pending_approval', title: 'Pause for approval · ¥680', text: 'Over ¥500. The agent gets an immediate answer while Finance reviews.', icon: CirclePause, color: 'gold' },
];

const advanced = [
  { id: 'dual_approval', title: 'Finance + Security · ¥5,200', icon: Users },
  { id: 'if_match_conflict', title: 'Stale write · If-Match 409', icon: Layers3 },
  { id: 'downstream_timeout_unknown', title: 'Payment timeout · Unknown', icon: Clock3 },
  { id: 'frequency_quarantine', title: 'Six rapid refunds · Quarantine', icon: Gauge },
  { id: 'settlement_partial_allow', title: 'Partial settlement · ¥450', icon: WalletCards },
];

function Guide({ onRun }: { onRun: (id: string) => void }) {
  const { guide, busy, active, reset, collapsed, setCollapsed } = useDemo();
  const done = [!!guide.id, guide.approved, guide.inspected];
  const count = done.filter(Boolean).length;
  const query = '?action_id=' + encodeURIComponent(guide.id);
  return (
    <section className="lab-guide" aria-label="30-second tour">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button className="flex items-center gap-2 font-semibold" aria-expanded={!collapsed} onClick={() => setCollapsed(!collapsed)}>
          <ChevronDown size={16} className={collapsed ? '-rotate-90' : ''} />
          30-second tour <span className="lab-count">{count} / 3</span>
        </button>
        <button className="lab-reset" disabled={busy} onClick={() => void reset()}>
          <RotateCcw size={14} className={active === 'reset' ? 'animate-spin' : ''} />Reset Demo
        </button>
      </div>
      {!collapsed && (
        <ol className="mt-3 grid gap-2 md:grid-cols-3">
          {['Run the ¥680 refund', 'Approve as Finance', 'Inspect the audit trail'].map((label, i) => (
            <li key={label} className={done[i] ? 'done' : count === i ? 'current' : ''} aria-current={count === i ? 'step' : undefined}>
              <span className="lab-number">{done[i] ? <Check size={15} aria-label="Completed" /> : i + 1}</span>
              {i === 0 && !guide.id ? <button className="hover:underline" disabled={busy} onClick={() => onRun('pending_approval')}>{label} →</button>
                : i === 1 && guide.id && !guide.approved ? <Link to={'/inbox' + query}>{label} in Inbox →</Link>
                : i === 2 && guide.approved ? <span><Link to={'/audit' + query}>{label}</Link> or <Link to="/policies">replay ¥400</Link></span>
                : <span>{label}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function Scenarios({ onRun }: { onRun: (id: string) => void }) {
  const { run, active, busy } = useDemo();
  const selected = active || run?.scenario;
  const control = (id: string) => ({
    onClick: () => onRun(id), disabled: busy, 'aria-pressed': selected === id, 'data-scenario': id,
  });
  return (
    <section className="lab-panel">
      <h2>Start Here <span className="lab-meta">03 scenarios</span></h2>
      <div className="grid gap-3 p-3">
        {basics.map(({ id, title, text, icon: Icon, color }) => (
          <div className={'scenario ' + color} key={id}>
            <button {...control(id)}>
              <span className="flex items-center gap-2"><Icon size={18} /><strong>{title}</strong><Play className="ml-auto" size={13} /></span>
              <span className="mt-1.5 block text-xs leading-relaxed text-slate-600">{text}</span>
            </button>
            {id === 'prompt_injection_deny' && <button {...control('spoofed_identity_rejected')} className="variant">Try a forged identity instead →</button>}
          </div>
        ))}
      </div>
      <details className="lab-options">
        <summary>Advanced Edge Cases (5)</summary>
        {advanced.map(({ id, title, icon: Icon }) => (
          <div key={id}>
            <button {...control(id)}><Icon size={15} />{title}<ChevronRight className="ml-auto" size={14} /></button>
            {id === 'settlement_partial_allow' && <button className="variant" {...control('settlement_overdraw_deny')}>Try a settlement overdraw →</button>}
          </div>
        ))}
      </details>
    </section>
  );
}

export function Playground() {
  const { meta } = useAuth();
  const { trigger, error, run, active } = useDemo();
  const inspector = useRef<HTMLDivElement>(null);
  const onRun = async (id: string) => {
    await trigger(id);
    if (window.matchMedia('(max-width: 1023px)').matches) inspector.current?.scrollIntoView({ block: 'start' });
  };

  return (
    <div className="lab">
      <header className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Demo Playground</h1>
          <p className="mt-1 text-slate-600">Run a proposed action. See which rules apply and what actually changed.</p>
        </div>
        <span className="flex items-center gap-2 text-xs text-slate-500"><span className="h-2 w-2 rounded-full bg-emerald-500" />
          Synthetic data · {isLive ? 'This tab only' : meta?.storage_mode === 'mysql' ? 'Shared MySQL demo' : 'In memory'}
        </span>
      </header>
      <Guide onRun={onRun} />
      <div className="lab-stage">
        <Scenarios onRun={onRun} />
        <div ref={inspector} className="min-w-0 scroll-mt-28">
          {error && <p role="alert" className="mb-2 rounded-lg bg-amber-50 p-3 text-amber-900">{error}</p>}
          <section className="lab-panel" aria-live="polite" aria-busy={!!active}>
            <h2>Action Inspector <span className="lab-meta">{active ? 'Working…' : run ? 'REST · ' + run.steps.length + ' submitted' : 'Ready'}</span></h2>
            {run ? <ActionInspector run={run} /> : (
              <div className="p-5">
                <div className="lab-preview">
                  <div className="lab-symbol"><CirclePause size={24} /></div>
                  <p className="text-xs font-medium text-teal-700">Suggested first run</p>
                  <h3 className="text-lg font-semibold tracking-tight">Who can release ¥680?</h3>
                  <p className="my-3 leading-relaxed text-slate-600">The self-service limit is ¥500. Follow one request from the agent to Finance, then verify the refund in the ledger.</p>
                  <button className="lab-cta" disabled={!!active} onClick={() => onRun('pending_approval')}>Run the ¥680 refund <ArrowRight size={15} /></button>
                </div>
                <ol className="lab-flow">
                  <li><strong>Agent proposal</strong><p>Target, requested amount and evidence</p></li>
                  <li><strong>Policy check</strong><p>Verified facts, versions and matching rules</p></li>
                  <li><strong>Outcome</strong><p>Decision and before-and-after amounts</p></li>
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
