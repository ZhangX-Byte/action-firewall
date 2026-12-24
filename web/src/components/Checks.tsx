import { AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { amount, findings, together, type Finding } from '../checks';
import { fill, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import type { ActivePolicy, Inspection, IntentDetailResponse, LimitRule, LimitUse } from '../types';
import { formatTime } from './ui';

export const HEADING = 'text-sm font-semibold text-slate-900';

// A newer server may send values that this console does not know. They are shown as
// they are.
export function word(words: Record<string, string>, value: string): string {
  return words[value] || value;
}

function Names({ values, none }: { values?: string[] | null; none?: string }) {
  if (!values?.length) return <span className="text-slate-500">{none}</span>;
  return (
    <span className="flex min-w-0 flex-wrap gap-1">
      {values.map(v => <code key={v} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-800 [overflow-wrap:anywhere]">{v}</code>)}
    </span>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <dt className="w-28 shrink-0 text-slate-500">{label}</dt>
      <dd className="min-w-0 flex-1 basis-32 text-slate-800">{children}</dd>
    </div>
  );
}

const LIMIT_DOT: Record<string, string> = {
  held: '#d97706',
  settled: '#16a34a',
};

function LimitCard({ use }: { use: LimitUse }) {
  const { t } = useI18n();
  const C = t.checks;
  const figures: [string, string][] = [[C.before, amount(use.before)], [C.amount, '+ ' + amount(use.amount)], [C.together, '= ' + together(use)]];
  return (
    <li className="rounded-[5px] border border-border bg-white p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <code className="font-mono font-semibold text-slate-900 [overflow-wrap:anywhere]">{use.name}</code>
        <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: LIMIT_DOT[use.state] || '#a1a1aa' }} />
          {word(C.states, use.state)}
        </span>
      </div>
      <dl className="mt-2 grid grid-cols-3 divide-x divide-border rounded-[5px] border border-border bg-[#fafafa] py-2">
        {figures.map(([label, value]) => (
          <div key={label} className="flex min-w-0 flex-col px-3">
            <dt className="font-mono text-[11px] text-slate-500">{label}</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-900 [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
      </dl>
      <dl className="mt-2 space-y-1">
        <Row label={word(C.dimensions, use.dimension)}><code className="font-mono text-xs [overflow-wrap:anywhere]">{use.principal}</code></Row>
        <Row label={C.window}>{fill((C.windows as Record<string, string>)[use.window] || `${use.window}, {time}`, { time: formatTime(use.window_start) })}</Row>
      </dl>
      {use.state in C.stateHints && <p className="mt-2 leading-relaxed text-slate-600">{C.stateHints[use.state]}</p>}
    </li>
  );
}

const TONES: Record<Finding['tone'], { icon: typeof Info; cls: string }> = {
  good: { icon: CheckCircle2, cls: 'text-emerald-700' },
  warn: { icon: AlertTriangle, cls: 'text-amber-700' },
  info: { icon: Info, cls: 'text-slate-500' },
};

function InspectionCard({ report }: { report: Inspection }) {
  const { t } = useI18n();
  const C = t.checks;
  const kind = (C.kinds as Record<string, string>)[report.statement];
  return (
    <div className="rounded-[5px] border border-border bg-white p-3 text-sm">
      <p className="text-slate-900">
        <code className="mr-2 font-mono font-semibold">{report.statement.replaceAll('_', ' ')}</code>{kind}
      </p>
      <ul className="mt-2 space-y-1.5">
        {findings(report).map(({ key, tone }) => {
          const { icon: Icon, cls } = TONES[tone];
          return (
            <li key={key} className="flex items-start gap-2 leading-relaxed text-slate-800">
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${cls}`} aria-hidden="true" />
              <span className="min-w-0 [overflow-wrap:anywhere]">{fill(C.findings[key], { columns: (report.bound_columns || []).join(', ') })}</span>
            </li>
          );
        })}
      </ul>
      <dl className="mt-2 space-y-1.5 border-t border-slate-100 pt-2">
        <Row label={C.tables}><Names values={report.tables} none={C.none} /></Row>
        <Row label={C.functions}><Names values={report.functions} none={C.none} /></Row>
      </dl>
    </div>
  );
}

// What the rules were told about an action beyond its facts. Nothing for a tool that
// has neither limits nor an inspection.
export function ActionChecks({ detail, className = '' }: { detail: IntentDetailResponse; className?: string }) {
  const { t } = useI18n();
  const C = t.checks;
  const { limits = [], inspection } = detail;
  if (!limits.length && !inspection) return null;
  return (
    <div className={`space-y-3 ${className}`}>
      {limits.length > 0 && (
        <section>
          <h3 className={HEADING}>{C.limitsTitle}</h3>
          <p className="mt-1 text-sm leading-relaxed text-slate-600">{C.limitsHint}</p>
          <ul className="mt-2 grid grid-cols-1 gap-2 xl:grid-cols-2">{limits.map(use => <LimitCard key={use.name} use={use} />)}</ul>
        </section>
      )}
      {inspection && (
        <section>
          <h3 className={HEADING}>{C.inspectionTitle}</h3>
          <p className="mb-2 mt-1 text-sm leading-relaxed text-slate-600">{C.inspectionHint}</p>
          <InspectionCard report={inspection} />
        </section>
      )}
    </div>
  );
}

function LimitText({ limit }: { limit: LimitRule }) {
  const { t } = useI18n();
  const C = t.checks;
  return (
    <li>
      <p className="leading-relaxed text-slate-800">
        {fill(limit.sum ? C.limitSum : C.limitCount, {
          argument: (limit.sum || '').replace(/^arguments\./, ''), dimension: word(C.perDimension, limit.dimension),
          window: word(C.perWindow, limit.window), zone: limit.timezone || 'UTC',
        })}
      </p>
      <code className="font-mono text-xs text-slate-500 [overflow-wrap:anywhere]">{`usage["${limit.name}"]`}</code>
    </li>
  );
}

// What applies to a tool besides its rules. Nothing for a tool without a bundle.
export function BundleSettings({ policy }: { policy: ActivePolicy }) {
  const { t } = useI18n();
  const people = usePeople();
  const C = t.checks;
  const { limits = [], inspect, access, approval, facts_protocol: facts, executor_protocol: executor } = policy;
  if (!limits.length && !inspect && !access) return null;
  const everyone = (list: string[]) => list.includes('*');
  const who = (list: string[]) => (everyone(list) ? C.everyone : <Names values={list} />);
  return (
    <section className="overflow-hidden card">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-border bg-slate-50 px-4 py-2.5 text-sm">
        <h2 className="font-semibold text-slate-800">{C.settingsTitle}</h2>
        <p className="text-slate-500">{C.settingsHint}</p>
      </div>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,18rem),1fr))] gap-x-8 gap-y-5 p-4 text-sm">
        {access && (
          <section>
            <h3 className={HEADING}>{C.accessTitle}</h3>
            <dl className="mt-2 space-y-1.5">
              <Row label={C.tenants}>{who(access.tenants)}</Row>
              <Row label={C.callers}>{access.callers ? who(access.callers) : fill(C.callerCount, { count: String(access.caller_count) })}</Row>
              {executor && <Row label={C.protocols}><Names values={[facts, executor].filter(p => p !== undefined)} /></Row>}
            </dl>
            <p className="mt-2 leading-relaxed text-slate-600">{C.accessHint}{!everyone(access.tenants) && ` ${C.otherTenants}`}</p>
          </section>
        )}
        {approval && (
          <section>
            <h3 className={HEADING}>{C.approvalTitle}</h3>
            <p className="mt-2 leading-relaxed text-slate-800">{approval.allow_self_approval ? C.ownByRules : C.ownNever}</p>
            {approval.escalate_after && <p className="mt-1 leading-relaxed text-slate-800">{fill(people.escalation, { time: approval.escalate_after.replace(/(?<=\D)0[ms]/g, ''), channels: (approval.escalate_notify || []).join(', ') || '—' })}</p>}
            {approval.distinct_approvers && <p className="mt-1 leading-relaxed text-slate-800">{C.distinctApprovers}</p>}
          </section>
        )}
        {limits.length > 0 && (
          <section>
            <h3 className={HEADING}>{C.limitsTitle}</h3>
            <ul className="mt-2 space-y-2">{limits.map(l => <LimitText key={l.name} limit={l} />)}</ul>
            <p className="mt-2 leading-relaxed text-slate-600">{C.limitsRuleHint}</p>
          </section>
        )}
        {inspect && (
          <section>
            <h3 className={HEADING}>{C.inspectionTitle}</h3>
            <dl className="mt-2 space-y-1.5">
              <Row label={C.argument}><Names values={[inspect.argument]} /></Row>
              <Row label={C.statements}><Names values={inspect.allow_statements.map(s => s.replaceAll('_', ' '))} /></Row>
              <Row label={C.tables}><Names values={inspect.allow_tables} none={C.anyTable} /></Row>
              <Row label={C.functions}><Names values={inspect.allow_functions} none={C.builtinFunctions} />{!!inspect.allow_functions?.length && <span className="mt-1 block text-slate-500">{C.andBuiltin}</span>}</Row>
            </dl>
            <p className="mt-2 leading-relaxed text-slate-600">{C.inspectHint}</p>
          </section>
        )}
      </div>
    </section>
  );
}
