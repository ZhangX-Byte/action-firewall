import { AlertTriangle, ExternalLink } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { fill, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { useWords } from '../i18n/words';
import { bySeverity, isWeaker, pairsOf, shadowSummary, sumOf, untested, type Pair } from '../releases';
import type { ReleaseReport, ReportAnswer, ReportChanges, ReportExample, RuleChange, ShadowCount } from '../types';
import { HEADING, word } from './Checks';
import { formatTime, Section } from './ui';

const number = (n: number) => n.toLocaleString('en-US');

function Figures({ items }: { items: { label: string; n: number; dot?: string }[] }) {
  return (
    <dl className="swiss-matrix grid-cols-[repeat(auto-fit,minmax(6.5rem,1fr))]">
      {items.map(({ label, n, dot }) => (
        <div key={label} className="flex min-w-0 items-baseline justify-between gap-2 bg-white px-3 py-2">
          <dt className="flex items-center gap-1.5 text-xs text-slate-500">
            {dot && <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: dot }} aria-hidden="true" />}
            <span>{label}</span>
          </dt>
          <dd className="font-mono text-base font-semibold text-slate-900">{number(n)}</dd>
        </div>
      ))}
    </dl>
  );
}

function Pairs({ pairs }: { pairs: Pair[] }) {
  const { t } = useI18n();
  const P = t.releases.report;
  return (
    <ul className="space-y-1">
      {pairs.map(({ before, after, count }) => (
        <li key={before + after} className="flex items-baseline gap-2">
          <strong className="shrink-0">{number(count)}</strong>
          <span>{fill(P.pair, { before: word(P.answers, before), after: word(P.answers, after) })}</span>
        </li>
      ))}
    </ul>
  );
}

function Answer({ answer, foreign }: { answer: ReportAnswer; foreign?: boolean }) {
  const { t } = useI18n();
  const cat = useCatalog();
  const words = useWords();
  const P = t.releases.report;
  return (
    <div className="min-w-0 flex-1 basis-40">
      <p className="text-slate-800">{word(P.answers, answer.decision)}{answer.reason_code && <> · <code className="font-mono text-xs [overflow-wrap:anywhere]">{answer.reason_code}</code></>}</p>
      {!foreign && <p className="mt-0.5 text-xs text-slate-500 [overflow-wrap:anywhere]">{P.rules}: {answer.rules?.join(', ') || P.none}</p>}
      {!foreign && Object.entries(answer.routes || {}).map(([id, blocked]) =>
        <p key={id} className="text-xs [overflow-wrap:anywhere]">{cat('approver')}: {words.route(id)} · {blocked ? P.selfBanned : P.selfAllowed}</p>)}
      {!foreign && <p className="text-xs [overflow-wrap:anywhere]">{cat('notify')}: {answer.notify?.join(', ') || P.none}</p>}
    </div>
  );
}

const SHOWN = 5;

function Examples({ examples, tenant }: { examples: ReportExample[]; tenant: string }) {
  const { t } = useI18n();
  const P = t.releases.report;
  const [all, setAll] = useState(false);
  // "decision" is what the answers say already.
  const permits = (what: string) => {
    const [kind, ...name] = what.split(':');
    const text = (name.length ? P.loosenedBy : P.loosenedUnnamed as Record<string, string>)[kind as keyof typeof P.loosenedBy];
    return what === 'decision' ? undefined : text ? fill(text, { name: name.join(':') }) : what;
  };
  return (
    <div>
      <h5 className={HEADING}>{P.examples}</h5>
      <ul className="mt-1.5 divide-y divide-border rounded-[5px] border border-border bg-white">
        {(all ? examples : examples.slice(0, SHOWN)).map((ex, i) => (
          <li key={i} className="space-y-1 px-3 py-2">
            {ex.restricted || !ex.action_id ? <p className="text-slate-500">{P.foreignUnnamed}</p> : ex.tenant_id === tenant ? (
              <Link to={`/audit?action_id=${encodeURIComponent(ex.action_id)}`} className="inline-flex items-center gap-1 font-mono text-xs font-medium text-accent-700 underline [overflow-wrap:anywhere]">
                {ex.action_id}<ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </Link>
            ) : (
              <p className="[overflow-wrap:anywhere]">
                <code className="font-mono text-xs">{ex.action_id}</code>{' '}
                <span className="text-xs text-slate-500">{fill(P.foreign, { tenant: ex.tenant_id || '—' })}</span>
              </p>
            )}
            <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
              <Answer answer={ex.before} foreign={ex.restricted || !ex.action_id} />
              <span aria-hidden="true" className="text-slate-400">→</span>
              <Answer answer={ex.after} foreign={ex.restricted || !ex.action_id} />
            </div>
            {ex.loosened?.map(permits).filter(Boolean).map((text) => <p key={text} className="text-amber-900">{text}</p>)}
          </li>
        ))}
      </ul>
      {!all && examples.length > SHOWN && (
        <button type="button" onClick={() => setAll(true)} className="mt-1.5 font-medium text-accent-700 underline">{fill(P.showAll, { n: examples.length })}</button>
      )}
    </div>
  );
}

function Changes({ changes, tenant }: { changes: ReportChanges; tenant: string }) {
  return (
    <div className="space-y-3">
      <Pairs pairs={pairsOf(changes)} />
      {!!changes.examples?.length && <Examples examples={changes.examples} tenant={tenant} />}
    </div>
  );
}

const KIND_DOT: Record<string, string> = {
  added: '#2563eb',
  removed: '#dc2626',
};

function RuleDifference({ change }: { change: RuleChange }) {
  const { t } = useI18n();
  const P = t.releases.report;
  const field = (name: string) => change.fields?.find((f) => f.field === name);
  const decision = field('decision');
  const route = field('approval_route');
  const does = (value: string | undefined, asks: string | undefined) => word(P.decisions, value || '') + (value === 'approve' && asks ? ` (${asks})` : '');
  const condition = field('condition');
  const text: string[] = [];
  const list = (values?: string[]) => (values || []).join(', ');
  if (change.kind === 'reordered') text.push(P.reordered);
  else if (change.kind === 'added') {
    text.push(decision?.after === 'deny' ? P.addedDeny : fill(P.added, { decision: does(decision?.after, route?.after) }));
    if (change.reads?.length) text.push(fill(P.looksAt, { list: list(change.reads) }));
  } else if (change.kind === 'removed') text.push(fill(P.removed, { decision: does(decision?.before, route?.before) }));
  else {
    if (decision) {
      text.push(fill(isWeaker(decision.before, decision.after) ? P.weaker : P.stricter,
        { before: does(decision.before, route?.before), after: does(decision.after, route?.after) }));
    }
    if (change.constants?.length) text.push(...change.constants.map((c) => fill(P.constant, { before: c.before, after: c.after })));
    else if (condition) text.push(P.condition);
    if (change.reads?.length) text.push(fill(P.reads, { list: list(change.reads) }));
    if (change.read_before?.length) text.push(fill(P.readsNoMore, { list: list(change.read_before) }));
    const say = (name: string, message: string, empty: string) => {
      const f = field(name);
      if (f) text.push(fill(message, { before: f.before || empty, after: f.after || empty }));
    };
    say('require', P.require, P.nothingRequired);
    if (!decision) {
      say('approval_route', P.route, P.none);
      const self = field('disallow_self_approval');
      if (self) text.push(self.after === 'true' ? P.selfBanned : P.selfAllowed);
    }
    say('reason_code', P.reason, P.none);
    say('notify', P.notify, P.nobody);
  }
  return (
    <li className="space-y-0.5 px-3 py-2">
      <p className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800"><span className="h-1.5 w-1.5 rounded-full" style={{ background: KIND_DOT[change.kind] || '#a1a1aa' }} />{word(P.kinds, change.kind)}</span>
        {change.rule_id && <code className="font-mono font-semibold text-slate-900 [overflow-wrap:anywhere]">{change.rule_id}</code>}
        {change.loosens && <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-900"><AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />{P.loosens}</span>}
      </p>
      <p className="leading-relaxed text-slate-800 [overflow-wrap:anywhere]">{text.join(' ') || change.text}</p>
      {condition && (
        <dl className="space-y-1">
          {([[P.conditionBefore, condition.before], [P.conditionAfter, condition.after]] as const).map(([label, code]) => code && (
            <div key={label} className="flex flex-wrap items-baseline gap-x-2">
              <dt className="w-14 shrink-0 text-xs text-slate-500">{label}</dt>
              <dd className="min-w-0 flex-1 basis-40"><code className="font-mono text-xs text-slate-700 [overflow-wrap:anywhere]">{code}</code></dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
}

// What a validation found out, the most important first. tenant is that of the reader:
// nobody can open the actions of another one.
export function ReportView({ report, tenant }: { report: ReleaseReport; tenant: string }) {
  const { t } = useI18n();
  const P = t.releases.report;
  const { loosened, tightened, relabeled } = report;
  const skipped = sumOf(report.skipped);
  const missing = report.replayed > 0 ? untested(report) : [];
  const share = ({ found, replayed }: { found: number; replayed: number }) => (found ? replayed / found : 1);
  const former = Object.entries(report.former || {}).sort((a, b) => share(a[1]) - share(b[1]));
  const count = (n: number) => <span className="text-slate-500">{number(n)}</span>;
  return (
    <div className="space-y-3 text-sm">
      <p className="leading-relaxed text-slate-600">
        {report.replayed > 0 && `${fill(P.range, { n: number(report.replayed), from: formatTime(report.from), to: formatTime(report.to) })} `}
        {fill(P.madeAt, { time: formatTime(report.at) })} {P.caution}
      </p>
      {report.replayed === 0 && (
        <p className="flex items-start gap-2 rounded-[5px] border border-border border-l-2 border-l-[#d97706] bg-[#fafafa] px-3.5 py-2.5 font-medium text-slate-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#d97706]" aria-hidden="true" />{P.nothing}
        </p>
      )}
      {report.out_of_time && <p className="leading-relaxed text-slate-700">{P.outOfTime}</p>}
      <Figures items={[
        { label: P.loosened, n: loosened.total, dot: '#d97706' },
        { label: P.tightened, n: tightened.total, dot: '#2563eb' },
        { label: P.relabeled, n: relabeled.total },
        { label: P.unchanged, n: sumOf(report.unchanged) },
        { label: P.skipped, n: skipped },
      ]} />
      {report.replayed > 0 && (loosened.total > 0 ? (
        <section className="space-y-1.5 rounded-[5px] border border-border border-l-2 border-l-[#d97706] bg-[#fafafa] px-3.5 py-2.5 text-slate-800">
          <h4 className="flex flex-wrap items-center gap-x-2 text-sm font-semibold text-slate-900">
            <AlertTriangle className="h-4 w-4 shrink-0 text-[#d97706]" aria-hidden="true" />{P.loosenedTitle}<span className="font-normal text-slate-600">{P.loosenedHint}</span>
          </h4>
          <Changes changes={loosened} tenant={tenant} />
        </section>
      ) : <p className="text-slate-800">{P.loosenedNone}</p>)}
      {missing.length > 0 && <p className="leading-relaxed text-amber-900">{fill(P.untested, { list: missing.map((d) => word(P.answers, d)).join(', ') })}</p>}
      {former.length > 0 && (
        <section>
          <h4 className={HEADING}>{P.formerTitle}</h4>
          <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-slate-800">
            {former.map(([decision, { found, replayed }]) => (
              <li key={decision}>{word(P.answers, decision)}: <strong>{fill(P.former, { replayed: number(replayed), found: number(found) })}</strong></li>
            ))}
          </ul>
        </section>
      )}
      <section>
        <h4 className={HEADING}>{P.rulesTitle}</h4>
        {report.rules?.length
          ? <ul className="mt-1.5 divide-y divide-border rounded-[5px] border border-border bg-white">{bySeverity(report.rules).map((c, i) => <RuleDifference key={(c.rule_id || '') + i} change={c} />)}</ul>
          : <p className="mt-1 text-slate-800">{P.rulesNone}</p>}
      </section>
      {tightened.total > 0 && <Section title={P.tightenedTitle} meta={count(tightened.total)}><Changes changes={tightened} tenant={tenant} /></Section>}
      {relabeled.total > 0 && <Section title={P.relabeledTitle} meta={count(relabeled.total)}><Changes changes={relabeled} tenant={tenant} /></Section>}
      {report.unchanged && (
        <Section title={P.unchangedTitle} meta={count(sumOf(report.unchanged))}>
          <Counts counts={report.unchanged} label={(d) => word(P.answers, d)} />
        </Section>
      )}
      {skipped > 0 && (
        <Section title={P.skipped} meta={count(skipped)} open={report.replayed === 0 || undefined}>
          <p className="mb-1.5 text-slate-600">{P.skippedHint}</p>
          <Counts counts={report.skipped!} label={(reason) => word(P.skips, reason)} />
        </Section>
      )}
    </div>
  );
}

function Counts({ counts, label }: { counts: Record<string, number>; label: (key: string) => string }) {
  return (
    <ul className="space-y-1">
      {Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([key, n]) => (
        <li key={key} className="flex items-baseline gap-2"><strong className="shrink-0">{number(n)}</strong><span>{label(key)}</span></li>
      ))}
    </ul>
  );
}

export function ShadowView({ stats, since, live }: { stats: ShadowCount[]; since?: string; live?: boolean }) {
  const { t } = useI18n();
  const S = t.releases.shadow;
  const { total, same, weaker, stricter } = shadowSummary(stats);
  const sum = (pairs: Pair[]) => pairs.reduce((n, p) => n + p.count, 0);
  return (
    <section className="space-y-2 rounded-[5px] border border-border bg-white p-3 text-sm">
      <h4 className="flex flex-wrap items-baseline gap-x-2 font-semibold text-slate-900">
        {S.title}<span className="font-normal text-slate-500">{fill(S.since, { time: formatTime(since) })} {live && S.auto}</span>
      </h4>
      {total === 0 ? <p className="text-slate-700">{S.none}</p> : (
        <>
          <Figures items={[
            { label: S.total, n: total },
            { label: S.same, n: same },
            { label: S.weaker, n: sum(weaker), dot: '#d97706' },
            { label: S.stricter, n: sum(stricter), dot: '#2563eb' },
          ]} />
          {weaker.length > 0 && <div className="text-slate-900"><Pairs pairs={weaker} /></div>}
          {stricter.length > 0 && <Pairs pairs={stricter} />}
          <p className="leading-relaxed text-slate-600">{S.hint}</p>
        </>
      )}
    </section>
  );
}
