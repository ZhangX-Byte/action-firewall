import { AlertTriangle, Clock, Link2, Link2Off, Loader2, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { isRunning, reconciliation, resolutionOf } from '../execution';
import { fill, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { reevaluations } from '../releases';
import type { Attempt, AuditEvent, IntentDetailResponse, IntentSummary, TimelineResponse } from '../types';
import { CopyHash, formatTime, Section, StatusBadge } from './ui';

// The current state of an action, never a past one: a running action says so in words.
export function LiveState({ state }: { state?: string }) {
  const { t } = useI18n();
  if (!isRunning(state)) return <StatusBadge value={state} />;
  const Icon = state === 'APPROVED' ? Clock : Loader2;
  return (
    <span title={`${state} · ${t.execution.runningHint[state]}`} className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
      <Icon className={`h-3 w-3 shrink-0 text-accent-600 ${state === 'APPROVED' ? '' : 'motion-safe:animate-spin'}`} aria-hidden="true" />
      {t.execution.running[state]}
    </span>
  );
}

export type PollStatus = 'ok' | 'failing' | 'stopped';

export function PollNote({ status, onRefresh }: { status: PollStatus; onRefresh: () => void }) {
  const { t } = useI18n();
  const E = t.execution;
  if (status !== 'stopped') return <p className="mt-1 opacity-80">{status === 'failing' ? E.refreshFailed : E.autoRefresh}</p>;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <p>{E.refreshStopped}</p>
      <button
        type="button"
        onClick={onRefresh}
        className="btn-quiet"
      >
        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
        {E.refreshNow}
      </button>
    </div>
  );
}

export function RunningNote({ detail, status, onRefresh }: { detail: IntentDetailResponse; status: PollStatus; onRefresh: () => void }) {
  const { t } = useI18n();
  const E = t.execution;
  const { intent } = detail;
  if (!isRunning(intent.state)) return null;
  const claims = intent.claim_count || 0;
  // A claim that is over without a result: APPROVED again, or claimed once more.
  const interrupted = claims > (intent.state === 'APPROVED' ? 0 : 1);
  return (
    <div role="status" className="rounded-[5px] border border-border border-l-2 border-l-accent-600 bg-[#fafafa] px-3.5 py-2.5 text-sm text-slate-800">
      <p>{E.runningHint[intent.state]}</p>
      {intent.state === 'APPROVED'
        ? <p className="mt-1">{fill(E.startBy, { time: formatTime(intent.expires_at) })}</p>
        : intent.lease_until && <p className="mt-1">{fill(E.leaseUntil, { time: formatTime(intent.lease_until) })}</p>}
      {interrupted && <p className="mt-1">{fill(E.claims, { n: claims })}</p>}
      <PollNote status={status} onRefresh={onRefresh} />
    </div>
  );
}

export function ReconcileNote({ detail, status, onRefresh }: { detail: IntentDetailResponse; status: PollStatus; onRefresh: () => void }) {
  const { t } = useI18n();
  const { reason } = useWords();
  const E = t.execution;
  const r = reconciliation(detail);
  if (!r) return null;
  const text = r.phase === 'waiting' ? fill(E.reconcileWaiting, { time: formatTime(r.nextAt) })
    : r.phase === 'exhausted' ? E.reconcileExhausted : E.reconcileManual;
  return (
    <div role="status" className="rounded-[5px] border border-border bg-[#fafafa] px-3.5 py-2 text-sm text-slate-700">
      <p><strong className="mr-3 font-semibold text-slate-900">{E.reconcileTitle}</strong>{text}</p>
      {r.phase !== 'manual' && (
        <>
          <p className="mt-1">{fill(E.reconcileQueries, { n: r.queries })}</p>
          {r.lastResult && <p className="mt-1">{E.reconcileLast} <span title={r.lastResult}>{reason(r.lastResult)}</span></p>}
        </>
      )}
      {r.phase === 'waiting' && <PollNote status={status} onRefresh={onRefresh} />}
    </div>
  );
}

export function ResolutionNote({ detail: { intent } }: { detail: IntentDetailResponse }) {
  const { t } = useI18n();
  const by = resolutionOf(intent);
  if (!by) return null;
  return (
    <p>
      {by === 'automatic' ? t.execution.resolvedAutomatic : fill(t.execution.resolvedManual, { person: intent.manual_resolved_by! })}
      {intent.manual_resolve_evidence_ref && <> <code className="font-mono text-xs [overflow-wrap:anywhere]">{intent.manual_resolve_evidence_ref}</code></>}
    </p>
  );
}

function AttemptCard({ attempt }: { attempt: Attempt }) {
  const { t } = useI18n();
  const E = t.execution;
  const outcomes = E.attemptOutcomes as Record<string, string>;
  const queries = attempt.query_count || 0;
  const rows: [string, string][] = [
    [E.attemptWorker, attempt.worker_id || '—'],
    [E.attemptCreated, formatTime(attempt.created_at)],
    [E.attemptSent, formatTime(attempt.sent_at)],
    [E.attemptFinished, formatTime(attempt.finished_at)],
    [E.attemptCredential, formatTime(attempt.credential_expires_at)],
  ];
  if (queries > 0) {
    rows.push([E.attemptQueries, `${queries} · ${attempt.last_query_result || '—'}`], [E.attemptLastQuery, formatTime(attempt.last_query_at)]);
  }
  return (
    <li className="rounded-[5px] border border-border bg-white p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <CopyHash value={attempt.attempt_id} length={16} />
        {attempt.outcome && <StatusBadge value={attempt.outcome} />}
        {attempt.late && (
          <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800"><span className="h-1.5 w-1.5 rounded-full bg-[#d97706]" />{E.attemptLate}</span>
        )}
      </div>
      <p className="mt-1.5 text-slate-700">{outcomes[attempt.outcome || 'NONE']}</p>
      <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2">
        {rows.map(([label, value]) => (
          <div key={label} className="flex justify-between gap-3">
            <dt className="shrink-0 text-slate-500">{label}</dt>
            <dd className="min-w-0 text-right font-mono text-slate-800 [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
      </dl>
      {hasContent(attempt.outcome_detail) && (
        <details className="mt-2">
          <summary className="cursor-pointer text-slate-600">{E.attemptDetail}</summary>
          <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-[5px] border border-border bg-[#f4f4f5] p-2.5 font-mono text-xs text-slate-800">
            {JSON.stringify(attempt.outcome_detail, null, 2)}
          </pre>
        </details>
      )}
    </li>
  );
}

function hasContent(value: unknown): boolean {
  return value !== undefined && value !== null && !(typeof value === 'object' && Object.keys(value).length === 0);
}

// "carol for bob" if somebody has used the right of another person, and who comes next if
// an approval was handed over.
export function PersonOf({ event: { actor_id: actor, details = {} } }: { event: AuditEvent }) {
  const I = usePeople().inbox;
  const text = (value: unknown) => (typeof value === 'string' ? value : '');
  const other = text(details.on_behalf_of);
  const next = text(details.assigned_to) || text(details.delegate);
  if (!actor) return null;
  return <>{other ? fill(I.grantedFor, { person: actor, other }) : actor}{next && ` → ${next}`}</>;
}

export function Timeline({ data }: { data: TimelineResponse }) {
  const { t } = useI18n();
  const people = usePeople();
  const { reason } = useWords();
  const E = t.execution;
  const labels = E.events as Record<string, string>;
  const events = data.events || [];
  // Without events nothing is broken, but nothing is proven either.
  const broken = !!data.chain && !data.chain.verified && events.length > 0;
  const verified = !!data.chain?.verified && events.length > 0;
  return (
    <Section
      title={E.timelineTitle}
      open={broken || undefined}
      meta={
        <>
          <span className="text-slate-500">{fill(E.timelineEvents, { n: events.length })}</span>
          {verified && (
            <span className="inline-flex items-center gap-1 text-emerald-800"><Link2 className="h-4 w-4" aria-hidden="true" />{E.chainVerified}</span>
          )}
          {events.length === 0 && <span className="text-amber-800">{E.chainUnverified}</span>}
          {broken && (
            <span className="inline-flex items-center gap-1 font-semibold text-rose-700"><Link2Off className="h-4 w-4" aria-hidden="true" />{E.chainBroken}</span>
          )}
        </>
      }
    >
      {broken && (
        <div role="alert" className="mb-2 flex items-start gap-2 rounded-[5px] border border-border border-l-2 border-l-[#dc2626] bg-[#fafafa] px-3 py-2 text-sm text-slate-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#dc2626]" aria-hidden="true" />
          <div>{E.chainBrokenHint}{data.chain?.error && <code className="mt-1 block font-mono text-xs">{data.chain.error}</code>}</div>
        </div>
      )}
      {events.length === 0 ? <p className="text-sm text-slate-500">{E.timelineEmpty}</p> : (
        <ol tabIndex={0} aria-label={E.timelineAria} className="max-h-80 divide-y divide-border overflow-y-auto rounded-[5px] border border-border bg-white">
          {events.map((ev, i) => (
            <li key={ev.event_id || i} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-1.5 text-sm">
              <time dateTime={ev.occurred_at} className="shrink-0 text-slate-500">{formatTime(ev.occurred_at)}</time>
              <span className="min-w-0 flex-1 basis-48 text-slate-900" title={ev.event_type}>
                {labels[ev.event_type] || people.events[ev.event_type] || ev.event_type}
                {(ev.reason_code || ev.actor_id) && (
                  <span className="ml-2 text-slate-500 [overflow-wrap:anywhere]" title={ev.reason_code}>{ev.reason_code && reason(ev.reason_code)}{ev.reason_code && ev.actor_id && ' · '}<PersonOf event={ev} /></span>
                )}
              </span>
              {ev.state && <StatusBadge value={ev.state} />}
            </li>
          ))}
        </ol>
      )}
    </Section>
  );
}

// The policy changed while the action waited, so the system asked the rules once more.
// Only the last time: the timeline has all of them.
export function ReevaluationNote({ events, intent }: { events: AuditEvent[]; intent: Pick<IntentSummary, 'state'> }) {
  const { t } = useI18n();
  const { reason } = useWords();
  const V = t.execution.reevaluated;
  const last = reevaluations(events).at(-1);
  if (!last) return null;
  const rows: [string, React.ReactNode][] = [
    [V.before, <CopyHash value={last.from} length={16} />],
    [V.after, <CopyHash value={last.to} length={16} />],
    [V.source, <span className="font-mono text-xs [overflow-wrap:anywhere]">{last.releaseId || t.releases.policyFile}</span>],
    [V.answer, <span className="inline-flex flex-wrap items-center justify-end gap-1.5"><StatusBadge value={last.decision} /><span title={last.reason}>{reason(last.reason)}</span></span>],
  ];
  return (
    <section className="rounded-[5px] border border-border border-l-2 border-l-[#d97706] bg-[#fafafa] px-4 py-3 text-sm text-slate-800">
      <h3 className="flex flex-wrap items-baseline gap-x-2 font-semibold text-slate-900">
        {V.title}<time dateTime={last.at} className="font-mono text-xs font-normal text-slate-600">{formatTime(last.at)}</time>
      </h3>
      <dl className="mt-1.5 grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-baseline justify-between gap-3">
            <dt className="shrink-0 text-slate-600">{label}</dt>
            <dd className="min-w-0 text-right">{value}</dd>
          </div>
        ))}
      </dl>
      {intent.state === 'PENDING_APPROVAL' && <p className="mt-1.5">{V.hint}</p>}
    </section>
  );
}

export interface TimelineState {
  id: string;
  data?: TimelineResponse;
  failed?: boolean;
}

export function useTimeline(intent?: IntentSummary | null): TimelineState | undefined {
  const { token } = useAuth();
  const [timeline, setTimeline] = useState<TimelineState>();
  const id = intent?.action_id || '';

  // A query of the downstream adds events without a new version.
  useEffect(() => {
    if (!id) return;
    const ctrl = new AbortController();
    api.timeline(token, id, ctrl.signal).then(
      data => { if (!ctrl.signal.aborted) setTimeline({ id, data }); },
      e => {
        // A server before v0.4 has no timeline.
        if (!ctrl.signal.aborted) setTimeline(e instanceof ApiError && e.status === 404 ? undefined : { id, failed: true });
      },
    );
    return () => ctrl.abort();
  }, [token, id, intent?.version, intent?.reconcile_count, intent?.next_run_at]);

  return timeline?.id === id ? timeline : undefined;
}

// What happened to one action: every execution attempt and its audit chain.
export function ActionRecord({ detail, timeline: current }: { detail: IntentDetailResponse; timeline: TimelineState | undefined }) {
  const { t } = useI18n();
  const E = t.execution;
  const { attempts = [] } = detail;
  return (
    <>
      {attempts.length > 0 && (
        <Section
          title={E.attemptsTitle}
          meta={<><span className="text-slate-500">{attempts.length}</span>{attempts.at(-1)?.outcome && <StatusBadge value={attempts.at(-1)?.outcome} />}</>}
        >
          <ol className="space-y-2">{attempts.map(a => <AttemptCard key={a.attempt_id} attempt={a} />)}</ol>
        </Section>
      )}
      {current?.data && <Timeline data={current.data} />}
      {current?.failed && <p role="alert" className="text-sm text-rose-700">{E.timelineError}</p>}
    </>
  );
}

// ActionRecord for a page that shows nothing between the two.
export function ActionHistory({ detail }: { detail: IntentDetailResponse }) {
  const timeline = useTimeline(detail.intent);
  return (
    <>
      <ReevaluationNote events={timeline?.data?.events || []} intent={detail.intent} />
      <ActionRecord detail={detail} timeline={timeline} />
    </>
  );
}
