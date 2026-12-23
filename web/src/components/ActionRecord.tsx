import { AlertTriangle, ChevronRight, Clock, Link2, Link2Off, Loader2, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, ApiError } from '../api';
import { useAuth } from '../AuthContext';
import { isRunning, reconciliation, resolutionOf } from '../execution';
import { fill, useI18n } from '../i18n';
import type { Attempt, IntentDetailResponse, TimelineResponse } from '../types';
import { CopyHash, formatTime, StatusBadge } from './ui';

// The current state of an action, never a past one: a running action says so in words.
export function LiveState({ state }: { state?: string }) {
  const { t } = useI18n();
  if (!isRunning(state)) return <StatusBadge value={state} />;
  const Icon = state === 'APPROVED' ? Clock : Loader2;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title={t.execution.runningHint[state]}>
      <StatusBadge value={state} />
      <span className="inline-flex items-center gap-1 font-sans text-[11px] font-medium text-sky-800">
        <Icon className={`h-3 w-3 shrink-0 ${state === 'APPROVED' ? '' : 'motion-safe:animate-spin'}`} aria-hidden="true" />
        {t.execution.running[state]}
      </span>
    </span>
  );
}

export type PollStatus = 'ok' | 'failing' | 'stopped';

function PollNote({ status, onRefresh }: { status: PollStatus; onRefresh: () => void }) {
  const { t } = useI18n();
  const E = t.execution;
  if (status !== 'stopped') return <p className="mt-1 opacity-80">{status === 'failing' ? E.refreshFailed : E.autoRefresh}</p>;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <p>{E.refreshStopped}</p>
      <button
        type="button"
        onClick={onRefresh}
        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
      >
        <RefreshCw className="h-3 w-3" aria-hidden="true" />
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
    <div role="status" className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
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
  const E = t.execution;
  const r = reconciliation(detail);
  if (!r) return null;
  const text = r.phase === 'waiting' ? fill(E.reconcileWaiting, { time: formatTime(r.nextAt) })
    : r.phase === 'exhausted' ? E.reconcileExhausted : E.reconcileManual;
  return (
    <div role="status" className="rounded-md border border-border bg-white px-3 py-2 text-xs text-slate-700">
      <strong className="font-semibold text-slate-900">{E.reconcileTitle}</strong>
      <p className="mt-1">{text}</p>
      {r.phase !== 'manual' && (
        <>
          <p className="mt-1">{fill(E.reconcileQueries, { n: r.queries })}</p>
          {r.lastResult && <p className="mt-1">{E.reconcileLast} <code className="font-mono text-[11px]">{r.lastResult}</code></p>}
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
      {intent.manual_resolve_evidence_ref && <> <code className="font-mono text-[11px] [overflow-wrap:anywhere]">{intent.manual_resolve_evidence_ref}</code></>}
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
    <li className="rounded-md border border-border bg-white p-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <CopyHash value={attempt.attempt_id} length={16} />
        {attempt.outcome && <StatusBadge value={attempt.outcome} />}
        {attempt.late && (
          <span className="rounded bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-900 ring-1 ring-inset ring-amber-200">{E.attemptLate}</span>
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
          <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-slate-50 p-2.5 font-mono text-[11px] text-slate-700">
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

function Section({ title, meta, open, children }: { title: string; meta?: React.ReactNode; open?: boolean; children: React.ReactNode }) {
  return (
    <details open={open} className="group rounded-md border border-border bg-slate-50/60">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 px-3 py-2 text-xs [&::-webkit-details-marker]:hidden">
        <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400 transition-transform group-open:rotate-90" aria-hidden="true" />
        <span className="font-semibold text-slate-800">{title}</span>
        {meta}
      </summary>
      <div className="px-3 pb-3">{children}</div>
    </details>
  );
}

function Timeline({ data }: { data: TimelineResponse }) {
  const { t } = useI18n();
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
            <span className="inline-flex items-center gap-1 text-emerald-800"><Link2 className="h-3.5 w-3.5" aria-hidden="true" />{E.chainVerified}</span>
          )}
          {events.length === 0 && <span className="text-amber-800">{E.chainUnverified}</span>}
          {broken && (
            <span className="inline-flex items-center gap-1 font-semibold text-rose-700"><Link2Off className="h-3.5 w-3.5" aria-hidden="true" />{E.chainBroken}</span>
          )}
        </>
      }
    >
      {broken && (
        <div role="alert" className="mb-2 flex items-start gap-2 rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <div>{E.chainBrokenHint}{data.chain?.error && <code className="mt-1 block font-mono text-[11px]">{data.chain.error}</code>}</div>
        </div>
      )}
      {events.length === 0 ? <p className="text-xs text-slate-500">{E.timelineEmpty}</p> : (
        <ol tabIndex={0} aria-label={E.timelineAria} className="max-h-80 divide-y divide-slate-100 overflow-y-auto rounded-md border border-border bg-white">
          {events.map((ev, i) => (
            <li key={ev.event_id || i} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-3 py-2 text-xs">
              <time dateTime={ev.occurred_at} className="shrink-0 font-mono text-[11px] text-slate-500">{formatTime(ev.occurred_at)}</time>
              <div className="min-w-0 flex-1 basis-48">
                <span className="text-slate-900">{labels[ev.event_type] || ev.event_type}</span>
                <span className="ml-2 font-mono text-[11px] text-slate-500 [overflow-wrap:anywhere]">
                  {[labels[ev.event_type] && ev.event_type, ev.reason_code, ev.actor_id].filter(Boolean).join(' · ')}
                </span>
              </div>
              {ev.state && <StatusBadge value={ev.state} />}
            </li>
          ))}
        </ol>
      )}
    </Section>
  );
}

// What happened to one action: every execution attempt and its audit chain.
export function ActionRecord({ detail }: { detail: IntentDetailResponse }) {
  const { token } = useAuth();
  const { t } = useI18n();
  const E = t.execution;
  const { intent, attempts = [] } = detail;
  const [timeline, setTimeline] = useState<{ id: string; data?: TimelineResponse; failed?: boolean }>();

  // A query of the downstream adds events without a new version.
  useEffect(() => {
    const ctrl = new AbortController();
    const id = intent.action_id;
    api.timeline(token, id, ctrl.signal).then(
      data => { if (!ctrl.signal.aborted) setTimeline({ id, data }); },
      e => {
        // A server before v0.4 has no timeline.
        if (!ctrl.signal.aborted) setTimeline(e instanceof ApiError && e.status === 404 ? undefined : { id, failed: true });
      },
    );
    return () => ctrl.abort();
  }, [token, intent.action_id, intent.version, intent.reconcile_count, intent.next_run_at]);

  const current = timeline?.id === intent.action_id ? timeline : undefined;
  if (!attempts.length && !current) return null;
  return (
    <div className="space-y-2">
      {attempts.length > 0 && (
        <Section
          title={E.attemptsTitle}
          open={intent.state === 'UNKNOWN' || undefined}
          meta={<><span className="text-slate-500">{attempts.length}</span>{attempts.at(-1)?.outcome && <StatusBadge value={attempts.at(-1)?.outcome} />}</>}
        >
          <ol className="space-y-2">{attempts.map(a => <AttemptCard key={a.attempt_id} attempt={a} />)}</ol>
        </Section>
      )}
      {current?.data && <Timeline data={current.data} />}
      {current?.failed && <p role="alert" className="text-xs text-rose-700">{E.timelineError}</p>}
    </div>
  );
}
