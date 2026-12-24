import type { Attempt, GrantView, IntentDetailResponse, IntentSummary } from './types';

// APPROVED means "permitted, waiting for a worker".
export const RUNNING_STATES = ['APPROVED', 'RECHECKING', 'EXECUTING'] as const;
export type RunningState = (typeof RUNNING_STATES)[number];

export function isRunning(state?: string): state is RunningState {
  return (RUNNING_STATES as readonly string[]).includes(state || '');
}

const FINAL_STATES = ['SUCCEEDED', 'FAILED', 'REJECTED', 'EXPIRED'];

export function isFinal(state?: string): boolean {
  return FINAL_STATES.includes(state || '');
}

// Changes without anybody deciding: a worker runs it, or asks the downstream.
export function movesByItself(intent: IntentSummary): boolean {
  return isRunning(intent.state) || (intent.state === 'UNKNOWN' && !!intent.next_run_at);
}

// Longer than the execution window (5 minutes) and the longest pause between two
// queries (10 minutes). Whatever has not moved by then has no worker.
export const GIVE_UP_AFTER = 12 * 60_000;

// Milliseconds until the next refresh, or undefined to stop. idle is how long the
// action has not changed.
export function nextRefresh(intent: IntentSummary, now: number, idle: number): number | undefined {
  if (!movesByItself(intent) || idle >= GIVE_UP_AFTER) return undefined;
  if (intent.state === 'UNKNOWN') {
    const due = Date.parse(intent.next_run_at!) + 2000 - now;
    return Math.min(Math.max(due, 5000), 60_000);
  }
  return idle < 10_000 ? 1000 : idle < 60_000 ? 3000 : 10_000;
}

// The same rule as Intent.CurrentGrants on the server: approvals of an earlier
// round, action hash or policy version permit nothing.
export function currentGrants(detail?: IntentDetailResponse | null): GrantView[] {
  if (!detail) return [];
  const { intent } = detail;
  return detail.approval_grants.filter(g =>
    (g.round || 1) === (intent.approval_round || 1) && g.action_hash === intent.action_hash && g.policy_version === intent.policy_version);
}

const CREDENTIAL_SKEW = 30_000;

// Until then the downstream could accept the request that was already sent.
export function credentialLiveUntil(detail: IntentDetailResponse): number | undefined {
  const ends = (detail.attempts || []).flatMap(a => (a.credential_expires_at ? [Date.parse(a.credential_expires_at)] : []));
  return ends.length ? Math.max(...ends) + CREDENTIAL_SKEW : undefined;
}

export interface Reconciliation {
  phase: 'waiting' | 'exhausted' | 'manual';
  queries: number;
  lastResult?: string;
  nextAt?: string;
}

// Undefined when the action is not UNKNOWN or the server does not say.
export function reconciliation({ intent, attempts }: IntentDetailResponse): Reconciliation | undefined {
  if (intent.state !== 'UNKNOWN' || intent.approval_round === undefined) return undefined;
  const last: Attempt | undefined = attempts?.at(-1);
  // reconcile_count also counts the turn in which the system found nobody to ask.
  const queries = last ? last.query_count || 0 : intent.reconcile_count || 0;
  if (intent.next_run_at) return { phase: 'waiting', queries, lastResult: last?.last_query_result, nextAt: intent.next_run_at };
  return { phase: queries > 0 ? 'exhausted' : 'manual', queries, lastResult: last?.last_query_result };
}

export function resolutionOf(intent: IntentSummary): 'manual' | 'automatic' | undefined {
  if (intent.manual_resolved_by) return 'manual';
  return intent.manual_resolve_evidence_ref ? 'automatic' : undefined;
}
