import { ApiError, UnreachableError } from '../api';
import { formatTime } from '../components/ui';
import type { IntentSummary } from '../types';
import { fill, type Messages } from '.';

// Plain words for the failure codes that people have to act on. The code itself
// is always shown next to them.
export function explainFailure(intent: Pick<IntentSummary, 'failure_class' | 'failure_reason'>, t: Messages): string | undefined {
  const reasons = t.execution.reasons as Record<string, string>;
  return reasons[intent.failure_reason || ''] || reasons[intent.failure_class || ''];
}

// liveUntil is when a refused NOT_APPLIED can be recorded.
export function explainError(e: unknown, t: Messages, fallback: string, liveUntil?: number): string {
  if (e instanceof UnreachableError) return t.login.unreachable;
  if (!(e instanceof ApiError)) return e instanceof Error && e.message ? e.message : fallback;
  if (e.code === 'execution_may_still_be_applied') {
    return liveUntil && liveUntil > Date.now()
      ? fill(t.errors.credentialLive, { time: formatTime(new Date(liveUntil).toISOString()) })
      : t.errors.credentialLiveSoon;
  }
  const text = (t.errors as Record<string, string>)[e.code] || (t.login.failures as Record<string, string>)[e.code];
  if (!text) return e.message;
  const detail = e.code === 'watch_invalid' && e.message && e.message !== e.code ? ` — ${e.message}` : '';
  const trace = e.body && typeof e.body === 'object' && 'trace_id' in e.body ? ` · ${String(e.body.trace_id)}` : '';
  return `${text}${detail} (${e.code}${trace})`;
}

// The same codes mean something else for a release than for an action.
export function explainReleaseError(e: unknown, t: Messages, fallback: string): string {
  if (e instanceof UnreachableError) return t.login.unreachable;
  if (!(e instanceof ApiError)) return e instanceof Error && e.message ? e.message : fallback;
  const text = (t.releases.errors as Record<string, string>)[e.code];
  if (!text) return explainError(e, t, fallback);
  const trace = e.body && typeof e.body === 'object' && 'trace_id' in e.body ? ` · ${String(e.body.trace_id)}` : '';
  return `${text} (${e.code}${trace})`;
}
