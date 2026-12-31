import type { AuditEvent, IntentSummary, PolicyHit, PolicyResult, QueueCounts, QueueView } from './types';

export function queueTotal(counts: QueueCounts, view: QueueView): number {
  if (view === 'exceptions') return counts.quarantined + counts.unknown;
  if (view === 'attention') return counts.actionable_by_me + counts.waiting_others + counts.quarantined + counts.unknown;
  return counts[view];
}

// Only applies on first entry, never during polling or after choosing a filter.
export function initialQueue(counts: QueueCounts): QueueView {
  if (counts.actionable_by_me || !counts.all) return 'actionable_by_me';
  return counts.waiting_others ? 'waiting_others' : 'all';
}

// The executor may return fields named "hits" or "policy_version". They are
// not a policy decision. Read completed actions from their own audit events.
export function policyRecord(intent: IntentSummary | null, events: AuditEvent[] = []) {
  const evaluation = intent && ['PENDING_APPROVAL', 'QUARANTINED', 'REJECTED'].includes(intent.state)
    && intent.result?.policy_version === intent.policy_version ? intent.result as PolicyResult : undefined;
  const record = intent && events.slice().reverse().find(event =>
    event.tenant_id === intent.tenant_id && event.action_id === intent.action_id &&
    event.policy_version === intent.policy_version && Array.isArray(event.details?.hits));
  const hits = evaluation?.hits ?? (record?.details?.hits as PolicyHit[] | undefined) ?? [];
  const reason = evaluation?.reason_code || record?.reason_code;
  const matched = hits.length ? hits : (evaluation?.matched_rules ?? record?.matched_rules ?? [])
    .map(rule_id => ({ rule_id, decision: undefined, reason_code: '' }));
  const primary = reason && hits.some(hit => hit.reason_code === reason) ? reason : undefined;
  return { evaluation, matched, reason, primary, decision: evaluation?.decision || record?.decision };
}
