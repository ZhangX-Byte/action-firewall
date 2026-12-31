import type { ActivePolicy, AuditEvent, Decision, PolicyRelease, ReleaseReport, ReleaseState, ReportChanges, RuleChange, ShadowCount } from './types';

// The rules for policy releases are on the server (internal/release). What is here only
// tells people beforehand what it would say.

export type ReleaseStep = 'validate' | 'shadow' | 'approve' | 'reject' | 'activate' | 'rollback';

// The most likely next step first.
const STEPS: Record<ReleaseState, ReleaseStep[]> = {
  DRAFT: ['validate', 'reject'],
  VALIDATED: ['shadow', 'approve', 'validate', 'reject'],
  SHADOW: ['approve', 'validate', 'reject'],
  APPROVED: ['activate', 'validate', 'reject'],
  ACTIVE: [],
  RETIRED: ['rollback'],
  REJECTED: [],
};

export function nextSteps(release: Pick<PolicyRelease, 'state'>): ReleaseStep[] {
  return STEPS[release.state] || [];
}

// Never present a shadow comparison or an older activation as a live hit.
export function firstLiveHit(events: AuditEvent[], tenant: string, release: PolicyRelease, since: string, order: 'asc' | 'desc' = 'desc') {
  const ids = new Set(release.report?.rules?.filter(r => r.kind === 'added' || r.kind === 'changed').map(r => r.rule_id).filter(Boolean));
  if (!release.policy_version || release.state !== 'ACTIVE' || !tenant || !ids.size) return;
  return (order === 'asc' ? events : events.slice().reverse()).find(ev => ev.tenant_id === tenant && ev.tool === release.tool && ev.action_id &&
    ev.event_type === 'action.evaluated' && ev.policy_version === release.policy_version &&
    ev.details?.shadow_mode === false && !ev.details.shadow && Date.parse(ev.occurred_at) >= Date.parse(since) &&
    ev.matched_rules?.some(id => ids.has(id)))?.action_id;
}

export interface MatchProgress { offset: number; id?: string; done: boolean }

// Ascending pages can stop at the first match. Bound work for quiet rules
// and retain only a resume position, never batches of audit payloads.
export async function findLiveHit(
  tenant: string, release: PolicyRelease, since: string, start: number, signal: AbortSignal,
  load: (offset: number) => Promise<{ events: AuditEvent[]; total: number; order?: 'asc' }>,
  progress: (page: MatchProgress) => void,
) {
  let offset = start;
  for (let i = 0; i < 10 && !signal.aborted; i++) {
    const { events, total, order } = await load(offset);
    if (signal.aborted) return;
    // An older server may ignore oldest_since and silently send newest first.
    if (order !== 'asc' || (!events.length && offset < total)) throw new Error('Invalid audit page');
    const id = firstLiveHit(events, tenant, release, since, order);
    offset += events.length;
    const done = !!id || offset >= total;
    progress({ offset, done, id });
    if (done) return;
  }
}

// The states that lead to production. REJECTED and RETIRED are exits.
export const PATH: ReleaseState[] = ['DRAFT', 'VALIDATED', 'SHADOW', 'APPROVED', 'ACTIVE'];

// The same rule as staging.SamePrincipal.
export function samePerson(a?: string, b?: string): boolean {
  const [x, y] = [a, b].map((s) => (s || '').trim().toLowerCase());
  return x !== '' && x === y;
}

export type Obstacle = 'unavailable' | 'sameAuthor' | 'policyMoved' | 'shadowTaken';

// Why the server would refuse a step, whoever waits and whatever is filled in.
// shadowing is the release of the tool that is in SHADOW.
export function obstacle(step: ReleaseStep, release: PolicyRelease, policy: ActivePolicy, me: string, shadowing?: string): Obstacle | undefined {
  if (step === 'reject' || step === 'rollback') return undefined;
  if (step === 'approve' && samePerson(release.author, me)) return 'sameAuthor';
  if (policy.unavailable) return 'unavailable';
  if (step === 'shadow' && shadowing && shadowing !== release.release_id) return 'shadowTaken';
  const compared = release.report?.active_version;
  if ((step === 'approve' || step === 'activate') && compared && compared !== policy.policy_version) return 'policyMoved';
  return undefined;
}

const VALIDATION_MAX_AGE = 24 * 3600_000;

// Only a hint, since the clock of this computer may be off.
export function validationTooOld(release: PolicyRelease, now: number): boolean {
  return !!release.validated_at && now - Date.parse(release.validated_at) >= VALIDATION_MAX_AGE;
}

export function reasonRequired(step: ReleaseStep, state: ReleaseState): boolean {
  return step === 'reject' || step === 'rollback' || (step === 'approve' && state === 'VALIDATED');
}

// Weakest first. A decision that is not listed is taken for the weakest, as on the server.
const DECISIONS: Decision[] = ['allow', 'approve', 'quarantine', 'deny'];
const strictness = (decision: string) => (DECISIONS as string[]).indexOf(decision);

export interface Pair {
  before: string;
  after: string;
  count: number;
}

// What ends up weakest comes first, then what comes from furthest away.
function sortPairs(pairs: Pair[]): Pair[] {
  return pairs.sort((a, b) =>
    strictness(a.after) - strictness(b.after) || strictness(b.before) - strictness(a.before) || b.count - a.count);
}

// The totals of a report by decisions, from keys such as "deny to allow".
export function pairsOf(changes: ReportChanges): Pair[] {
  return sortPairs(Object.entries(changes.pairs || {}).map(([key, count]) => {
    const [before, after = ''] = key.split(' to ');
    return { before, after, count };
  }));
}

// Decisions that no replayed action got from either policy: nothing is known about them.
export function untested(report: ReleaseReport): Decision[] {
  const seen = new Set(Object.keys(report.unchanged || {}));
  for (const changes of [report.loosened, report.tightened, report.relabeled]) {
    for (const { before, after } of pairsOf(changes)) seen.add(before).add(after);
  }
  return DECISIONS.filter((d) => !seen.has(d));
}

// Whether a change of a rule permits more (-1 if the server says so, 0 if it looks like it), may do both (1), permits less (2) or only
// names things differently (3).
function severity({ kind, loosens, fields = [] }: RuleChange): number {
  if (loosens) return -1;
  const field = (name: string) => fields.find((f) => f.field === name);
  const decision = field('decision');
  if (kind === 'reordered') return 3;
  if (kind === 'added') return decision?.after === 'allow' ? 0 : decision?.after === 'deny' ? 2 : 1;
  if (kind === 'removed') return decision?.before === 'allow' ? 2 : 0;
  if (decision) return strictness(decision.after || '') < strictness(decision.before || '') ? 0 : 2;
  const self = field('disallow_self_approval');
  if (self?.after === 'false') return 0;
  if (field('condition') || field('require') || field('approval_route')) return 1;
  return self ? 2 : 3;
}

export function bySeverity(rules: RuleChange[]): RuleChange[] {
  return [...rules].sort((a, b) => severity(a) - severity(b));
}

export const isWeaker = (before = '', after = '') => strictness(after) < strictness(before);

export const sumOf = (counts?: Record<string, number>) => Object.values(counts || {}).reduce((a, b) => a + b, 0);

export interface ShadowSummary {
  total: number;
  same: number;
  weaker: Pair[];
  stricter: Pair[];
}

export function shadowSummary(stats: ShadowCount[]): ShadowSummary {
  const byPair = new Map<string, Pair>();
  for (const { active_decision: before, shadow_decision: after, evaluations } of stats) {
    const key = `${before} ${after}`;
    const pair = byPair.get(key) || { before, after, count: 0 };
    pair.count += evaluations;
    byPair.set(key, pair);
  }
  const all = sortPairs([...byPair.values()]);
  const count = (pairs: Pair[]) => pairs.reduce((sum, p) => sum + p.count, 0);
  return {
    total: count(all),
    same: count(all.filter((p) => p.before === p.after)),
    weaker: all.filter((p) => strictness(p.after) < strictness(p.before)),
    stricter: all.filter((p) => strictness(p.after) > strictness(p.before)),
  };
}

// The API redacts the tenant list. Caller wildcards say nothing about tenancy.
export function sharedWithOthers(policy: ActivePolicy): boolean {
  return policy.policy_scope === 'shared';
}

export interface Reevaluation {
  at: string;
  from: string;
  to: string;
  state?: string;
  decision?: string;
  reason?: string;
  seq: number;
  releaseId: string; // empty: the policy file
}

// When and how an action was evaluated again because the policy had changed.
export function reevaluations(events: AuditEvent[]): Reevaluation[] {
  return events.filter((ev) => ev.event_type === 'policy.reevaluated').map((ev) => {
    const d = ev.details || {};
    const text = (key: string) => (typeof d[key] === 'string' ? String(d[key]) : '');
    return {
      at: ev.occurred_at, from: text('from_version'), to: text('to_version'), state: ev.state, decision: ev.decision,
      reason: ev.reason_code, seq: Number(d.policy_seq) || 0, releaseId: text('release_id'),
    };
  });
}
