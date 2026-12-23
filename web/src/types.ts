export type IntentState =
  | 'CREATED'
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'RECHECKING'
  | 'EXECUTING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'EXPIRED'
  | 'REJECTED'
  | 'QUARANTINED'
  | 'UNKNOWN';

export type Decision = 'allow' | 'deny' | 'approve' | 'quarantine';

export interface ApproverIdentity {
  approver_id: string;
  tenant_id: string;
  allowed_routes: string[];
  can_manage?: boolean;
}

export interface DemoWorkspace {
  id: string;
  label: string;
  default_role: string;
  description?: string;
}

export interface DemoRole {
  id: string;
  label: string;
  kind: string;
  tenant_id: string;
  workspace?: string;
  allowed_routes?: string[];
  description?: string;
  token?: string;
}

export interface PolicyMeta {
  tool: string;
  tool_version: string;
  target_type: string;
  policy_path: string;
  policy_version: string;
  rule_count: number;
}

export interface MetaResponse {
  version: string;
  demo_mode: boolean;
  shadow_mode?: boolean;
  storage_mode?: 'memory' | 'mysql';
  approver: ApproverIdentity;
  policies: PolicyMeta[];
  demo_workspace?: string;
  demo_workspaces?: DemoWorkspace[];
  demo_roles?: DemoRole[];
}

export interface StatsResponse {
  tenant_id: string;
  total: number;
  by_state: Record<string, number>;
  eval: {
    total_evaluations: number;
    by_decision: Record<string, number>;
    p50_us: number;
    p95_us: number;
    p99_us: number;
  };
}

export interface UntrustedAction {
  tool: { name: string; version: string };
  target: { type: string; id: string };
  arguments: Record<string, unknown>;
  evidence_refs?: string[];
  intent_summary?: string;
}

export interface PolicyHit {
  rule_id: string;
  decision: Decision;
  reason_code: string;
}

export interface PolicyResult {
  decision: Decision;
  reason_code: string;
  policy_version: string;
  matched_rules: string[];
  hits?: PolicyHit[];
  approval_routes?: string[];
  self_approval_disallowed?: Record<string, boolean>;
  notify_channels?: string[];
  cel_cost: number;
}

export interface IntentSummary {
  tenant_id: string;
  action_id: string;
  actor_id: string;
  subject_id?: string;
  tool_name: string;
  idempotency_key: string;
  action_hash: string;
  policy_version: string;
  state: IntentState;
  failure_class?: string;
  failure_reason?: string;
  required_routes: string[];
  fact_snapshot_hash?: string;
  fact_source_version?: string;
  fact_snapshot?: Record<string, unknown>;
  executor_id?: string;
  execution_attempt_id?: string;
  approved_at?: string;
  expires_at: string;
  manual_resolved_by?: string;
  manual_resolved_at?: string;
  manual_resolve_evidence_ref?: string;
  quarantine_reviewed_by?: string;
  quarantine_review_reason?: string;
  quarantine_reviewed_at?: string;
  // Since v0.4. An older server leaves all of them out.
  approval_round?: number;
  claim_count?: number;
  reconcile_count?: number;
  next_run_at?: string;
  lease_until?: string;
  version: number;
  created_at: string;
  updated_at: string;
  action?: UntrustedAction;
  result?: PolicyResult | Record<string, unknown>;
}

export interface GrantView {
  route_id: string;
  round?: number;
  action_hash: string;
  policy_version: string;
  approved_by: string;
  token_id?: string;
  token_hash?: string;
  approved_at: string;
  expires_at: string;
}

export interface Attempt {
  attempt_id: string;
  worker_id?: string;
  created_at?: string;
  sent_at?: string;
  credential_expires_at?: string;
  finished_at?: string;
  outcome?: string;
  outcome_detail?: unknown;
  late?: boolean;
  query_count?: number;
  last_query_at?: string;
  last_query_result?: string;
}

export type ManualAction =
  | 'approve' | 'reject' | 'release_quarantine' | 'close_quarantine' | 'resolve_unknown' | 'resolve_not_applied';

// What an action did to one limit of its tool. Only tools with limits have it.
export interface LimitUse {
  name: string;
  dimension: LimitDimension;
  window: LimitWindow;
  principal: string;
  window_start: string;
  amount: number;
  // The sum of all earlier actions in the window, as the policy was told.
  before: number;
  state: 'held' | 'settled' | 'released';
}

// What a parser found in the SQL argument of an action.
export interface Inspection {
  statement: string;
  has_where: boolean;
  where_is_constant: boolean;
  has_limit: boolean;
  has_subquery: boolean;
  locks_rows: boolean;
  tables?: string[];
  functions?: string[];
  bound_columns?: string[];
}

export interface IntentDetailResponse {
  intent: IntentSummary;
  approval_grants: GrantView[];
  attempts?: Attempt[];
  limits?: LimitUse[];
  inspection?: Inspection;
  // What the signed-in reviewer may do right now.
  manual_actions?: ManualAction[];
}

export interface TimelineResponse {
  events?: AuditEvent[];
  chain?: { verified?: boolean; error?: string };
}

export type ResolveOutcome = 'SUCCEEDED' | 'FAILED' | 'NOT_APPLIED';

export interface RuleSummary {
  id: string;
  decision: Decision;
  reason_code: string;
  approval_route?: string;
  disallow_self_approval?: boolean;
  notify?: string[];
  condition?: string;
  require?: string[];
}

export type LimitDimension = 'actor' | 'subject' | 'target' | 'tenant';
export type LimitWindow = 'hour' | 'day';

export interface LimitRule {
  name: string;
  dimension: LimitDimension;
  window: LimitWindow;
  // "arguments.<name>"; without it every action counts 1.
  sum?: string;
  timezone?: string;
}

export interface InspectSettings {
  kind: string;
  argument: string;
  allow_statements: string[];
  allow_tables?: string[];
  allow_functions?: string[];
}

export interface ActivePolicy extends PolicyMeta {
  rules: RuleSummary[];
  yaml: string;
  // Since v0.5, and only for a tool from an action bundle.
  limits?: LimitRule[];
  inspect?: InspectSettings;
  // A bundle that is shared with other tenants only says how many callers it lists.
  access?: { tenants: string[]; callers?: string[]; caller_count?: number };
  approval?: { distinct_approvers: boolean; allow_self_approval: boolean };
  facts_protocol?: string;
  executor_protocol?: string;
}

export interface ReplayDiffEntry {
  case: string;
  baseline: PolicyResult;
  candidate?: PolicyResult;
  changed: boolean;
}

export interface ReplayReport {
  total: number;
  changed: number;
  results: ReplayDiffEntry[];
}

export interface AuditEvent {
  event_id?: string;
  occurred_at: string;
  event_type: string;
  tenant_id: string;
  action_id: string;
  actor_id?: string;
  subject_id?: string;
  agent_id?: string;
  trace_id?: string;
  tool?: string;
  state?: string;
  decision?: string;
  reason_code?: string;
  matched_rules?: string[];
  token_id?: string;
  token_hash?: string;
  policy_version?: string;
  action_hash?: string;
  fact_snapshot_hash?: string;
  details?: Record<string, unknown>;
  event_hash?: string;
  demo_summary?: DemoAuditSummary;
}

export interface DemoAuditSummary {
  amount_minor?: number;
  target_id?: string;
}

export interface DemoOrder {
  order_id: string;
  paid_minor: number;
  refunded_minor: number;
  remaining_refundable_minor: number;
  status: string;
  version: number;
}

export interface DemoPayee {
  payee_id: string;
  legacy_available_minor: number;
  new_available_minor: number;
  version: number;
}

export interface DemoDatabase {
  database_id: string;
  environment: string;
  estimated_rows: number;
  row_estimate_available: boolean;
  rows_updated: number;
  version: number;
}

export interface DemoPullRequest {
  pr_id: string;
  title: string;
  base_branch: string;
  head_sha: string;
  ai_authored: boolean;
  changed_lines: number;
  touches_sensitive_path: boolean;
  status: string;
  ci_exit_code: number;
  version: number;
}

export interface Ledger {
  tenant_id: string;
  workspace?: string;
  round: number;
  orders?: DemoOrder[];
  payees?: DemoPayee[];
  databases?: DemoDatabase[];
  pull_requests?: DemoPullRequest[];
}

export interface NotificationPreview {
  platform: 'feishu' | 'slack' | 'wecom' | 'dingtalk' | 'generic';
  title: string;
  markdown: string;
  payload: unknown;
}

export interface StepNotificationGroup {
  channel_id: string;
  previews: NotificationPreview[];
}

export interface DemoStep {
  method: 'POST' | 'GET';
  path: string;
  request: UntrustedAction;
  checked?: {
    source_version: string;
    snapshot_hash: string;
    facts: Record<string, string | number | boolean>;
  };
  notifications?: StepNotificationGroup[];
  http_status: number;
  response: Partial<PolicyResult> & {
    status?: IntentState;
    action_id?: string;
    actor_id?: string;
    failure_reason?: string;
    replayed?: boolean;
    error?: string;
    probed_action_id?: string;
    foreign_workspace?: string;
    caller_workspace?: string;
  };
}

export interface DemoRun {
  scenario: string;
  steps: DemoStep[];
  before: Ledger;
  after?: Ledger;
  pending_action_id?: string;
}
