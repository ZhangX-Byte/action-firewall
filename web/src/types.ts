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
  // null for somebody without a route.
  allowed_routes: string[] | null;
  can_manage?: boolean;
  // May publish policies, for every tenant. Neither a route nor can_manage implies it.
  policy_admin?: boolean;
  // May manage tenant-scoped Watch rules. Independent of policy_admin and can_manage.
  watch_admin?: boolean;
  // Who has signed the token. Without it, it is a fixed one of the gateway.
  issuer?: string;
}

export interface WorkspaceMember {
  id: string;
  can_approve: boolean;
  can_manage: boolean;
  policy_admin: boolean;
  watch_admin: boolean;
  rules: { tool: string; rule: string; reason_code: string; step?: number }[];
}

export interface ApprovalStep {
  mode: 'any' | 'all';
  members: string[];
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
  can_manage?: boolean;
  policy_admin?: boolean;
  watch_admin?: boolean;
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
  watch_version?: string;
  watch_count?: number;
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

export type QueueTab = 'actionable_by_me' | 'waiting_others' | 'quarantined' | 'unknown' | 'all';
export type QueueView = QueueTab | 'attention' | 'exceptions';
export type QueueCounts = Record<QueueTab, number>;

export interface QueueOverview {
  counts: QueueCounts;
  total: number;
  items: IntentSummary[];
  open_by_tool: Record<string, number>;
  by_state: Record<string, number>;
  recent: IntentSummary[];
}
export interface IntegrationStatus {
  configured: boolean;
  protocol?: string;
  supports_query?: boolean;
}

export interface ActionSummary {
  member_approvals?: boolean;
  approval_steps?: ApprovalStep[][];
  tool: string; tool_version: string; description?: string; target_type: string;
  loaded: boolean; rule_count: number; policy_version?: string;
  watch_version?: string; watch_count?: number;
  origin?: 'bundle' | 'file' | 'local_gate';
  can_release?: boolean;
  can_edit?: boolean; revision?: number;
  key_arguments?: string[];
  policy_source?: 'console' | 'file';
  approval_routes?: string[];
  executor_status?: IntegrationStatus;
  facts_status?: IntegrationStatus;
}
export interface ActionInfo extends ActionSummary {
  connection?: {
    mode: 'admission' | 'downstream' | 'shadow' | 'unavailable' | 'unconfigured' | 'demo';
    supports_query: boolean;
    direct_access: 'unverified';
    last_received_at?: string;
    last_state?: IntentState;
    fact_types: Record<string, 'integer' | 'boolean' | 'currency'>;
  };
  policy_scope?: 'workspace' | 'shared';
  arguments: { required?: string[]; properties: Record<string, { type: string; minimum?: number; maximum?: number; enum?: string[]; max_length?: number }> };
  facts: string[]; rules: RuleSummary[];
  public_watches?: PublicWatchRuleSummary[];
  distinct_approvers: boolean; allow_self_approval?: boolean; approval_ttl?: string;
  policy_seq?: number;
  release_id?: string;
  has_limits?: boolean;
  has_inspector?: boolean;
  notify_channels?: string[];
}

export interface IntentSummary {
  request_id?: string;
  agent_id?: string;
  actor_type?: string;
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
  // Since v0.6. Rounds of older versions count from created_at.
  round_started_at?: string;
  // When a reminder went out in this round.
  escalated_at?: string;
  // Only in the inbox.
  routes?: RouteView[];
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
  // Whose right was used, if it was not the own one.
  on_behalf_of?: string;
  delegation_id?: string;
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

// How one route stands and what the signed-in person can do about it.
export interface RouteView {
  step?: number;
  members?: string[];
  waiting_previous?: boolean;
  rule_id?: string;
  route_id: string;
  status: 'open' | 'granted';
  granted_by?: string;
  granted_on_behalf_of?: string;
  // Only this person decides, or somebody who stands in.
  assigned_to?: string;
  may_approve: boolean;
  // Approving works without a delegation.
  own_right?: boolean;
  may_reassign: boolean;
  delegations?: { delegation_id: string; delegator: string; ends_at: string }[];
}

export interface Reassignment {
  route_id: string;
  round: number;
  assigned_to: string;
  assigned_by: string;
  reason?: string;
  assigned_at: string;
}

export interface DelegationView {
  delegation_id: string;
  route_id: string;
  delegator: string;
  delegate: string;
  reason?: string;
  created_at: string;
  ends_at: string;
  ended_at?: string;
  ended_by?: string;
  active: boolean;
  // Active, and the delegator still has the route as far as the gateway knows.
  usable: boolean;
  may_end: boolean;
}

// Without complete, people from an identity provider are missing.
export interface KnownApprovers {
  approvers: string[];
  complete: boolean;
}

export type ManualAction =
  | 'reassign' | 'approve' | 'reject' | 'release_quarantine' | 'close_quarantine' | 'resolve_unknown' | 'resolve_not_applied';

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
  demo_reviewers?: string[];
  member_steps?: Record<string, Pick<RouteView, 'members' | 'step'>>;
  notification_previews?: StepNotificationGroup[];
  watch_notification_previews?: WatchNotificationPreviewGroup[];
  alerts?: ActionAlert[];
  alerts_unavailable?: boolean;
  intent: IntentSummary;
  approval_grants: GrantView[];
  // Empty unless the action waits for approval.
  routes?: RouteView[];
  // Those of all rounds, the oldest first.
  reassignments?: Reassignment[];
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
  approval_steps?: ApprovalStep[];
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
  policy_scope?: 'workspace' | 'shared';
  member_approvals?: boolean;
  display_name?: string;
  rules: RuleSummary[];
  yaml: string;
  // Since v0.6. seq is that of the latest activation, 0 before the first one.
  source?: 'file' | 'console';
  seq?: number;
  release_id?: string;
  // The deployed file says something else than the release in use.
  file_ignored?: boolean;
  // This process cannot use the release. rules and yaml are those of the file then.
  unavailable?: boolean;
  // Since v0.5, and only for a tool from an action bundle.
  limits?: LimitRule[];
  inspect?: InspectSettings;
  // A bundle that is shared with other tenants only says how many callers it lists.
  access?: { tenants: string[]; callers?: string[]; caller_count?: number };
  approval?: { distinct_approvers: boolean; allow_self_approval: boolean; escalate_after?: string; escalate_notify?: string[] };
  facts_protocol?: string;
  executor_protocol?: string;
}

export type ReleaseState = 'DRAFT' | 'VALIDATED' | 'SHADOW' | 'APPROVED' | 'ACTIVE' | 'RETIRED' | 'REJECTED';

export interface PolicyRelease {
  tool: string;
  release_id: string;
  revision: number;
  state: ReleaseState;
  policy_version?: string;
  report_hash?: string;
  author: string;
  // Who approved or rejected it.
  reviewer?: string;
  review_reason?: string;
  created_at: string;
  validated_at?: string;
  shadow_since?: string;
  reviewed_at?: string;
  updated_at: string;
  // Not in a list.
  yaml?: string;
  report?: ReleaseReport;
  // What an approver has to acknowledge: LOOSENED, RULES_LOOSENED, PARTIAL, NOTHING_REPLAYED.
  findings?: string[];
}

// What a validation found out: both policies were asked about the same stored actions.
export interface ReleaseReport {
  at: string;
  policy_version: string;
  // The policy that the release was compared with.
  active_version: string;
  rules?: RuleChange[];
  replayed: number;
  from?: string;
  to?: string;
  // For each decision that the recent actions had got: how many there were, and how many of
  // them were replayed.
  former?: Record<string, { found: number; replayed: number }>;
  // The time was up before all chosen actions had their turn.
  out_of_time?: boolean;
  skipped?: Record<string, number>;
  unchanged?: Record<string, number>;
  loosened: ReportChanges;
  tightened: ReportChanges;
  relabeled: ReportChanges;
  // How many examples belong to other tenants.
  restricted_examples?: number;
}

export interface ReportChanges {
  total: number;
  // By decisions, such as "deny to allow".
  pairs?: Record<string, number>;
  examples?: ReportExample[];
}

// An action of another tenant has nothing but the decisions and the kind of change.
export interface ReportExample {
  tenant_id?: string;
  action_id?: string;
  before: ReportAnswer;
  after: ReportAnswer;
  // "decision", "route:<name>", "self_approval:<route>" or "quarantine_rule:<id>", or only
  // what is before the colon.
  loosened?: string[];
  restricted?: boolean;
}

export interface ReportAnswer {
  routes?: Record<string, boolean>;
  decision: string;
  reason_code?: string;
  rules?: string[];
  notify?: string[];
}

export interface RuleImpact {
  handoff_id?: string;
  base_yaml?: string;
  tool: string;
  tenant_id: string;
  scope: 'workspace' | 'shared';
  preview_id?: string;
  yaml?: string;
  report?: ReleaseReport;
  watch?: WatchReplayReport;
  window_days?: number;
  findings?: string[];
}

export interface RuleChange {
  rule_id?: string;
  kind: 'added' | 'removed' | 'changed' | 'reordered';
  // Named as in the policy file.
  fields?: { field: string; before?: string; after?: string }[];
  // Set if a condition differs in nothing else.
  constants?: { before: string; after: string }[];
  reads?: string[];
  read_before?: string[];
  // It may permit more, whatever the replayed actions show.
  loosens?: boolean;
  text: string;
}

export interface ShadowCount {
  hour: string;
  active_decision: string;
  shadow_decision: string;
  evaluations: number;
}

export interface PolicyActivation {
  seq: number;
  source: 'file' | 'console';
  release_id?: string;
  activated_by: string;
  reason?: string;
  activated_at: string;
}

// The actions of the own tenant that a change of the policy affects.
export interface WaitingActions {
  pending: number;
  permitted: number;
  quarantined: number;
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

// ---------------------------------------------------------------------------
// Watch Rules & Alerts (v1.3.0)

export type WatchSeverity = 'info' | 'warning' | 'high' | 'critical';

export type AlertNotifyStatus =
  | 'NONE'
  | 'PENDING'
  | 'NOTIFIED'
  | 'PARTIAL'
  | 'FAILED'
  | 'SUPPRESSED'
  | 'PREVIEW';

export type AlertDeliveryStatus = 'PENDING' | 'NOTIFIED' | 'FAILED' | 'SUPPRESSED' | 'PREVIEW';

export interface AlertDelivery {
  tenant_id: string;
  alert_id: string;
  action_id: string;
  channel_id: string;
  include_summary: boolean;
  outbox_event_id?: string;
  status: AlertDeliveryStatus;
  attempts: number;
  last_error?: string;
  created_at: string;
  updated_at: string;
  delivered_at?: string;
  dead_at?: string;
}

export interface ActionAlert {
  tenant_id: string;
  alert_id: string;
  action_id: string;
  tool_name: string;
  actor_id: string;
  target_type: string;
  target_id: string;
  watch_id: string;
  watch_name: string;
  watch_version: string;
  severity: WatchSeverity;
  stage: string;
  matched_fields: string[];
  decision_at_alert: string;
  state_at_alert: string;
  shadow_mode: boolean;
  notify_status: AlertNotifyStatus;
  created_at: string;
  updated_at: string;
  notified_at?: string;
  current_state?: IntentState;
  current_failure_reason?: string;
  read: boolean;
  read_at?: string;
  deliveries?: AlertDelivery[];
}

export interface AlertCounts {
  total: number;
  unread_total: number;
  unread_high_critical: number;
  by_severity: Record<string, number>;
  unread_by_severity: Record<string, number>;
}

export interface AlertPage {
  total: number;
  counts: AlertCounts;
  items: ActionAlert[];
}

export interface WatchNotificationPreviewGroup extends StepNotificationGroup {
  severity: WatchSeverity;
  delivery_status: AlertDeliveryStatus;
  include_summary: boolean;
}

export type WatchMatchMode = 'contains' | 'exact' | 'word';
export type WatchKeywordOperator = 'any' | 'all';

export interface WatchNotifyTarget {
  channel: string;
  include_summary: boolean;
}

export interface WatchRuleSummary {
  id: string;
  name: string;
  severity: WatchSeverity;
  mandatory?: boolean;
  fields?: string[];
  match_mode?: WatchMatchMode;
  keyword_operator?: WatchKeywordOperator;
  keywords?: string[];
  condition?: string;
  notify?: WatchNotifyTarget[];
}

export interface PublicWatchRuleSummary {
  id: string;
  name: string;
  severity: WatchSeverity;
  mandatory?: boolean;
  has_keywords: boolean;
  has_condition: boolean;
  has_notify: boolean;
}

export interface WatchFieldSpec {
  path: string;
  kind: 'summary' | 'target' | 'argument' | string;
  description?: string;
}

export interface WatchChannelPolicy {
  id: string;
  type: string;
  allow_policy_summary: boolean;
  allow_watch_summary: boolean;
}

export interface WatchReleaseItem {
  tenant_id: string;
  tool_name: string;
  release_id: string;
  state: 'ACTIVE' | 'RETIRED' | string;
  watch_version: string;
  base_version: string;
  report_hash: string;
  author: string;
  reason: string;
  created_at: string;
  activated_at: string;
  updated_at: string;
}

export interface WatchActivationItem {
  tenant_id: string;
  tool_name: string;
  seq: number;
  release_id?: string;
  watch_version: string;
  activated_by: string;
  reason: string;
  activated_at: string;
}

export interface TenantWatchView {
  scope: 'workspace';
  tenant_id: string;
  tool: string;
  tool_version: string;
  target_type: string;
  source: 'file' | 'release';
  seq: number;
  release_id?: string;
  policy_version: string;
  watch_version: string;
  file_watch_version: string;
  watches_yaml: string;
  has_inspector: boolean;
  rule_count: number;
  rules: WatchRuleSummary[];
  mandatory_rules: WatchRuleSummary[];
  allowed_fields: WatchFieldSpec[];
  authorized_channels: WatchChannelPolicy[];
  releases?: WatchReleaseItem[];
  activations?: WatchActivationItem[];
}

export interface WatchHitSummary {
  watch_id: string;
  watch_name: string;
  watch_version: string;
  severity: WatchSeverity;
  stage: string;
  mandatory?: boolean;
  matched_fields: string[];
  notify?: WatchNotifyTarget[];
}

export interface WatchModifiedHit {
  watch_id: string;
  watch_name: string;
  before_severity: WatchSeverity;
  after_severity: WatchSeverity;
  before_notify?: WatchNotifyTarget[];
  after_notify?: WatchNotifyTarget[];
  summary_exposure_added?: boolean;
  external_channel_added?: boolean;
}

export interface WatchEvalError {
  watch_id: string;
  reason_code: string;
}

export interface WatchAlertDiffCase {
  case: string;
  business_decision: string;
  decision_changed?: boolean;
  interference_note?: string;
  added?: WatchHitSummary[];
  removed?: WatchHitSummary[];
  modified?: WatchModifiedHit[];
  candidate_errors?: WatchEvalError[];
  changed: boolean;
}

export interface WatchReplayReport {
  tenant_id?: string;
  base_seq: number;
  expires_at: number;
  tool: string;
  policy_version: string;
  base_watch_version: string;
  candidate_watch_version: string;
  candidate_yaml_sha256?: string;
  sample_source?: 'history' | 'builtin' | 'upload' | string;
  window_days?: number;
  window_from?: string;
  window_to?: string;
  sampled_count?: number;
  total_samples: number;
  replayed_samples: number;
  business_decisions_changed: number;
  alerts_added: number;
  alerts_removed: number;
  severity_changed: number;
  channels_changed: number;
  summary_exposure_changed: number;
  evaluation_errors: number;
  skipped_samples?: Record<string, number>;
  findings?: string[];
  cases?: WatchAlertDiffCase[];
  report_hash: string;
  report_signature?: string;
}

export interface Scenario {
  id?: string;
  revision?: number;
  name: string;
  description: string;
  tools: string[];
}
export interface GateInput {
  name: string;
  key: string;
  target_type: string;
  fields: {name: string; type: string; required: boolean; key: boolean}[];
}
