import { isLive, liveRequest } from './live';
import { checkSession, present, type Grant } from './session';
import { checkWorkspace, workspaceSignal } from './workspace';
import type {
  ActivePolicy, ActionSummary, ActionInfo, QueueCounts, QueueOverview, QueueView, DemoRole,
  AlertCounts, AlertNotifyStatus, AlertPage,
  DelegationView,
  DemoRun,
  Ledger,
  AuditEvent,
  IntentDetailResponse,
  IntentState,
  IntentSummary,
  KnownApprovers, WorkspaceMember,
  MetaResponse,
  PolicyActivation,
  PolicyRelease,
  Reassignment,
  ReleaseState,
  ReplayReport,
  ResolveOutcome,
  RuleSummary, RuleImpact,
  ShadowCount,
  StatsResponse,
  TenantWatchView,
  TimelineResponse,
  Scenario, GateInput, WaitingActions,
  WatchReleaseItem,
  WatchReplayReport,
  WatchRuleSummary,
  WatchSeverity,
} from './types';

export class ApiError extends Error {
  status: number;
  body: unknown;

  constructor(status: number, message: string, body?: unknown) {
    super(message);
    this.status = status;
    this.body = body;
  }

  // The machine-readable code of the server, such as "state_conflict".
  get code(): string {
    const { body } = this;
    return body && typeof body === 'object' && 'error' in body ? String(body.error) : '';
  }
}

// No answer at all. Every browser has its own English words for this.
export class UnreachableError extends Error {}

const transport = isLive ? liveRequest : (path: string, init: RequestInit) => fetch(path, init).catch((e: unknown) => {
  if (e instanceof Error && e.name === 'AbortError') throw e;
  throw new UnreachableError(e instanceof Error ? e.message : String(e));
});
// Told when the server refuses the token of a request: it has expired or was withdrawn.
let refused: (token: string) => void = () => {};
export function onTokenRefused(fn: (token: string) => void): void {
  refused = fn;
}

// A late answer to the token of an earlier sign-in must not end the present one.
export const endsSession = (current: string, used: string): boolean => current !== '' && used === current;

// What an identity provider says about the person is final, everything else may pass.
const ended = (e: unknown): boolean => e instanceof ApiError && (e.status === 401 || e.status === 403);

async function bearer(token: string): Promise<string> {
  try {
    return `Bearer ${await present(token, api.renewSignIn, ended)}`;
  } catch (e) {
    if (!ended(e)) throw e;
    refused(token);
    throw new ApiError(401, 'unauthorized', { error: 'unauthorized' });
  }
}

async function request<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const signal = workspaceSignal(init.signal);
  checkWorkspace(signal);
  if (!isLive && init.method === 'POST' && typeof navigator !== 'undefined' && navigator.onLine === false) {
    throw new UnreachableError('Offline');
  }
  const headers = new Headers(init.headers);
  if (token) {
    if (path !== '/api/v1/meta') checkSession(token);
    headers.set('Authorization', await bearer(token));
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  checkWorkspace(signal);
  const res = await transport(path, { ...init, headers, signal, cache: 'no-store', redirect: 'error' });
  const text = await res.text();
  checkWorkspace(signal);
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    if (data && typeof data === 'object') {
      if ('detail' in data && (data as { detail?: unknown }).detail) {
        msg = String((data as { detail: unknown }).detail);
      } else if ('error' in data && (data as { error?: unknown }).error) {
        msg = String((data as { error: unknown }).error);
      }
    }
    if (res.status === 401 && token) refused(token);
    throw new ApiError(res.status, msg, data);
  }
  return data as T;
}

const releasePath = (r: Pick<PolicyRelease, 'tool' | 'release_id'>) =>
  `/api/v1/policies/releases/${encodeURIComponent(r.tool)}/${encodeURIComponent(r.release_id)}`;

export const api = {
  signIns: () => request<{ providers: string[] }>('/api/v1/sign-in', ''),
  startSignIn: (body: { provider: string; redirect_uri: string; again: boolean }) =>
    request<{ url: string; state: string; verifier: string }>('/api/v1/sign-in/start', '', { method: 'POST', body: JSON.stringify(body) }),
  finishSignIn: (body: { provider: string; code: string; verifier: string; redirect_uri: string; iss: string }) =>
    request<Grant>('/api/v1/sign-in/finish', '', { method: 'POST', body: JSON.stringify(body) }),
  renewSignIn: (provider: string, refresh_token: string) =>
    request<Grant>('/api/v1/sign-in/renew', '', { method: 'POST', body: JSON.stringify({ provider, refresh_token }) }),
  meta: (token: string) => request<MetaResponse>('/api/v1/meta', token),
  stats: (token: string) => request<StatsResponse>('/api/v1/stats', token),
  queueCounts: (token: string, signal?: AbortSignal) => request<QueueCounts>('/api/v1/intents/counts', token, { signal }),
  overview: (token: string, signal?: AbortSignal) =>
    request<QueueOverview>('/api/v1/intents?view=attention&overview=1&include=action&limit=40', token, {signal}),
  queue: (token: string, view: QueueView, q: string, tool_name: string, offset: number, signal?: AbortSignal, state = '', scenarioId = '') => {
    const query = new URLSearchParams({view, q, tool_name, state, offset: String(offset), limit: '40', include: 'action'});
    if (scenarioId) query.set('scenario_id', scenarioId);
    return request<{total: number; items: IntentSummary[]; counts: QueueCounts}>('/api/v1/intents?' + query, token, {signal});
  },
  scenarios: (token: string, signal?: AbortSignal) => request<{items: Scenario[]; can_edit: boolean; can_create_action: boolean}>('/api/v1/scenarios', token, { signal }),
  saveScenario: (token: string, input: Scenario) => request<Scenario>('/api/v1/scenarios' + (input.id ? '/' + encodeURIComponent(input.id) : ''), token, {method: 'POST', body: JSON.stringify(input)}),
  renameGate: (token:string,tool:string,name:string,revision:number) => request<ActionInfo>('/api/v1/actions/'+encodeURIComponent(tool)+'/rename',token,{method:'POST',body:JSON.stringify({name,revision})}),
  createGate: (token: string, input: GateInput) => request<{tool: string}>('/api/v1/actions', token, {method: 'POST', body: JSON.stringify(input)}),
  actions: (token: string, signal?: AbortSignal) => request<{ items: ActionSummary[] }>('/api/v1/actions', token, { signal }),
  action: (token: string, tool: string, signal?: AbortSignal) => request<ActionInfo>('/api/v1/actions/' + encodeURIComponent(tool), token, { signal }),
  listIntents: (token: string, params: { state?: string; tool_name?: string; actor_id?: string; limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.state) q.set('state', params.state);
    if (params.tool_name) q.set('tool_name', params.tool_name);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    if (params.limit !== 1) q.set('include', 'action'); // one item: only the total matters
    const qs = q.toString();
    return request<{ total: number; items: IntentSummary[] }>(`/api/v1/intents${qs ? `?${qs}` : ''}`, token);
  },
  // The actions that wait for approval, with what the signed-in person can do about each.
  inbox: (token: string, limit = 50) => request<{ total: number; items: IntentSummary[] }>(`/api/v1/inbox?limit=${limit}&include=action`, token),
  getIntent: (token: string, actionId: string, signal?: AbortSignal) =>
    request<IntentDetailResponse>(`/api/v1/intents/${encodeURIComponent(actionId)}`, token, { signal }),
  timeline: (token: string, actionId: string, signal?: AbortSignal) =>
    request<TimelineResponse>(`/api/v1/intents/${encodeURIComponent(actionId)}/timeline`, token, { signal }),
  // Approvals and releases take the action as it was shown. If it is in another
  // round or version by now, the server refuses them.
  approve: (token: string, shown: IntentSummary, body: { route_id: string; comment?: string; delegation_id?: string }) =>
    request<{ action_id: string; intent: IntentSummary; evaluation?: unknown; execution_result?: unknown; audit_error?: string }>(
      `/api/v1/intents/${encodeURIComponent(shown.action_id)}/approve`,
      token,
      { method: 'POST', body: JSON.stringify({ ...body, expected_round: shown.approval_round }) },
    ),
  reject: (token: string, actionId: string, reason: string, delegationId?: string) =>
    request<{ intent: IntentSummary }>(
      `/api/v1/intents/${encodeURIComponent(actionId)}/reject`,
      token,
      { method: 'POST', body: JSON.stringify({ reason, delegation_id: delegationId }) },
    ),
  // verified is false if the gateway does not know whether the person has the route.
  reassign: (token: string, shown: IntentSummary, body: { route_id: string; assign_to: string; reason?: string }) =>
    request<{ intent: IntentSummary; reassignment: Reassignment; verified: boolean }>(
      `/api/v1/intents/${encodeURIComponent(shown.action_id)}/reassign`,
      token,
      { method: 'POST', body: JSON.stringify({ ...body, expected_round: shown.approval_round }) },
    ),
  delegations: (token: string, params: { all?: boolean } = {}) =>
    request<{ items: DelegationView[] }>(`/api/v1/delegations?limit=100${params.all ? '&all=true' : ''}`, token),
  createDelegation: (token: string, body: { route_id: string; delegate: string; ends_at: string; reason?: string }) =>
    request<{ delegation: DelegationView; verified: boolean }>('/api/v1/delegations', token, { method: 'POST', body: JSON.stringify(body) }),
  endDelegation: (token: string, id: string) =>
    request<{ delegation: DelegationView }>(`/api/v1/delegations/${encodeURIComponent(id)}/end`, token, { method: 'POST', body: '{}' }),
  members: (token: string, signal?: AbortSignal) =>
    request<{ members: WorkspaceMember[]; complete: boolean }>('/api/v1/members', token, { signal }),
  approvers: (token: string, routeId?: string) =>
    request<KnownApprovers>(`/api/v1/approvers${routeId ? `?route_id=${encodeURIComponent(routeId)}` : ''}`, token),
  releaseQuarantine: (token: string, shown: IntentSummary, body: { mode: 'recheck' | 'reject'; reason: string }) =>
    request<{ action_id: string; intent: IntentSummary; evaluation?: unknown; execution_result?: unknown }>(
      `/api/v1/intents/${encodeURIComponent(shown.action_id)}/release-quarantine`,
      token,
      { method: 'POST', body: JSON.stringify({ ...body, expected_version: shown.version }) },
    ),
  resolveUnknown: (token: string, actionId: string, body: { outcome: ResolveOutcome; reason: string; evidence_ref: string }) =>
    request<{ intent: IntentSummary }>(
      `/api/v1/intents/${encodeURIComponent(actionId)}/resolve-unknown`,
      token,
      { method: 'POST', body: JSON.stringify(body) },
    ),
  activePolicies: (token: string) => request<{ policies: ActivePolicy[] }>('/api/v1/policies/active', token),
  validatePolicy: (token: string, body: { tool: string; yaml: string }) =>
    request<{ valid: boolean; tool?: string; policy_version?: string; rule_count?: number; rules?: RuleSummary[]; error?: string }>(
      '/api/v1/policies/validate',
      token,
      { method: 'POST', body: JSON.stringify(body) },
    ),
  releases: (token: string, params: { tool: string; state?: ReleaseState; limit?: number }) => {
    const q = new URLSearchParams({ tool: params.tool, limit: String(params.limit || 20) });
    if (params.state) q.set('state', params.state);
    return request<{ total: number; items: PolicyRelease[]; activations?: PolicyActivation[] }>(`/api/v1/policies/releases?${q}`, token);
  },
  release: (token: string, tool: string, id: string, signal?: AbortSignal) =>
    request<{ tenant_id?:string; release: PolicyRelease; shadow_stats: ShadowCount[] }>(releasePath({ tool, release_id: id }), token, { signal }),
  impact: (token: string, body: { tool: string; policy_version: string; policy_seq: number; action_id?: string; change?: object; yaml?: string; unchanged_rules?: string[]; handoff?: boolean }, signal?: AbortSignal) =>
    request<RuleImpact>('/api/v1/policies/impact', token, { method: 'POST', body: JSON.stringify(body), signal }),
  createRelease: (token: string, body: { tool: string; yaml: string; preview_id?: string; handoff_id?: string }, signal?: AbortSignal) =>
    request<{ tenant_id?:string; release: PolicyRelease }>('/api/v1/policies/releases', token, { method: 'POST', body: JSON.stringify(body), signal }),
  // Every step names the revision that was shown. acknowledged_report is the hash of the
  // report whose findings an approver has accepted.
  changeRelease: (token: string, shown: PolicyRelease, step: 'validate' | 'shadow' | 'approve' | 'reject',
    more: { reason?: string; acknowledged_report?: string } = {}) =>
    request<{ release: PolicyRelease }>(`${releasePath(shown)}/${step}`, token, {
      method: 'POST',
      body: JSON.stringify({ expected_revision: shown.revision, ...more }),
    }),
  // An activation names the one that it replaces.
  activateRelease: (token: string, shown: PolicyRelease, step: 'activate' | 'rollback', replaces: number, more: { reason?: string } = {}) =>
    request<{ release: PolicyRelease; activation: PolicyActivation }>(`${releasePath(shown)}/${step}`, token, {
      method: 'POST',
      body: JSON.stringify({ replaces_seq: replaces, ...more }),
    }),
  // Only those of the own tenant: nobody is told about the actions of another one.
  waiting: async (token: string, tool: string): Promise<WaitingActions> => {
    const count = async (state: IntentState) => (await api.listIntents(token, { state, tool_name: tool, limit: 1 })).total;
    const [pending, approved, rechecking, quarantined] = await Promise.all(
      (['PENDING_APPROVAL', 'APPROVED', 'RECHECKING', 'QUARANTINED'] as const).map(count));
    return { pending, permitted: approved + rechecking, quarantined };
  },
  replay: (token: string, body: { tool: string; draft_yaml?: string; fixture_name?: string; cases_jsonl?: string }) =>
    request<ReplayReport>('/api/v1/replay', token, { method: 'POST', body: JSON.stringify(body) }),
  audit: (token: string, params: { action_id?: string; actor_id?: string; tool?: string; event_type?: string; decision?: string; state?: string; scope?: 'installation'; limit?: number; offset?: number; oldest_since?: string } = {}, signal?: AbortSignal) => {
    const q = new URLSearchParams();
    if (params.scope) q.set('scope', params.scope);
    if (params.event_type) q.set('event_type', params.event_type);
    if (params.action_id) q.set('action_id', params.action_id);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.tool) q.set('tool', params.tool);
    if (params.decision) q.set('decision', params.decision);
    if (params.state) q.set('state', params.state);
    if (params.oldest_since) q.set('oldest_since', params.oldest_since);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    const qs = q.toString();
    return request<{ total: number; events: AuditEvent[]; order?: 'asc' }>(`/api/v1/audit${qs ? `?${qs}` : ''}`, token, { signal });
  },
  // One chain in order: of a delegation, or of a policy in the scope of the installation.
  auditChain: (token: string, actionId: string, scope?: 'installation') => {
    const q = new URLSearchParams({ action_id: actionId });
    if (scope) q.set('scope', scope);
    return request<TimelineResponse>(`/api/v1/audit/chain?${q}`, token);
  },
  exportAudit: async (token: string, format: 'jsonl' | 'csv', params: { action_id?: string; actor_id?: string; tool?: string; decision?: string; scope?: 'installation' } = {}) => {
    const q = new URLSearchParams({ format });
    if (params.scope) q.set('scope', params.scope);
    if (params.action_id) q.set('action_id', params.action_id);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.tool) q.set('tool', params.tool);
    if (params.decision) q.set('decision', params.decision);
    const signal = workspaceSignal();
    checkSession(token);
    const auth = await bearer(token);
    checkWorkspace(signal);
    const res = await transport(`/api/v1/audit/export?${q.toString()}`, {
      headers: { Authorization: auth }, signal, cache: 'no-store', redirect: 'error',
    });
    if (!res.ok) throw new ApiError(res.status, `Export failed (HTTP ${res.status})`);
    const blob = await res.blob();
    checkWorkspace(signal);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `action-firewall-audit.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },
  demoBootstrap: () =>
    request<{
      demo_mode: boolean;
      roles: DemoRole[];
      default_tenant?: string;
      default_role: string;
      workspaces?: { id: string; label: string; default_role: string; description?: string }[];
    }>('/api/v1/demo/bootstrap', ''),
  demoState: (token: string) => request<Ledger>('/api/v1/demo/state', token),
  demoSession: (role: string, tenantId?: string) =>
    request<{ tenant_id?: string; role: { id: string; label: string; workspace?: string }; token: string }>('/api/v1/demo/session', '', {
      method: 'POST',
      body: JSON.stringify(tenantId ? { tenant_id: tenantId, role } : { role }),
    }),
  demoTrigger: (token: string, scenarioId: string) =>
    request<DemoRun>('/api/v1/demo/trigger', token, {
      method: 'POST',
      body: JSON.stringify({ scenario_id: scenarioId }),
    }),
  demoReset: (token: string) => request<{ status: string }>('/api/v1/demo/reset', token, { method: 'POST' }),

  // Alerts & Watch governance (v1.3.0)
  alertCounts: (token: string, signal?: AbortSignal) =>
    request<AlertCounts>('/api/v1/alerts/counts', token, { signal }),
  alerts: (
    token: string,
    params: {
      severity?: WatchSeverity | '';
      notify_status?: AlertNotifyStatus | '';
      tool_name?: string;
      action_id?: string;
      unread_only?: boolean;
      q?: string;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ) => {
    const q = new URLSearchParams();
    if (params.severity) q.set('severity', params.severity);
    if (params.notify_status) q.set('notify_status', params.notify_status);
    if (params.tool_name) q.set('tool_name', params.tool_name);
    if (params.action_id) q.set('action_id', params.action_id);
    if (params.unread_only) q.set('unread_only', '1');
    if (params.q) q.set('q', params.q);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    const qs = q.toString();
    return request<AlertPage>(`/api/v1/alerts${qs ? `?${qs}` : ''}`, token, { signal });
  },
  markAlertRead: (token: string, alertId: string) =>
    request<{ marked: number; counts: AlertCounts }>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/read`,
      token,
      { method: 'POST', body: '{}' },
    ),
  markAlertsRead: (
    token: string,
    body: { alert_ids?: string[]; all_filtered?: boolean; severity?: string; tool_name?: string; before?: string },
  ) =>
    request<{ marked: number; counts: AlertCounts }>('/api/v1/alerts/read', token, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  watches: (token: string) => request<{ watches: TenantWatchView[] }>('/api/v1/watches', token),
  watch: (token: string, tool: string, signal?: AbortSignal) =>
    request<TenantWatchView>(`/api/v1/watches/${encodeURIComponent(tool)}`, token, { signal }),
  validateWatch: (token: string, tool: string, watches_yaml: string) =>
    request<{ valid: boolean; tool?: string; watch_version?: string; rule_count?: number; rules: WatchRuleSummary[]; detail?: string }>(
      `/api/v1/watches/${encodeURIComponent(tool)}/validate`,
      token,
      { method: 'POST', body: JSON.stringify({ watches_yaml }) },
    ),
  replayWatch: (
    token: string,
    tool: string,
    body: { watches_yaml: string; source?: 'history' | 'builtin' | 'upload'; cases_jsonl?: string; limit?: number },
  ) =>
    request<WatchReplayReport>(`/api/v1/watches/${encodeURIComponent(tool)}/replay`, token, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  publishWatch: (
    token: string,
    tool: string,
    body: {
      watches_yaml: string;
      expected_seq: number;
      acknowledged_report_hash: string;
      acknowledged_findings?: string[];
      reason: string;
      report?: WatchReplayReport;
      report_signature?: string;
    },
  ) =>
    request<{ release: WatchReleaseItem; head: { tenant_id: string; tool_name: string; seq: number; release_id?: string; watch_version: string } }>(
      `/api/v1/watches/${encodeURIComponent(tool)}/publish`,
      token,
      { method: 'POST', body: JSON.stringify(body) },
    ),
  useWatchFile: (token: string, tool: string, body: { expected_seq: number; reason: string }) =>
    request<{ head: { tenant_id: string; tool_name: string; seq: number; release_id?: string; watch_version: string } }>(
      `/api/v1/watches/${encodeURIComponent(tool)}/use-file`,
      token,
      { method: 'POST', body: JSON.stringify(body) },
    ),
};
