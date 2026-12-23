import { isLive, liveRequest } from './live';
import type {
  ActivePolicy,
  DemoRun,
  Ledger,
  AuditEvent,
  IntentDetailResponse,
  IntentSummary,
  MetaResponse,
  ReplayReport,
  ResolveOutcome,
  RuleSummary,
  StatsResponse,
  TimelineResponse,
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

const transport = isLive ? liveRequest : fetch;
let tabToken = '';

const TOKEN_STORAGE_KEY = 'af_console_bearer_token';

export function getStoredToken(): string {
  if (isLive) return tabToken;
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setStoredToken(token: string): void {
  if (isLive) {
    tabToken = token;
    return;
  }
  try {
    if (token) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await transport(path, { ...init, headers });
  const text = await res.text();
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
    throw new ApiError(res.status, msg, data);
  }
  return data as T;
}

export const api = {
  meta: (token: string) => request<MetaResponse>('/api/v1/meta', token),
  stats: (token: string) => request<StatsResponse>('/api/v1/stats', token),
  listIntents: (token: string, params: { state?: string; tool_name?: string; actor_id?: string; limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.state) q.set('state', params.state);
    if (params.tool_name) q.set('tool_name', params.tool_name);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    const qs = q.toString();
    return request<{ total: number; items: IntentSummary[] }>(`/api/v1/intents${qs ? `?${qs}` : ''}`, token);
  },
  getIntent: (token: string, actionId: string, signal?: AbortSignal) =>
    request<IntentDetailResponse>(`/api/v1/intents/${encodeURIComponent(actionId)}`, token, { signal }),
  timeline: (token: string, actionId: string, signal?: AbortSignal) =>
    request<TimelineResponse>(`/api/v1/intents/${encodeURIComponent(actionId)}/timeline`, token, { signal }),
  // Approvals and releases take the action as it was shown. If it is in another
  // round or version by now, the server refuses them.
  approve: (token: string, shown: IntentSummary, body: { route_id: string; comment?: string }) =>
    request<{ action_id: string; intent: IntentSummary; evaluation?: unknown; execution_result?: unknown; audit_error?: string }>(
      `/api/v1/intents/${encodeURIComponent(shown.action_id)}/approve`,
      token,
      { method: 'POST', body: JSON.stringify({ ...body, expected_round: shown.approval_round }) },
    ),
  reject: (token: string, actionId: string, reason: string) =>
    request<{ intent: IntentSummary }>(
      `/api/v1/intents/${encodeURIComponent(actionId)}/reject`,
      token,
      { method: 'POST', body: JSON.stringify({ reason }) },
    ),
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
  replay: (token: string, body: { tool: string; draft_yaml?: string; fixture_name?: string; cases_jsonl?: string }) =>
    request<ReplayReport>('/api/v1/replay', token, { method: 'POST', body: JSON.stringify(body) }),
  audit: (token: string, params: { action_id?: string; actor_id?: string; tool?: string; decision?: string; state?: string; limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.action_id) q.set('action_id', params.action_id);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.tool) q.set('tool', params.tool);
    if (params.decision) q.set('decision', params.decision);
    if (params.state) q.set('state', params.state);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    const qs = q.toString();
    return request<{ total: number; events: AuditEvent[] }>(`/api/v1/audit${qs ? `?${qs}` : ''}`, token);
  },
  exportAudit: async (token: string, format: 'jsonl' | 'csv', params: { action_id?: string; actor_id?: string; tool?: string; decision?: string } = {}) => {
    const q = new URLSearchParams({ format });
    if (params.action_id) q.set('action_id', params.action_id);
    if (params.actor_id) q.set('actor_id', params.actor_id);
    if (params.tool) q.set('tool', params.tool);
    if (params.decision) q.set('decision', params.decision);
    const res = await transport(`/api/v1/audit/export?${q.toString()}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) throw new ApiError(res.status, `Export failed (HTTP ${res.status})`);
    const blob = await res.blob();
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
};
