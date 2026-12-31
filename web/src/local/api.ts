export interface LocalSettings {
  retention_days: number;
  max_bytes: number;
  paused: boolean;
  desktop_notify_enabled: boolean;
}

export interface LocalProject {
  id: string;
  name: string;
  canonical_path: string;
  paused: boolean;
  clients?: Record<string, string>;
  created_at: string;
  updated_at: string;
}

export interface LocalActivityEvent {
  id: string;
  dedup_key: string;
  source: 'codex' | 'claude-code' | string;
  evidence_tier: 'client_reported' | string;
  verification_status: 'unverified' | string;
  project_id: string;
  project_name: string;
  session_id?: string;
  call_id?: string;
  tool_name: string;
  action_type: 'file_edit' | 'file_read' | 'terminal' | 'mcp' | 'tool_call' | string;
  relative_path?: string;
  relative_paths?: string[];
  mcp_server?: string;
  mcp_tool?: string;
  mcp_binding_id?: string;
  mcp_action_id?: string;
  mcp_decision?: string;
  correlation_id?: string;
  possible_duplicate?: boolean;
  duplicate_hint_id?: string;
  outcome: 'reported_ok' | 'reported_failed' | 'started' | 'unknown' | 'denied' | 'pending_approval' | string;
  phase: string;
  summary: string;
  observed_at: string;
  updated_at: string;
  received_count: number;
  truncated?: boolean;
  redacted?: boolean;
}

export interface LocalReminderRule {
  mcp_binding_id?: string;
  id: string;
  name: string;
  enabled: boolean;
  project_id?: string;
  sources?: string[];
  tools?: string[];
  action_types?: string[];
  path_pattern?: string;
  path_match?: 'exact' | 'prefix' | 'glob' | '';
  outcomes?: string[];
  cooldown_seconds?: number;
  desktop_notify: boolean;
  muted_until?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface LocalAlertItem {
  id: string;
  rule_id: string;
  rule_name: string;
  event_id: string;
  dedup_key: string;
  project_id: string;
  project_name: string;
  source: string;
  tool_name: string;
  action_type: string;
  relative_path?: string;
  matched_paths?: string[];
  outcome: string;
  evidence_tier: string;
  verification_status: string;
  matched_at: string;
  read_at?: string | null;
  desktop_status: 'delivered' | 'unsupported' | 'unauthorized' | 'disabled' | 'failed' | 'throttled' | string;
  desktop_error?: string;
}

export interface LocalHookClientStatus {
  client: string;
  project_id: string;
  project_path: string;
  config_path: string;
  other_config_paths?: string[];
  client_installed: boolean;
  client_binary_path?: string;
  client_version?: string;
  client_note?: string;
  config_written: boolean;
  registered_events?: string[];
  hook_binary_path?: string;
  binary_status: 'current' | 'outdated' | 'missing' | 'not_configured' | string;
  client_ready_note?: string;
  codex_hooks_enabled?: boolean;
  project_authorized: boolean;
  paused: boolean;
  real_events_received: number;
  last_event_at?: string;
  repair_command?: string;
  cleanup_command?: string;
}

export interface LocalMCPToolBinding {
  name: string;
  mode: 'observe' | 'notify' | 'deny' | 'controlled' | string;
  contract_sha256: string;
  contract_version?: number;
  gateway_tool?: string;
  gateway_target_id?: string;
  requires_reconfirm?: boolean;
  last_observed_sha256?: string;
}

export interface LocalMCPPassthroughBinding {
  name: string;
  contract_sha256: string;
  contract_version?: number;
  requires_reconfirm?: boolean;
  last_observed_sha256?: string;
}

export interface LocalMCPCoverageWarning {
  code: string;
  message: string;
}

export interface LocalMCPBinding {
  id: string;
  client: string;
  config_path: string;
  server_name: string;
  transport: 'stdio' | 'http' | string;
  upstream_command?: string;
  upstream_url?: string;
  gateway_url?: string;
  gateway_demo?: boolean;
  gateway_check_status?: string;
  gateway_checked_at?: string;
  gateway_check_error?: string;
  selected_tools: LocalMCPToolBinding[];
  passthrough_tools?: string[];
  passthrough_bindings?: LocalMCPPassthroughBinding[];
  unsupported_features?: string[];
  coverage_warnings?: LocalMCPCoverageWarning[];
  keep_original_direct?: boolean;
  paused?: boolean;
  created_at: string;
  updated_at: string;
}

export interface LocalMCPBindingStatus {
  binding: LocalMCPBinding;
  config_present: boolean;
  entry_matches_hash: boolean;
  detach_command?: string;
  gateway_status?: 'paused' | 'personal_local' | 'gateway_pending' | 'gateway_connected' | 'gateway_unconfirmed' | string;
  gateway_demo?: boolean;
  gateway_checked_at?: string;
  gateway_status_note?: string;
  drifted_tools?: string[];
  issues?: string[];
}

export interface LocalStatusResponse {
  team_origins?: string[] | null;
  mode: 'local';
  version: string;
  store: {
    data_dir: string;
    settings: LocalSettings;
    projects: LocalProject[];
    mcp_bindings?: LocalMCPBinding[];
    event_count: number;
    rule_count: number;
    alert_count: number;
    unread_alerts: number;
    storage_bytes: number;
    spool_pending: number;
    ingest_stats: {
      dropped_count: number;
      error_count: number;
      last_error?: string;
      last_error_at?: string;
      by_reason?: Record<string, number>;
      last_event_at?: string;
    };
  };
  hook_statuses?: LocalHookClientStatus[];
  mcp_bindings?: LocalMCPBindingStatus[];
}

export class LocalApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, message: string, code = '') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

import { checkWorkspace, workspaceSignal } from '../workspace';

async function req<T>(path: string, csrf: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (csrf) headers.set('X-AF-Local-CSRF', csrf);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const signal = workspaceSignal(init.signal);
  const res = await fetch(path, { ...init, headers, credentials: 'same-origin', signal, cache: 'no-store', redirect: 'error' });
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
    const obj = data && typeof data === 'object' ? (data as { error?: string; detail?: string }) : null;
    throw new LocalApiError(res.status, obj?.detail || obj?.error || `HTTP ${res.status}`, obj?.error || '');
  }
  return data as T;
}

export async function probeLocalMode(): Promise<{ mode: 'local'; version: string } | null> {
  try {
    const res = await fetch('/api/local/v1/mode', { credentials: 'same-origin' });
    if (!res.ok) return null;
    const data = (await res.json()) as { mode?: string; version?: string };
    return data?.mode === 'local' ? { mode: 'local', version: data.version || '' } : null;
  } catch {
    return null;
  }
}

export const localApi = {
  exchange: (code: string) =>
    req<{ authenticated: boolean; mode: 'local'; version: string; csrf_token: string }>(
      '/api/local/v1/session/exchange',
      '',
      { method: 'POST', body: JSON.stringify({ code }) },
    ),
  session: () =>
    req<{ authenticated: boolean; mode: 'local'; version: string; csrf_token: string }>('/api/local/v1/session', ''),
  logout: (csrf: string) => req<{ ok: boolean }>('/api/local/v1/session/logout', csrf, { method: 'POST' }),
  status: (csrf: string, signal?: AbortSignal) => req<LocalStatusResponse>('/api/local/v1/status', csrf, { signal }),
  events: (
    csrf: string,
    params: {
      project_id?: string;
      source?: string;
      action_type?: string;
      outcome?: string;
      q?: string;
      since?: string;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ) => {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') sp.set(k, String(v));
    }
    return req<{ items: LocalActivityEvent[]; total: number }>('/api/local/v1/events?' + sp.toString(), csrf, { signal });
  },
  deleteEvent: (csrf: string, id: string) =>
    req<{ ok: boolean }>('/api/local/v1/events/' + encodeURIComponent(id), csrf, { method: 'DELETE' }),
  clearEvents: (csrf: string, projectId = '') =>
    req<{ ok: boolean; removed: number }>('/api/local/v1/events/clear', csrf, {
      method: 'POST',
      body: JSON.stringify({ project_id: projectId }),
    }),
  rules: (csrf: string, signal?: AbortSignal) =>
    req<{ items: LocalReminderRule[] }>('/api/local/v1/rules', csrf, { signal }),
  createRule: (csrf: string, rule: Omit<LocalReminderRule, 'id'>) =>
    req<LocalReminderRule>('/api/local/v1/rules', csrf, { method: 'POST', body: JSON.stringify(rule) }),
  updateRule: (csrf: string, id: string, rule: Omit<LocalReminderRule, 'id'>) =>
    req<LocalReminderRule>('/api/local/v1/rules/' + encodeURIComponent(id), csrf, {
      method: 'PUT',
      body: JSON.stringify(rule),
    }),
  deleteRule: (csrf: string, id: string) =>
    req<{ ok: boolean }>('/api/local/v1/rules/' + encodeURIComponent(id), csrf, { method: 'DELETE' }),
  previewRule: (csrf: string, rule: Omit<LocalReminderRule, 'id'>) =>
    req<{ total_evaluated: number; matched_count: number; samples: LocalActivityEvent[]; from?: string; to?: string; skipped?: Record<string, number>; throttled: number }>(
      '/api/local/v1/rules/preview',
      csrf,
      { method: 'POST', body: JSON.stringify(rule) },
    ),
  alerts: (csrf: string, unreadOnly = false, signal?: AbortSignal) =>
    req<{ items: LocalAlertItem[]; total: number; unread: number }>(
      '/api/local/v1/alerts?limit=100' + (unreadOnly ? '&unread_only=1' : ''),
      csrf,
      { signal },
    ),
  markAlertRead: (csrf: string, id: string) =>
    req<{ ok: boolean }>('/api/local/v1/alerts/' + encodeURIComponent(id) + '/read', csrf, { method: 'POST' }),
  markAllAlertsRead: (csrf: string) =>
    req<{ ok: boolean; updated: number }>('/api/local/v1/alerts/read', csrf, { method: 'POST' }),
  patchSettings: (csrf: string, patch: Partial<LocalSettings>) =>
    req<LocalSettings>('/api/local/v1/settings', csrf, { method: 'PATCH', body: JSON.stringify(patch) }),
  patchProject: (csrf: string, id: string, paused: boolean) =>
    req<{ ok: boolean }>('/api/local/v1/projects/' + encodeURIComponent(id), csrf, {
      method: 'PATCH',
      body: JSON.stringify({ paused }),
    }),
  deleteProject: (csrf: string, id: string, deleteEvents: boolean) =>
    req<{ ok: boolean }>(
      '/api/local/v1/projects/' + encodeURIComponent(id) + (deleteEvents ? '?delete_events=1' : ''),
      csrf,
      { method: 'DELETE' },
    ),
  mcpBindings: (csrf: string, signal?: AbortSignal) =>
    req<{ items: LocalMCPBindingStatus[] }>('/api/local/v1/mcp/bindings', csrf, { signal }),
  patchMCPToolMode: (csrf: string, bindingId: string, toolName: string, mode: string) =>
    req<LocalMCPBinding>(
      '/api/local/v1/mcp/bindings/' + encodeURIComponent(bindingId) + '/tools/' + encodeURIComponent(toolName),
      csrf,
      { method: 'PATCH', body: JSON.stringify({ mode }) },
    ),
  patchMCPBindingPaused: (csrf: string, bindingId: string, paused: boolean) =>
    req<LocalMCPBinding>('/api/local/v1/mcp/bindings/' + encodeURIComponent(bindingId), csrf, {
      method: 'PATCH',
      body: JSON.stringify({ paused }),
    }),
  deleteMCPBinding: (csrf: string, bindingId: string) =>
    req<{ ok: boolean; disabled?: boolean; removed?: boolean; detach_command?: string }>(
      '/api/local/v1/mcp/bindings/' + encodeURIComponent(bindingId),
      csrf,
      { method: 'DELETE' },
    ),
};
