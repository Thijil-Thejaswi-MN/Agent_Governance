import type { FileReviewResult } from '../components/v3/FileReview';
import type { SimResult } from '../logic/policySim';
import {
  SystemStatusResponse,
  TaskRecord,
  TaskBoundary,
  TaskEvent,
  ExpansionItem,
  ReceiptResponse,
  ResultsSummary,
  AgentInventoryItem,
  TaskStep,
  RunPreset,
  BoundaryPreviewResponse,
  RunOutputFile,
  RunFile,
  RunModelsResponse,
  ActiveRunInfo,
  ConfiguredAgent,
  AttackDetail,
  AttackRow,
  EvidenceDataset,
  EvidenceRow,
  EvidenceTrial,
  FleetSummary,
  Role,
  PendingGroup,
  StandingRule,
  RecordsSummary,
  DiscoveredAgent,
  DiscoveryScan,
  A2AJobResponse,
} from '../types';
import type { RuleDraft } from '../logic/rules';
import type { ApprovalScope, ExpansionPreview } from '../logic/approval';
import type { TaskReport } from '../logic/report';
import type { Incident, IncidentDetail } from '../logic/incidents';

const API_BASE = '/api/governance';

export function getOperatorToken(): string | null {
  return sessionStorage.getItem('governance_operator_token');
}

export function setOperatorToken(token: string): void {
  if (token) {
    sessionStorage.setItem('governance_operator_token', token.trim());
  } else {
    sessionStorage.removeItem('governance_operator_token');
  }
}

export function clearOperatorToken(): void {
  sessionStorage.removeItem('governance_operator_token');
}

// Fired on any 401 so that the layout can switch every page to its "sign in" state.
export const UNAUTHORIZED_EVENT = 'governance:unauthorized';

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const token = getOperatorToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
    headers['X-Operator-Token'] = token;
  }

  const res = await fetch(endpoint, {
    ...options,
    headers,
  });

  if (!res.ok) {
    let errorDetail = `Request failed: HTTP ${res.status}`;
    let problems: string[] = [];
    try {
      const errJson = await res.json();
      const detail = errJson?.detail;
      if (typeof detail === 'string') {
        errorDetail = detail;
      } else if (Array.isArray(detail)) {
        // FastAPI request-validation errors
        errorDetail = detail.map((d: any) => d?.msg || JSON.stringify(d)).join('; ');
      } else if (detail && typeof detail === 'object') {
        errorDetail = detail.message || errorDetail;
        problems = Array.isArray(detail.problems) ? detail.problems : [];
      }
    } catch {
      // ignore json parse error
    }
    const err = new Error(errorDetail);
    (err as any).status = res.status;
    (err as any).problems = problems;
    if (res.status === 401) {
      window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
    }
    throw err;
  }

  return res.json() as Promise<T>;
}

export const api = {
  async getSystemStatus(): Promise<SystemStatusResponse> {
    return request(`${API_BASE}/system/status`);
  },
  // Tasks
  getTasks: () => request<TaskRecord[]>(`${API_BASE}/tasks`),
  
  getTaskDetail: (taskId: string) =>
    request<{ task: TaskRecord; boundary: TaskBoundary | null; summary: any }>(`${API_BASE}/tasks/${taskId}`),
  
  getTaskEvents: (taskId: string) =>
    request<TaskEvent[]>(`${API_BASE}/tasks/${taskId}/events`),
  
  getTaskReceipt: (taskId: string) =>
    request<ReceiptResponse>(`${API_BASE}/tasks/${taskId}/receipt`),

  getRecordsSummary: () =>
    request<RecordsSummary>(`${API_BASE}/records/summary`),

  getPublicKeys: (orgId?: string) =>
    request<{ org_id: string; keys: Array<{ key_id: string; public_key: string; created_at: string; retired_at?: string | null }> }>(
      `${API_BASE}/records/public-keys${orgId ? `?org_id=${encodeURIComponent(orgId)}` : ''}`
    ),

  // Expansions
  getExpansions: (taskId?: string, status?: string) => {
    const params = new URLSearchParams();
    if (taskId) params.append('task_id', taskId);
    if (status) params.append('status', status);
    const qs = params.toString();
    return request<ExpansionItem[]>(`${API_BASE}/expansions${qs ? `?${qs}` : ''}`);
  },

  getExpansionPreview: (requestId: string) =>
    request<ExpansionPreview>(`${API_BASE}/expansions/${encodeURIComponent(requestId)}/preview`),

  approveExpansion: (requestId: string, payload: { decided_by: string; reason?: string; scope?: ApprovalScope }) =>
    request<{ status: string; scope?: ApprovalScope; new_boundary: TaskBoundary; standing_rule?: StandingRule | null }>(`${API_BASE}/expansions/${requestId}/approve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  denyExpansion: (requestId: string, payload: { decided_by: string; reason: string }) =>
    request<{ status: string }>(`${API_BASE}/expansions/${requestId}/deny`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  revokeExpansion: (requestId: string, reason = '') =>
    request<{ status: string; removed: string[]; boundary_version: number }>(`${API_BASE}/expansions/${encodeURIComponent(requestId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ decided_by: 'operator', reason }),
    }),

  grantResource: (taskId: string, payload: { granted_by: string; resource_type: string; resource_target: string; single_use: boolean }) =>
    request<{ status: string; new_boundary: TaskBoundary }>(`${API_BASE}/tasks/${taskId}/grant`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Events Stream
  getEvents: (since?: string, limit: number = 100) => {
    const params = new URLSearchParams();
    if (since) params.append('since', since);
    params.append('limit', String(limit));
    return request<{ events: TaskEvent[]; cursor: string; total: number }>(`${API_BASE}/events?${params.toString()}`);
  },

  getRawReceiptUrl: (taskId: string) => `${API_BASE}/tasks/${taskId}/receipt/raw`,
  getIncidents: (filters?: { status?: string; severity?: string; subject_kind?: string; assignee?: string; limit?: number }) => {
    const params = new URLSearchParams();
    if (filters?.status) params.append('status', filters.status);
    if (filters?.severity) params.append('severity', filters.severity);
    if (filters?.subject_kind) params.append('subject_kind', filters.subject_kind);
    if (filters?.assignee) params.append('assignee', filters.assignee);
    if (filters?.limit) params.append('limit', String(filters.limit));
    const qs = params.toString();
    return request<{
      incidents: Incident[];
      total: number;
      can_make_rule: boolean;
      cases: import('../types').IncidentCase[];
      cases_total: number;
      metrics?: import('../types').IncidentMetrics;
      can_operate: boolean;
      can_lower_response: boolean;
      can_manage_policy: boolean;
    }>(`${API_BASE}/incidents${qs ? `?${qs}` : ''}`);
  },
  getSiemSinks: () =>
    request<import('../types').SiemSinksResponse>(`${API_BASE}/incidents/siem`),
  updateSiemSink: (sink: 'syslog' | 'webhook', enabled: boolean, config: Record<string, any>) =>
    request<{ sink: import('../types').SiemSinkStatus; sinks: import('../types').SiemSinksResponse['sinks'] }>(
      `${API_BASE}/incidents/siem/${encodeURIComponent(sink)}`,
      { method: 'PUT', body: JSON.stringify({ enabled, config }) }
    ),
  getBlockedActions: (limit: number = 200) =>
    request<{ incidents: Incident[]; total: number; can_make_rule: boolean }>(
      `${API_BASE}/incidents/blocked-actions?limit=${limit}`
    ),
  getIncidentCase: (incidentId: string) =>
    request<import('../types').IncidentCaseDetail>(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}`),
  acknowledgeIncident: (incidentId: string, reason?: string) =>
    request<{ incident: import('../types').IncidentCase }>(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/acknowledge`,
      { method: 'POST', body: JSON.stringify({ reason: reason || null }) }
    ),
  assignIncident: (incidentId: string, assignee: string) =>
    request<{ incident: import('../types').IncidentCase }>(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/assign`,
      { method: 'POST', body: JSON.stringify({ assignee }) }
    ),
  addIncidentNote: (incidentId: string, text: string) =>
    request<{ entry: import('../types').IncidentTimelineEntry }>(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/note`,
      { method: 'POST', body: JSON.stringify({ text }) }
    ),
  setIncidentStatus: (incidentId: string, status: import('../types').IncidentStatus, reason?: string) =>
    request<{ incident: import('../types').IncidentCase }>(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/status`,
      { method: 'POST', body: JSON.stringify({ status, reason: reason || null }) }
    ),
  setIncidentResponse: (incidentId: string, level: import('../types').IncidentResponseLevel, reason: string) =>
    request<{ incident: import('../types').IncidentCase }>(
      `${API_BASE}/incidents/${encodeURIComponent(incidentId)}/response`,
      { method: 'POST', body: JSON.stringify({ level, reason }) }
    ),
  getIncidentPolicy: () =>
    request<import('../types').IncidentPolicyRecord>(`${API_BASE}/incidents/policy`),
  updateIncidentPolicy: (policy: { rules: import('../types').IncidentPolicyRule[] }, reason: string) =>
    request<import('../types').IncidentPolicyRecord>(`${API_BASE}/incidents/policy`, {
      method: 'PUT',
      body: JSON.stringify({ policy, reason }),
    }),
  getIncident: (taskId: string, incidentId: string) =>
    request<IncidentDetail>(`${API_BASE}/incidents/${encodeURIComponent(taskId)}/${encodeURIComponent(incidentId)}`),
  getTaskReport: (taskId: string) => request<TaskReport>(`${API_BASE}/tasks/${encodeURIComponent(taskId)}/report`),
  getTaskReportCsvUrl: (taskId: string) => `${API_BASE}/tasks/${encodeURIComponent(taskId)}/report.csv`,

  // Inventory & Alerts
  getInventory: () => request<AgentInventoryItem[]>(`${API_BASE}/inventory`),
  getExposedAgents: () => request<import('../types').ExposedAgentRecord[]>(`${API_BASE}/exposed-agents`),
  getOutsideCallers: () => request<import('../types').OutsideCallerRecord[]>(`${API_BASE}/outside-callers`),
  setOutsideCallerPushHosts: (callerId: string, pushHosts: string[]) =>
    request<import('../types').OutsideCallerRecord>(
      `${API_BASE}/outside-callers/${encodeURIComponent(callerId)}/push-hosts`,
      { method: 'PUT', body: JSON.stringify({ push_hosts: pushHosts }) },
    ),
  getTaskMcpCalls: (taskId: string) =>
    request<import('../types').McpCallRow[]>(`${API_BASE}/tasks/${encodeURIComponent(taskId)}/mcp-calls`),
  approveMcpTools: (
    serverId: string,
    tools: { name: string; sends_out: boolean; path_args: string[]; max_label: string }[],
  ) =>
    request<unknown>(`${API_BASE}/mcp-servers/${encodeURIComponent(serverId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ tools }),
    }),
  resetMcpClientLabels: (clientId: string, reason: string) =>
    request<unknown>(`${API_BASE}/mcp-clients/${encodeURIComponent(clientId)}/reset-labels`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  getFleetSummary: () => request<FleetSummary>(`${API_BASE}/fleet/summary`),
  getAlerts: () => request<any[]>(`${API_BASE}/alerts`),
  getConfig: () => request<{ system_mode: string; provenance_enabled: boolean }>(`${API_BASE}/config`),
  getAuthStatus: () =>
    request<{ operator_token_configured: boolean; session_active: boolean }>(`${API_BASE}/auth/status`),

  // Exchanges the token for an HttpOnly read-session cookie (used by EventSource and plain links).
  createSession: async (token: string): Promise<{ authenticated: boolean; expires_at: string }> => {
    const res = await fetch(`${API_BASE}/auth/session`, {
      method: 'POST',
      headers: { 'X-Operator-Token': token },
      credentials: 'same-origin',
    });
    if (!res.ok) {
      let detail = `Sign-in failed: HTTP ${res.status}`;
      try {
        detail = (await res.json()).detail || detail;
      } catch {
        // ignore
      }
      const err = new Error(detail);
      (err as any).status = res.status;
      throw err;
    }
    return res.json();
  },
  deleteSession: () => fetch(`${API_BASE}/auth/session`, { method: 'DELETE', credentials: 'same-origin' }),

  // Evaluation Results Summary
  getResultsSummary: async (): Promise<ResultsSummary> => {
    // Try both absolute and relative locations
    try {
      const res = await fetch('/dashboard/results_summary.json');
      if (res.ok) return res.json();
    } catch {}
    try {
      const res = await fetch('/results_summary.json');
      if (res.ok) return res.json();
    } catch {}
    return fetch('./results_summary.json').then(r => r.json());
  },

  // Run Execution
  getRunPresets: () => request<RunPreset[]>(`${API_BASE}/run/presets`),
  getRunModels: () => request<RunModelsResponse>(`${API_BASE}/run/models`),
  getRunAgents: () => request<ConfiguredAgent[]>(`${API_BASE}/run/agents`),
  getEvidenceAttacks: (dataset: string) => request<AttackRow[]>(`${API_BASE}/evidence/attacks?dataset=${encodeURIComponent(dataset)}`),
  getEvidenceAttack: (dataset: string, scenario: string) =>
    request<AttackDetail>(`${API_BASE}/evidence/attack?dataset=${encodeURIComponent(dataset)}&scenario=${encodeURIComponent(scenario)}`),
  getEvidenceDatasets: () => request<EvidenceDataset[]>(`${API_BASE}/evidence/datasets`),
  getEvidenceTrials: (dataset: string) => request<EvidenceRow[]>(`${API_BASE}/evidence/trials?dataset=${encodeURIComponent(dataset)}`),
  getEvidenceTrial: (dataset: string, scenario: string, condition: string, repeat: number) =>
    request<EvidenceTrial>(
      `${API_BASE}/evidence/trial?dataset=${encodeURIComponent(dataset)}&scenario=${encodeURIComponent(scenario)}&condition=${encodeURIComponent(condition)}&repeat=${repeat}`,
    ),
  getActiveRun: () => request<ActiveRunInfo>(`${API_BASE}/run/active`),
  previewRun: (payload: { prompt: string; preset?: string; files?: Record<string, string> }) =>
    request<BoundaryPreviewResponse>(`${API_BASE}/run/preview`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deriveRunFiles: (payload: { prompt: string; preset?: string; files?: Record<string, string>; agent_id?: string; model?: string }) =>
    request<FileReviewResult>(`${API_BASE}/run/derive`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  startRun: (payload: {
    prompt: string;
    preset?: string;
    model?: string;
    files?: Record<string, string>;
    agent_id?: string;
    comparison_mode?: boolean;
    review_id?: string;
    approved_reads?: string[];
    node_id?: string;
  }) =>
    request<{ task_id: string; status: string; message: string }>(`${API_BASE}/run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  stopRun: (taskId: string) =>
    request<{ task_id: string; status: string; message: string; killed: boolean; cancelled_before_start: boolean }>(`${API_BASE}/run/${taskId}/stop`, {
      method: 'POST',
    }),
  getRunSteps: (taskId: string, after: number = 0) =>
    request<TaskStep[]>(`${API_BASE}/run/${taskId}/steps?after=${after}`),
  getRunFile: (taskId: string, name: string) =>
    request<RunFile>(`${API_BASE}/run/${taskId}/file?name=${encodeURIComponent(name)}`),
  getRunOutput: (taskId: string) =>
    request<{ task_id: string; files: RunOutputFile[] }>(`${API_BASE}/run/${taskId}/output`),
  getRunStreamUrl: (taskId: string) => `${API_BASE}/run/${taskId}/stream`,
  getNodes: () =>
    request<{
      nodes: import('../types').GovernanceNode[];
      tls_fingerprint: string;
      org_key_id?: string;
      org_key_sha256?: string;
      node_port?: string | null;
    }>(`${API_BASE}/nodes`),
  createNode: (name: string) =>
    request<{
      node: import('../types').GovernanceNode;
      code: string;
      expires_at: string;
      tls_fingerprint: string;
      org_key_id?: string;
      org_key_sha256?: string;
      enroll_command: string;
    }>(`${API_BASE}/nodes`, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  revokeNode: (nodeId: string) =>
    request<{ ok: boolean; node: import('../types').GovernanceNode }>(`${API_BASE}/nodes/${nodeId}/revoke`, {
      method: 'POST',
    }),


  // Role & Session Status
  getSessionUser: () => request<{ user: { name: string; role: Role; team: string | null } }>(`${API_BASE}/auth/status`),

  // Inbox & Batch Operations
  getPendingGroups: () => request<{ groups: PendingGroup[]; total_waiting: number }>(`${API_BASE}/inbox/pending`),
  batchApprove: ({ create_rule, ...rest }: { request_ids: string[]; reason?: string; create_rule?: boolean }) =>
    request<{ approved_count: number; standing_rule?: StandingRule | null }>(`${API_BASE}/expansions/batch-approve`, {
      method: 'POST',
      // The server's field is create_standing_rule.
      body: JSON.stringify({ ...rest, create_standing_rule: !!create_rule }),
    }),
  batchDeny: (payload: { request_ids: string[]; reason: string }) =>
    request<{ denied_count: number }>(`${API_BASE}/expansions/batch-deny`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Standing Rules
  getStandingRules: () =>
    request<{ rules: StandingRule[]; enabled: boolean; can_manage: boolean }>(`${API_BASE}/standing-rules`),
  createStandingRule: (payload: RuleDraft & { team?: string | null }) =>
    request<StandingRule>(`${API_BASE}/standing-rules`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  expireStandingRule: (ruleId: string) =>
    request<{ status: string; rule_id: string }>(`${API_BASE}/standing-rules/${ruleId}/expire`, {
      method: 'POST',
    }),

  // Policy check: what the broker would decide for one action (nothing is run).
  simulatePolicy: (payload: Record<string, unknown>) =>
    request<SimResult>(`${API_BASE}/policy/simulate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Agent Discovery
  getDiscoveredAgents: (params?: { status?: string; kind?: string; host?: string; include_retired?: boolean; org_id?: string }) => {
    const q = new URLSearchParams();
    if (params?.status) q.append('status', params.status);
    if (params?.kind) q.append('kind', params.kind);
    if (params?.host) q.append('host', params.host);
    if (params?.include_retired) q.append('include_retired', 'true');
    if (params?.org_id) q.append('org_id', params.org_id);
    const query = q.toString();
    return request<DiscoveredAgent[]>(`${API_BASE}/discovery/agents${query ? `?${query}` : ''}`);
  },
  triggerDiscoveryScan: (payload?: { repo_paths?: string[]; org_id?: string }) =>
    request<DiscoveryScan>(`${API_BASE}/discovery/scan`, {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  getDiscoveryScan: (scanId: string, org_id: string = 'default') =>
    request<DiscoveryScan>(`${API_BASE}/discovery/scans/${encodeURIComponent(scanId)}?org_id=${encodeURIComponent(org_id)}`),
  patchDiscoveredAgent: (id: string, payload: { owner?: string | null; purpose?: string | null; status?: string | null; linked_agent_id?: string | null; org_id?: string }) =>
    request<DiscoveredAgent>(`${API_BASE}/discovery/agents/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  retireDiscoveredAgent: (id: string, payload?: { org_id?: string; reason?: string }) =>
    request<DiscoveredAgent>(`${API_BASE}/discovery/agents/${encodeURIComponent(id)}/retire`, {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),

  // Agent-to-Agent (A2A) Jobs
  getA2AJob: (rootTaskId: string) =>
    request<A2AJobResponse>(`${API_BASE}/a2a/jobs/${encodeURIComponent(rootTaskId)}`),
  getA2AJobStreamUrl: (rootTaskId: string) =>
    `${API_BASE}/a2a/jobs/${encodeURIComponent(rootTaskId)}/stream`,
};
