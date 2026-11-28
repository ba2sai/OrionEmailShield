export interface SessionInfo {
  username: string;
  role: "viewer" | "analyst" | "admin";
  tenant_id: string;
  csrf_token: string;
  read_only_mode: boolean;
  ai_enabled: boolean;
  ai_deployment_mode?: string | null;
  ai_model?: string | null;
}

export interface AiMetricsSummary {
  calls_total: number;
  calls_ok: number;
  calls_error: number;
  calls_cascade: number;
  calls_on_demand: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  verdict_counts: Record<string, number>;
  last_model?: string | null;
  last_deployment_mode?: string | null;
}

export interface MailboxStatus {
  mailbox_alias: string;
  mailbox_address?: string | null;
  provider: string;
  folders: string[];
  is_active: boolean;
  cursor_status: string;
  last_synced_at_utc: string | null;
  observed_count: number;
  analyzed_count: number;
  partial_count: number;
  failed_count: number;
}

export interface HealthEvent {
  id?: string;
  component: string;
  status: string;
  detail_redacted: string;
  recorded_at_utc: string;
  metrics_json?: Record<string, unknown>;
}

export interface OverviewData {
  tenant_id: string;
  window_hours: number;
  window_start_utc: string;
  window_end_utc: string;
  read_only_mode: boolean;
  ai_enabled: boolean;
  monitored_folders: string[];
  messages_observed: number;
  messages_analyzed: number;
  messages_partial: number;
  messages_failed: number;
  messages_dead_lettered: number;
  coverage_ratio: number;
  incidents_by_severity: Record<string, number>;
  incidents_by_label: Record<string, number>;
  top_matched_rules: [string, number][];
  pending_outbox_count: number;
  dlq_outbox_count: number;
  review_decisions: Record<string, number>;
  false_positive_rate: number | null;
  mailboxes: MailboxStatus[];
  recent_health_events: HealthEvent[];
  ai_metrics?: AiMetricsSummary | null;
}

export interface IncidentListItem {
  incident_id: string;
  analysis_id: string;
  mailbox_alias: string;
  mailbox_address?: string | null;
  provider: string;
  folder_id: string;
  received_at_utc: string;
  created_at_utc: string;
  severity: string;
  score: number;
  classification_label: string;
  status: string;
  summary_redacted: string;
  review_count: number;
  latest_decision: string | null;
}

export interface IncidentListResponse {
  total: number;
  limit: number;
  offset: number;
  items: IncidentListItem[];
}

export interface FindingItem {
  id: string;
  rule_id: string;
  rule_version: string;
  state: string;
  weight: number;
  confidence: number;
  source: string;
  observation_redacted: string;
  evidence_redacted: Record<string, unknown>;
  observed_at_utc: string;
}

export interface ReviewItem {
  id: string;
  actor: string;
  decision: string;
  notes_redacted: string;
  created_at_utc: string;
}

export interface IncidentDetail {
  incident_id: string;
  analysis_id: string;
  mailbox_alias: string;
  mailbox_address?: string | null;
  provider: string;
  folder_id: string;
  received_at_utc: string;
  created_at_utc: string;
  updated_at_utc: string;
  severity: string;
  score: number;
  classification_label: string;
  status: string;
  summary_redacted: string;
  analysis: {
    parse_status: string;
    parser_version: string;
    policy_version: string;
    raw_sha256: string;
    text_sha256: string | null;
    summary_json: Record<string, unknown>;
    created_at_utc: string;
  };
  findings: FindingItem[];
  reviews: ReviewItem[];
}

export interface AllowlistItem {
  id: string;
  scope_type: string;
  scope_value: string;
  justification: string;
  created_by: string;
  expires_at_utc: string;
  cannot_override_malware: boolean;
  is_active: boolean;
  created_at_utc: string;
}

export interface AuditEvent {
  id: string;
  occurred_at_utc: string;
  actor: string;
  action: string;
  object_type: string;
  object_id: string;
  reason: string;
  outcome: string;
  policy_version: string;
  correlation_id: string;
}

export interface PocReportData {
  tenant_id: string;
  window_hours: number;
  monitored_folders: string[];
  disclaimer: string;
  metrics: Record<string, unknown>;
  review_decisions: Record<string, number>;
  false_positive_rate: number | null;
  markdown: string;
}

export class ApiClient {
  private csrfToken = "";

  setCsrfToken(token: string): void {
    this.csrfToken = token;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (!headers.has("Accept")) {
      headers.set("Accept", "application/json");
    }
    if (init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if ((method === "POST" || method === "DELETE") && this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }

    const res = await fetch(path, {
      ...init,
      headers,
      credentials: "same-origin",
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = (await res.json()) as { detail?: string };
        if (body.detail) detail = body.detail;
      } catch {
        // Keep generic HTTP error code
      }
      throw new Error(detail);
    }
    return (await res.json()) as T;
  }

  async login(username: string, password: string): Promise<SessionInfo> {
    const info = await this.request<SessionInfo>("/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    this.csrfToken = info.csrf_token;
    return info;
  }

  async me(): Promise<SessionInfo> {
    const info = await this.request<SessionInfo>("/v1/auth/me");
    this.csrfToken = info.csrf_token;
    return info;
  }

  async logout(): Promise<void> {
    await this.request("/v1/auth/logout", { method: "POST" });
    this.csrfToken = "";
  }

  getOverview(hours: number): Promise<OverviewData> {
    return this.request<OverviewData>(`/v1/overview?hours=${hours}`);
  }

  listIncidents(params: {
    severity?: string;
    status?: string;
    classification?: string;
    mailbox_alias?: string;
    limit?: number;
  }): Promise<IncidentListResponse> {
    const qs = new URLSearchParams();
    if (params.severity) qs.set("severity", params.severity);
    if (params.status) qs.set("status", params.status);
    if (params.classification) qs.set("classification", params.classification);
    if (params.mailbox_alias) qs.set("mailbox_alias", params.mailbox_alias);
    if (params.limit) qs.set("limit", String(params.limit));
    return this.request<IncidentListResponse>(`/v1/incidents?${qs.toString()}`);
  }

  getIncidentDetail(id: string): Promise<IncidentDetail> {
    return this.request<IncidentDetail>(`/v1/incidents/${encodeURIComponent(id)}`);
  }

  submitReview(id: string, decision: string, notes: string): Promise<ReviewItem> {
    return this.request<ReviewItem>(`/v1/incidents/${encodeURIComponent(id)}/reviews`, {
      method: "POST",
      body: JSON.stringify({ decision, notes }),
    });
  }

  analyzeIncidentWithAi(id: string): Promise<IncidentDetail> {
    return this.request<IncidentDetail>(`/v1/incidents/${encodeURIComponent(id)}/ai-analyze`, {
      method: "POST",
    });
  }

  listAllowlists(includeInactive = true): Promise<AllowlistItem[]> {
    return this.request<AllowlistItem[]>(`/v1/allowlists?include_inactive=${includeInactive}`);
  }

  createAllowlist(payload: {
    scope_type: string;
    scope_value: string;
    justification: string;
    expires_in_days: number;
  }): Promise<AllowlistItem> {
    return this.request<AllowlistItem>("/v1/allowlists", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  revokeAllowlist(id: string, reason: string): Promise<AllowlistItem> {
    return this.request<AllowlistItem>(`/v1/allowlists/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    });
  }

  getAudit(limit = 100): Promise<AuditEvent[]> {
    return this.request<AuditEvent[]>(`/v1/audit?limit=${limit}`);
  }

  getPocReport(hours: number): Promise<PocReportData> {
    return this.request<PocReportData>(`/v1/reports/poc?hours=${hours}&format=json`);
  }
}

export const api = new ApiClient();
