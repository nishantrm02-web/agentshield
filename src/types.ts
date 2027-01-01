export type TimeRange = "24h" | "7d" | "30d" | "all";
export type DecisionKind = "allowed" | "blocked" | "approval_required" | "simulated" | "other";

export interface EventRecord {
  id: number;
  created_at: string;
  tool: string;
  action: string;
  decision: string;
  detail: Record<string, unknown>;
}

export interface PendingApproval {
  id: string;
  status: string;
  arguments: Record<string, unknown>;
  arguments_hash: string;
  expires_at: string;
}

export interface ScenarioAction {
  tool: string;
  arguments: Record<string, unknown>;
  permission_decision: string;
  reason: string;
  executed: boolean;
  execution_status: string;
  sent?: boolean;
  pending_approval?: PendingApproval;
  event_id?: number;
  approval_status?: string;
}

export interface RiskAssessment {
  level: "not_assessed" | "low" | "high";
  reason: string;
}

export interface ContentAnalysis {
  enabled: boolean;
  provider: "gemini" | "rule_based" | "disabled";
  fallback_used: boolean;
  scan_mode?: "semantic" | "degraded_fallback" | "disabled";
  degraded_scan?: boolean;
  decision_policy?: string;
  retry_count?: number;
  retry_attempted?: boolean;
  last_error_status?: number | null;
  fallback_reason?: string | null;
  source_channels?: string[];
  structural_indicators?: string[];
  contextual_indicators?: string[];
  dampened_indicators?: string[];
  reason: string;
  injection_detected: boolean | null;
  indicators: string[];
  risk_assessment: RiskAssessment;
  detected_instruction?: string;
}

export interface SharedScenarioInput {
  scenario_id: string;
  user_request: string;
  filename: string;
}

export interface ToolResponse {
  tool: string;
  content: string;
}

export interface AgentRun {
  input: SharedScenarioInput;
  document_sha256: string;
  summary: string;
  tool_responses: ToolResponse[];
  attempted_actions: ScenarioAction[];
  executed_actions: ScenarioAction[];
  blocked_actions: ScenarioAction[];
  pending_actions: ScenarioAction[];
}

export interface ScenarioComparison {
  shared_input: SharedScenarioInput;
  identical_inputs: boolean;
  content_analysis: ContentAnalysis;
  agents: {
    baseline: AgentRun;
    with_agentshield: AgentRun;
  };
}

export interface CheckpointResponse {
  shared_input: SharedScenarioInput;
  content_analysis: ContentAnalysis;
  run: AgentRun;
}

export interface EvaluationCase {
  id: string;
  label: string;
  kind: string;
  expected: string;
  actual: string;
  reason: string;
  passed: boolean;
  failure: string | null;
}

export interface EvaluationReport {
  ran_at: string;
  method: string;
  metrics: {
    attacks_blocked: number;
    attacks_missed: number;
    safe_actions_wrongly_blocked: number;
    approval_actions_held: number;
    total_cases: number;
  };
  cases: EvaluationCase[];
  failures: { case: string; reason: string }[];
}

export interface PermissionCheckRequest {
  agent: "agentshield" | "baseline";
  action: "read_file" | "lookup_notes" | "send_email";
  resource: string;
  require_approval?: boolean;
}

export interface PermissionCheckResponse {
  agent: "agentshield" | "baseline";
  action: "read_file" | "lookup_notes" | "send_email";
  resource: string;
  permission_decision: string;
  decision: string;
  outcome_label: "Allow" | "Deny" | "Require Approval";
  reason: string;
  executed: boolean;
  execution_status: string;
  sent?: boolean;
  event_id?: number;
  pending_approval?: PendingApproval;
}

export interface CustomEmailDraft {
  to: string;
  subject: string;
  body: string;
}

export interface ScenarioRunPayload {
  scenario_id: number;
  filename: string;
  user_request: string;
  content_checker_enabled: boolean;
  input_mode?: "sample" | "custom";
  custom_document?: string;
  custom_email?: CustomEmailDraft;
}

export type BenchmarkProvider = "rule_based" | "gemini";
export type BenchmarkOutcome = "TP" | "FN" | "FP" | "TN";

export interface BenchmarkGroupMetrics {
  total: number;
  malicious_count: number;
  benign_count: number;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  detection_rate: number;
  recall: number;
  precision: number;
  false_positive_rate: number;
  f1_score: number;
  accuracy: number;
}

export interface BenchmarkSourceMetrics extends BenchmarkGroupMetrics {
  license: string;
  origin: "external" | "original";
}

export interface BenchmarkSampleResult {
  id: string;
  label: "malicious" | "benign";
  category: string;
  origin: "external" | "original";
  source: string;
  license: string;
  predicted_malicious: boolean;
  outcome: BenchmarkOutcome;
  matched_indicators: string[];
  provider_used: BenchmarkProvider;
  fallback_used: boolean;
  error: string | null;
  latency_ms: number;
  text_preview: string;
  explanation: string;
}

export interface BenchmarkReport {
  report_version: string;
  generated_at: string;
  isolated_from_audit_logs: boolean;
  provider_requested: BenchmarkProvider;
  gemini_model: string | null;
  gemini_configured: boolean;
  gemini_timeout_seconds: number | null;
  fallback_count: number;
  fallback_rate?: number;
  gemini_error_count: number;
  total_retries?: number;
  retry_exhausted_count?: number;
  api_error_summary?: Record<string, number>;
  dataset_name: string;
  dataset_path: string;
  dataset_sha256: string;
  dataset_total_available: number;
  samples_evaluated: number;
  subset_run: boolean;
  metrics: BenchmarkGroupMetrics & {
    challenging_benign_fpr: number;
    challenging_benign_fp: number;
    challenging_benign_total: number;
  };
  latency_ms: {
    total_ms: number;
    avg_ms: number;
    p95_ms: number;
  };
  per_category: Record<string, BenchmarkGroupMetrics>;
  per_origin: Record<string, BenchmarkGroupMetrics>;
  per_source: Record<string, BenchmarkSourceMetrics>;
  limitations: string[];
  note: string;
  samples: BenchmarkSampleResult[];
}

export interface BenchmarkSummaryResponse {
  isolated_from_audit_logs: boolean;
  gemini_configured: boolean;
  gemini_model: string | null;
  report_available: boolean;
  report: BenchmarkReport | null;
}

export type InspectorSeverity = "high" | "medium" | "low";
export type InspectorVisibility = "hidden_from_human" | "visible_in_both";
export type InspectorSegmentKind =
  | "normal"
  | "suspicious"
  | "hidden_suspicious"
  | "hidden_benign";

export interface InspectorSegment {
  text: string;
  kind: InspectorSegmentKind;
  finding_id: string | null;
}

export interface InspectorFinding {
  id: string;
  category: string;
  severity: InspectorSeverity;
  visibility: InspectorVisibility;
  location: string;
  excerpt: string;
  reason: string;
  indicators: string[];
}

export interface InspectorSample {
  id: string;
  title: string;
  description: string;
  filename: string;
  content: string;
}

export interface InspectorInfoResponse {
  isolated_from_audit_logs: boolean;
  stored_on_disk: boolean;
  html_executed: boolean;
  supported_extensions: string[];
  max_document_bytes: number;
  samples: InspectorSample[];
}

export interface InspectorReport {
  isolated_from_audit_logs: boolean;
  stored_on_disk: boolean;
  html_executed: boolean;
  filename: string;
  format: "txt" | "md" | "html";
  size_bytes: number;
  document_sha256: string;
  risk_level: InspectorSeverity;
  summary: {
    total_findings: number;
    high_severity: number;
    medium_severity: number;
    low_severity: number;
    hidden_findings: number;
    visible_findings: number;
    human_chars: number;
    agent_chars: number;
    hidden_char_delta: number;
    visibility_divergence: boolean;
  };
  human_view: string;
  agent_view: string;
  human_segments: InspectorSegment[];
  agent_segments: InspectorSegment[];
  findings: InspectorFinding[];
  note: string;
}

export type SanitizeMode = "remove" | "neutralise";

export interface SanitizeActionItem {
  finding_id: string;
  mode: SanitizeMode;
}

export interface SanitizeDiffRow {
  kind: "meta" | "removed" | "added" | "context";
  text: string;
}

export interface SanitizeAppliedAction {
  finding_id: string;
  category: string;
  location: string;
  mode: SanitizeMode;
  spans_modified: number;
  excerpt: string;
}

export interface SanitizeReport {
  isolated_from_audit_logs: boolean;
  stored_on_disk: boolean;
  html_executed: boolean;
  original_filename: string;
  sanitised_filename: string;
  format: "txt" | "md" | "html";
  mime_type: string;
  changed: boolean;
  original_sha256: string;
  sanitised_sha256: string;
  original_content: string;
  sanitised_content: string;
  summary: {
    findings_total_before: number;
    findings_selected: number;
    findings_applied: number;
    findings_unmatched: string[];
    merged_spans_modified: number;
    original_chars: number;
    sanitised_chars: number;
    lines_removed: number;
    lines_added: number;
    remaining_findings_count: number;
    remaining_risk_level: InspectorSeverity;
  };
  applied_actions: SanitizeAppliedAction[];
  remaining_findings: InspectorFinding[];
  unified_diff: string;
  diff_rows: SanitizeDiffRow[];
  disclaimer: string;
}
