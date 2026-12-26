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
