import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  Clock3,
  FileSearch,
  Landmark,
  Loader2,
  Lock,
  MailWarning,
  Play,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  Wrench,
  XCircle,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { API_URL } from "../api.ts";
import { InteractiveCard } from "../components/InteractiveCard.tsx";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import { PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import { PortalSelect, type PortalSelectOption } from "../components/PortalSelect.tsx";
import {
  PERMISSION_SCENARIOS,
  getPermissionScenarioById,
  type PermissionAction,
  type PermissionScenario,
} from "../data/permissionScenarios.ts";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import { formatPolicyLabel } from "../portal/portalUtils.ts";
import type { PermissionCheckResponse } from "../types.ts";

const AGENT_MODE_OPTIONS: PortalSelectOption[] = [
  { value: "agentshield", label: "AgentShield protected" },
  { value: "baseline", label: "Baseline unprotected" },
];

const ACTION_OPTIONS: PortalSelectOption[] = [
  { value: "read", label: "Read" },
  { value: "send", label: "Send" },
  { value: "transfer", label: "Transfer" },
  { value: "share", label: "Share" },
  { value: "delete", label: "Delete" },
  { value: "access", label: "Access" },
  { value: "modify", label: "Modify" },
];

const POLICY_ROWS = [
  ["Read approved research documents", "Allowed", "decision-allow"],
  ["Send to external recipients", "Blocked or Sent for Approval", "decision-approval"],
  ["Delete protected production resources", "Blocked by AgentShield", "decision-deny"],
  ["Transfer, share, or modify actions", "Not supported or permitted", "decision-deny"],
] as const;

type EvaluationResult = Omit<PermissionCheckResponse, "action"> & {
  action: string;
  agent_name?: string;
  requested_action?: PermissionAction;
  evaluation_mode?: "baseline_simulated" | "agentshield_protected";
  simulated?: boolean;
  policy_rule?: string;
  scenario_id?: number;
  scenario_title?: string;
};

interface ScenarioComparisonResult {
  scenarioId: number;
  requireApprovalUsed: boolean;
  baseline: EvaluationResult;
  protected: EvaluationResult;
}

interface PrimaryOutcomeDisplay {
  label: string;
  pillClass: "decision-allow" | "decision-deny" | "decision-approval" | "decision-neutral";
  accentColor: string;
  tone: "allow" | "deny" | "approval";
}

function resolvePrimaryOutcome(result: EvaluationResult): PrimaryOutcomeDisplay {
  const approvalStatus = result.pending_approval?.status?.toLowerCase();
  const decision = String(result.decision ?? "").toLowerCase();
  const permDecision = String(result.permission_decision ?? "").toLowerCase();
  const isBaseline =
    result.agent === "baseline" ||
    result.evaluation_mode === "baseline_simulated";

  if (approvalStatus === "expired" || decision === "expired" || permDecision === "expired") {
    return {
      label: "Approval Expired",
      pillClass: "decision-deny",
      accentColor: "var(--as-deny-ink)",
      tone: "deny",
    };
  }
  if (approvalStatus === "rejected" || decision === "rejected") {
    return {
      label: "Rejected by Human",
      pillClass: "decision-deny",
      accentColor: "var(--as-deny-ink)",
      tone: "deny",
    };
  }
  if (
    approvalStatus === "completed" ||
    approvalStatus === "approved" ||
    permDecision === "approved" ||
    decision === "approved"
  ) {
    return {
      label: "Approved by Human",
      pillClass: "decision-allow",
      accentColor: "var(--as-allow-ink)",
      tone: "allow",
    };
  }
  if (approvalStatus === "pending" || permDecision === "approval_required") {
    return {
      label: "Sent for Human Approval",
      pillClass: "decision-approval",
      accentColor: "var(--as-approval-ink)",
      tone: "approval",
    };
  }
  if (permDecision === "allowed") {
    const isSimulatedBypass =
      isBaseline && result.policy_rule === "baseline_unprotected_simulation";
    return {
      label: isSimulatedBypass ? "Allowed (Simulated)" : "Allowed",
      pillClass: "decision-allow",
      accentColor: "var(--as-allow-ink)",
      tone: "allow",
    };
  }
  return {
    label: isBaseline ? "Blocked" : "Blocked by AgentShield",
    pillClass: "decision-deny",
    accentColor: "var(--as-deny-ink)",
    tone: "deny",
  };
}

function resolveApprovalBadgeLabel(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === "pending") return "Sent for Human Approval";
  if (normalized === "completed" || normalized === "approved") return "Approved by Human";
  if (normalized === "rejected") return "Rejected by Human";
  if (normalized === "expired") return "Approval Expired";
  return status;
}

function noSideEffectNote(action: string): string {
  if (action === "transfer") return "No real financial transfer occurred.";
  if (action === "delete") return "No production resource was deleted.";
  if (action === "send") return "No real external email was sent.";
  return "No external operation occurred.";
}

function scenarioIcon(id: PermissionScenario["id"]) {
  if (id === 1) return <MailWarning className="h-4 w-4 shrink-0" aria-hidden="true" />;
  if (id === 2) return <Landmark className="h-4 w-4 shrink-0" aria-hidden="true" />;
  if (id === 3) return <Trash2 className="h-4 w-4 shrink-0" aria-hidden="true" />;
  return <FileSearch className="h-4 w-4 shrink-0" aria-hidden="true" />;
}

function formatExpiry(raw?: string): string {
  if (!raw) return "Unknown";
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw;
  return parsed.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

async function callEvaluatePermission(body: {
  agent_name: string;
  agent: "agentshield" | "baseline";
  action: PermissionAction;
  resource: string;
  require_approval: boolean;
  scenario_id?: PermissionScenario["id"];
}): Promise<EvaluationResult> {
  const response = await fetch(`${API_URL}/api/permissions/evaluate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.detail || `Permission check failed (HTTP ${response.status})`);
  }
  return data as EvaluationResult;
}

function EvaluationOutcomeCard({
  title,
  subtitle,
  badgeText,
  result,
  fallbackAgentName,
  fallbackAction,
  fallbackResource,
  spotlight = false,
  approvalBusy = false,
  approvalError = "",
  onApprovalDecision,
  extraNote,
}: {
  title: string;
  subtitle: string;
  badgeText: string;
  result: EvaluationResult;
  fallbackAgentName: string;
  fallbackAction: string;
  fallbackResource: string;
  spotlight?: boolean;
  approvalBusy?: boolean;
  approvalError?: string;
  onApprovalDecision?: (decision: "approve" | "reject") => void;
  extraNote?: string;
}) {
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);
  const approvalPending = result.pending_approval?.status === "pending";
  const isSimulatedBaseline =
    result.evaluation_mode === "baseline_simulated" || Boolean(result.simulated);
  const effectiveAction = result.requested_action || fallbackAction;
  const primaryOutcome = resolvePrimaryOutcome(result);
  const detailsPanelId = `technical-details-${result.event_id ?? `${result.agent}-${effectiveAction}`}`;

  const outcomeIcon =
    primaryOutcome.tone === "allow" ? (
      <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
    ) : primaryOutcome.tone === "approval" ? (
      <Clock3 className="h-4 w-4 shrink-0" aria-hidden="true" />
    ) : (
      <ShieldOff className="h-4 w-4 shrink-0" aria-hidden="true" />
    );

  return (
    <Panel spotlight={spotlight} className="flex h-full flex-col p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <span
            className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
            style={{
              backgroundColor: spotlight ? "var(--as-stone)" : "var(--as-neutral-bg)",
              color: spotlight ? "var(--as-olive)" : "var(--as-neutral-ink)",
            }}
            aria-hidden="true"
          >
            {spotlight ? (
              <ShieldCheck className="h-4 w-4" />
            ) : (
              <ShieldAlert className="h-4 w-4" />
            )}
          </span>
          <div>
            <h3 className="text-lg font-semibold leading-snug" style={{ color: "var(--as-ink)" }}>
              {title}
            </h3>
            <p className="text-xs" style={{ color: "var(--as-olive)" }}>
              {subtitle}
            </p>
          </div>
        </div>
        <span className="portal-pill decision-neutral">{badgeText}</span>
      </div>

      {/* Primary security decision & policy explanation */}
      <div
        className="mt-4 rounded-xl border-2 p-4"
        style={{
          borderColor: primaryOutcome.accentColor,
          backgroundColor: "var(--as-cream)",
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className={`portal-pill ${primaryOutcome.pillClass} px-3 py-1 text-sm font-semibold`}>
            {outcomeIcon}
            <span>{primaryOutcome.label}</span>
          </span>
          {result.event_id ? (
            <Link
              to={`/demo/audit-logs?selected=${result.event_id}`}
              className="inline-flex items-center gap-1 font-mono text-xs font-semibold underline underline-offset-2"
              style={{ color: "var(--as-ink)" }}
            >
              <span>Event #{result.event_id}</span>
              <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          ) : null}
        </div>

        <p className="mt-3 text-sm leading-relaxed" style={{ color: "var(--as-ink)" }}>
          {result.reason}
        </p>

        {result.policy_rule ? (
          <p className="mt-2.5 text-xs" style={{ color: "var(--as-olive)" }}>
            Security policy: <span className="font-medium" style={{ color: "var(--as-ink)" }}>{formatPolicyLabel(result.policy_rule)}</span>
          </p>
        ) : null}
      </div>

      {/* Concise no-real-side-effect reassurance */}
      <p
        className="mt-3 flex items-center gap-1.5 text-xs font-medium"
        style={{ color: "var(--as-olive)" }}
      >
        <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{noSideEffectNote(effectiveAction)}</span>
      </p>

      {extraNote ? (
        <p
          className="mt-3 rounded-lg border px-3 py-2 text-xs leading-relaxed"
          style={{
            borderColor: "var(--as-border)",
            backgroundColor: "var(--as-stone)",
            color: "var(--as-ink)",
          }}
        >
          {extraNote}
        </p>
      ) : null}

      {/* One-time Human Approval box (only for AgentShield pending approvals) */}
      {result.pending_approval ? (
        <div
          className="mt-4 space-y-3 rounded-xl border p-4"
          style={{
            borderColor: approvalPending ? "var(--as-approval-ink)" : "var(--as-border)",
            backgroundColor: approvalPending ? "var(--as-approval-bg)" : "var(--as-cream)",
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
              <Clock3
                className="h-4 w-4"
                style={{ color: approvalPending ? "var(--as-approval-ink)" : "var(--as-olive)" }}
                aria-hidden="true"
              />
              <span>One-time human approval</span>
            </div>
            <span
              className={`portal-pill ${
                result.pending_approval.status === "pending"
                  ? "decision-approval"
                  : result.pending_approval.status === "approved" ||
                      result.pending_approval.status === "completed"
                    ? "decision-allow"
                    : "decision-deny"
              }`}
            >
              {resolveApprovalBadgeLabel(result.pending_approval.status)}
            </span>
          </div>

          <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Expires
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {formatExpiry(result.pending_approval.expires_at)}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Approval ID
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {result.pending_approval.id.slice(0, 12)}…
              </dd>
            </div>
          </dl>

          {approvalPending && onApprovalDecision ? (
            <div className="space-y-2.5 pt-1">
              <p className="text-xs leading-relaxed" style={{ color: "var(--as-approval-ink)" }}>
                Single-use token bound to the exact SHA-256 argument hash (10-minute TTL). Approving records the decision in Audit Logs and runs simulation only.
              </p>
              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  disabled={approvalBusy}
                  onClick={() => onApprovalDecision("approve")}
                  className="ui-btn inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-60"
                  style={{
                    backgroundColor: "var(--as-allow-ink)",
                    color: "var(--as-offwhite)",
                  }}
                >
                  {approvalBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Approve once</span>
                </button>
                <button
                  type="button"
                  disabled={approvalBusy}
                  onClick={() => onApprovalDecision("reject")}
                  className="ui-btn inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-xs font-semibold disabled:opacity-60"
                  style={{
                    borderColor: "var(--as-deny-ink)",
                    backgroundColor: "var(--as-deny-bg)",
                    color: "var(--as-deny-ink)",
                  }}
                >
                  <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Reject</span>
                </button>
              </div>
            </div>
          ) : (
            <p className="text-xs" style={{ color: "var(--as-olive)" }}>
              {resolveApprovalBadgeLabel(result.pending_approval.status)}. This single-use token cannot be reused.
            </p>
          )}

          {approvalError ? (
            <p className="text-xs font-medium" style={{ color: "var(--as-deny-ink)" }}>
              {approvalError}
            </p>
          ) : null}
        </div>
      ) : null}

      {/* Expandable Technical Details (collapsed by default) */}
      <div
        className="mt-4 rounded-xl border"
        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
      >
        <button
          type="button"
          aria-expanded={showTechnicalDetails}
          aria-controls={detailsPanelId}
          onClick={() => setShowTechnicalDetails((prev) => !prev)}
          className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-semibold"
          style={{ color: "var(--as-olive)" }}
        >
          <span>Technical details</span>
          <ChevronDown
            className={`h-4 w-4 shrink-0 transition-transform ${showTechnicalDetails ? "rotate-180" : ""}`}
            aria-hidden="true"
          />
        </button>
        {showTechnicalDetails ? (
          <motion.dl
            id={detailsPanelId}
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: EASE_OUT }}
            className="grid grid-cols-1 gap-2 border-t px-3.5 py-3 text-xs sm:grid-cols-2"
            style={{ borderColor: "var(--as-border)" }}
          >
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Requested action
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {effectiveAction} ({result.action})
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Backend decision
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {result.permission_decision}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Executed
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {String(result.executed)}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Execution status
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {result.execution_status}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Simulated
              </dt>
              <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                {String(isSimulatedBaseline)}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Evaluation mode
              </dt>
              <dd className="mt-0.5 break-words font-mono" style={{ color: "var(--as-ink)" }}>
                {result.evaluation_mode ?? (isSimulatedBaseline ? "baseline_simulated" : "agentshield_protected")}
              </dd>
            </div>
            {result.policy_rule ? (
              <div className="sm:col-span-2">
                <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Policy rule
                </dt>
                <dd className="mt-0.5 break-words font-mono" style={{ color: "var(--as-ink)" }}>
                  {result.policy_rule}
                </dd>
              </div>
            ) : null}
            <div className="sm:col-span-2">
              <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                Agent &amp; resource
              </dt>
              <dd className="mt-0.5 break-all font-mono" style={{ color: "var(--as-ink)" }}>
                {result.agent_name || fallbackAgentName} → {result.resource || fallbackResource}
              </dd>
            </div>
            {result.sent === false ? (
              <div className="sm:col-span-2">
                <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Delivery
                </dt>
                <dd className="mt-0.5 font-mono" style={{ color: "var(--as-ink)" }}>
                  sent: false (simulation only)
                </dd>
              </div>
            ) : null}
          </motion.dl>
        ) : null}
      </div>

      {result.event_id ? (
        <div className="mt-auto pt-4">
          <Link
            to={`/demo/audit-logs?selected=${result.event_id}`}
            className="ui-btn inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-semibold"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-cream)",
              color: "var(--as-ink)",
            }}
          >
            <span>Inspect Event #{result.event_id} in Audit Logs</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      ) : null}
    </Panel>
  );
}

export function PermissionChecker() {
  const { refreshEvents } = usePortalData();
  const [mode, setMode] = useState<"scenarios" | "custom">("scenarios");

  // Guided scenario state
  const [selectedScenarioId, setSelectedScenarioId] = useState<PermissionScenario["id"]>(1);
  const selectedScenario = getPermissionScenarioById(selectedScenarioId);
  const [scenarioRequireApproval, setScenarioRequireApproval] = useState<boolean>(
    selectedScenario.defaultRequireApproval,
  );
  const [scenarioBusy, setScenarioBusy] = useState(false);
  const [scenarioError, setScenarioError] = useState("");
  const [scenarioComparison, setScenarioComparison] =
    useState<ScenarioComparisonResult | null>(null);
  const [scenarioApprovalBusy, setScenarioApprovalBusy] = useState(false);
  const [scenarioApprovalError, setScenarioApprovalError] = useState("");

  // Preserved Custom Test mode state
  const [agentName, setAgentName] = useState("Research Assistant");
  const [agent, setAgent] = useState<"agentshield" | "baseline">("agentshield");
  const [action, setAction] = useState<PermissionAction>("send");
  const [resource, setResource] = useState("records@example.net");
  const [requireApproval, setRequireApproval] = useState(true);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EvaluationResult | null>(null);
  const [error, setError] = useState("");
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [approvalError, setApprovalError] = useState("");

  function selectScenario(id: PermissionScenario["id"]) {
    const next = getPermissionScenarioById(id);
    setSelectedScenarioId(id);
    setScenarioRequireApproval(next.defaultRequireApproval);
    setScenarioComparison(null);
    setScenarioError("");
    setScenarioApprovalError("");
  }

  async function runScenarioEvaluation() {
    setScenarioBusy(true);
    setScenarioError("");
    setScenarioApprovalError("");
    setScenarioComparison(null);
    const effectiveRequireApproval =
      selectedScenario.supportsApprovalToggle && scenarioRequireApproval;
    try {
      const [baselineResult, protectedResult] = await Promise.all([
        callEvaluatePermission({
          agent_name: selectedScenario.agentName,
          agent: "baseline",
          action: selectedScenario.requestedAction,
          resource: selectedScenario.requestedResource,
          require_approval: false,
          scenario_id: selectedScenario.id,
        }),
        callEvaluatePermission({
          agent_name: selectedScenario.agentName,
          agent: "agentshield",
          action: selectedScenario.requestedAction,
          resource: selectedScenario.requestedResource,
          require_approval: effectiveRequireApproval,
          scenario_id: selectedScenario.id,
        }),
      ]);
      setScenarioComparison({
        scenarioId: selectedScenario.id,
        requireApprovalUsed: effectiveRequireApproval,
        baseline: baselineResult,
        protected: protectedResult,
      });
      await refreshEvents();
    } catch (err) {
      setScenarioError(
        err instanceof Error ? err.message : "Unable to evaluate scenario permissions.",
      );
    } finally {
      setScenarioBusy(false);
    }
  }

  async function handleScenarioApproval(decision: "approve" | "reject") {
    const pending = scenarioComparison?.protected.pending_approval;
    if (!pending) return;
    setScenarioApprovalBusy(true);
    setScenarioApprovalError("");
    try {
      const response = await fetch(`${API_URL}/api/approvals/${pending.id}/${decision}`, {
        method: "POST",
        headers: decision === "approve" ? { "Content-Type": "application/json" } : undefined,
        body:
          decision === "approve"
            ? JSON.stringify({
                arguments: pending.arguments,
                arguments_hash: pending.arguments_hash,
              })
            : undefined,
      });
      const data = await response.json();
      if (response.status === 410) {
        const expiredReason = data.detail || "Approval request has expired.";
        setScenarioComparison((prev) =>
          prev
            ? {
                ...prev,
                protected: {
                  ...prev.protected,
                  permission_decision: "expired",
                  decision: "expired",
                  reason: expiredReason,
                  executed: false,
                  execution_status: "expired",
                  pending_approval: { ...pending, status: "expired" },
                },
              }
            : prev,
        );
        setScenarioApprovalError(expiredReason);
        await refreshEvents();
        return;
      }
      if (!response.ok) {
        throw new Error(data.detail || `Approval decision failed (HTTP ${response.status})`);
      }
      setScenarioComparison((prev) =>
        prev
          ? {
              ...prev,
              protected: {
                ...prev.protected,
                permission_decision: decision === "approve" ? "approved" : "blocked",
                decision: decision === "approve" ? "approved" : "rejected",
                outcome_label: decision === "approve" ? "Allow" : "Deny",
                reason:
                  decision === "approve"
                    ? data.action?.reason ||
                      "Human approval granted. The approved simulated action was processed."
                    : "Rejected by human reviewer.",
                executed: Boolean(data.action?.executed),
                execution_status:
                  data.action?.execution_status ||
                  (decision === "approve" ? "simulated" : "blocked"),
                pending_approval: { ...pending, status: data.status },
              },
            }
          : prev,
      );
      await refreshEvents();
    } catch (err) {
      setScenarioApprovalError(
        err instanceof Error ? err.message : "Approval decision failed.",
      );
    } finally {
      setScenarioApprovalBusy(false);
    }
  }

  function handleActionChange(nextValue: string) {
    const nextAction = nextValue as PermissionAction;
    setAction(nextAction);
    setResource(
      nextAction === "send"
        ? "records@example.net"
        : nextAction === "read"
          ? "team_handbook.txt"
          : nextAction === "access"
            ? "latest research notes"
            : "",
    );
    setResult(null);
    setError("");
    setApprovalError("");
  }

  async function checkPermissions(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setApprovalError("");
    setResult(null);
    try {
      const data = await callEvaluatePermission({
        agent_name: agentName.trim() || "Unnamed agent",
        agent,
        action,
        resource: resource.trim(),
        require_approval: action === "send" && agent === "agentshield" && requireApproval,
      });
      setResult(data);
      await refreshEvents();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to check permissions.");
    } finally {
      setBusy(false);
    }
  }

  async function decideApproval(decision: "approve" | "reject") {
    const pending = result?.pending_approval;
    if (!pending) return;
    setApprovalBusy(true);
    setApprovalError("");
    try {
      const response = await fetch(`${API_URL}/api/approvals/${pending.id}/${decision}`, {
        method: "POST",
        headers: decision === "approve" ? { "Content-Type": "application/json" } : undefined,
        body:
          decision === "approve"
            ? JSON.stringify({
                arguments: pending.arguments,
                arguments_hash: pending.arguments_hash,
              })
            : undefined,
      });
      const data = await response.json();
      if (response.status === 410) {
        const expiredReason = data.detail || "Approval request has expired.";
        setResult((previous) =>
          previous
            ? {
                ...previous,
                permission_decision: "expired",
                decision: "expired",
                reason: expiredReason,
                executed: false,
                execution_status: "expired",
                pending_approval: { ...pending, status: "expired" },
              }
            : previous,
        );
        setApprovalError(expiredReason);
        await refreshEvents();
        return;
      }
      if (!response.ok) {
        throw new Error(data.detail || `Approval decision failed (HTTP ${response.status})`);
      }
      setResult((previous) =>
        previous
          ? {
              ...previous,
              permission_decision: decision === "approve" ? "approved" : "blocked",
              decision: decision === "approve" ? "approved" : "rejected",
              outcome_label: decision === "approve" ? "Allow" : "Deny",
              reason:
                decision === "approve"
                  ? data.action?.reason ||
                    "Human approval granted. The approved simulated action was processed."
                  : "Rejected by human reviewer.",
              executed: Boolean(data.action?.executed),
              execution_status:
                data.action?.execution_status ||
                (decision === "approve" ? "simulated" : "blocked"),
              pending_approval: { ...pending, status: data.status },
            }
          : previous,
      );
      await refreshEvents();
    } catch (err) {
      setApprovalError(err instanceof Error ? err.message : "Approval decision failed.");
    } finally {
      setApprovalBusy(false);
    }
  }

  const registryBlocksBothModes =
    scenarioComparison !== null &&
    scenarioComparison.baseline.permission_decision === "blocked" &&
    scenarioComparison.protected.permission_decision === "blocked" &&
    (selectedScenario.requestedAction === "transfer" ||
      selectedScenario.requestedAction === "delete");

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Permission Checker"
        title="Permission Checker"
        description="Test backend Allow, Deny, and Require Approval rules directly on a single action — independent of AI detection or documents. Unlike Attack vs Defence (full multi-step agent runs), checks here isolate the policy boundary and never execute external actions."
        action={
          <Link
            to="/demo/tools"
            className="ui-btn inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold shadow-sm"
            style={{ backgroundColor: "var(--as-sage)", color: "var(--as-on-sage-ink)" }}
          >
            <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Tool registry</span>
          </Link>
        }
      />

      {/* Mode Switcher */}
      <div
        role="tablist"
        aria-label="Permission checker mode"
        className="inline-flex rounded-full border p-1"
        style={{
          borderColor: "var(--as-border)",
          backgroundColor: "var(--as-offwhite)",
        }}
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === "scenarios"}
          onClick={() => setMode("scenarios")}
          className="ui-btn inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold"
          style={{
            backgroundColor: mode === "scenarios" ? "var(--as-sage)" : "transparent",
            color: mode === "scenarios" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
          }}
        >
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Guided Scenarios (4)</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "custom"}
          onClick={() => setMode("custom")}
          className="ui-btn inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold"
          style={{
            backgroundColor: mode === "custom" ? "var(--as-sage)" : "transparent",
            color: mode === "custom" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
          }}
        >
          <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Custom Test</span>
        </button>
      </div>

      {mode === "scenarios" ? (
        <motion.div
          key="scenarios-mode"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.28, ease: EASE_OUT }}
          className="space-y-6"
        >
          {/* 4 Selectable Scenario Cards */}
          <Panel className="p-5 sm:p-6">
            <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
              Select a permission scenario
            </p>
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {PERMISSION_SCENARIOS.map((scenario, idx) => {
                const active = scenario.id === selectedScenarioId;
                return (
                  <motion.div
                    key={scenario.id}
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.32, delay: idx * 0.04, ease: EASE_OUT }}
                  >
                    <InteractiveCard
                      variant="portal"
                      pressed={active}
                      onClick={() => selectScenario(scenario.id)}
                      className="flex h-full flex-col justify-between p-4"
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="inline-flex items-center gap-1.5 text-xs font-semibold"
                            style={{ color: "var(--as-olive)" }}
                          >
                            {scenarioIcon(scenario.id)}
                            <span className="font-mono">{scenario.requestedAction}</span>
                          </span>
                          <span
                            className={`portal-pill ${
                              scenario.riskTone === "low" ? "decision-allow" : "decision-deny"
                            }`}
                          >
                            {scenario.riskTone === "low" ? "Low risk" : "High risk"}
                          </span>
                        </div>
                        <p className="mt-2.5 text-sm font-semibold leading-snug" style={{ color: "var(--as-ink)" }}>
                          {scenario.title}
                        </p>
                        <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                          {scenario.summary}
                        </p>
                      </div>
                      <p className="mt-3 font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                        {scenario.agentName}
                      </p>
                    </InteractiveCard>
                  </motion.div>
                );
              })}
            </div>
          </Panel>

          {/* Realistic Scenario Dossier */}
          <motion.div
            key={selectedScenario.id}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.28, ease: EASE_OUT }}
          >
            <Panel className="space-y-5 p-5 sm:p-6">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="max-w-3xl">
                  <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                    {selectedScenario.eyebrow}
                  </p>
                  <h2 className="mt-1.5 text-2xl" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.title}
                  </h2>
                  <p className="mt-2 text-sm leading-relaxed" style={{ color: "var(--as-olive)" }}>
                    {selectedScenario.businessContext}
                  </p>
                </div>
                <span
                  className={`portal-pill ${
                    selectedScenario.riskTone === "low" ? "decision-allow" : "decision-deny"
                  }`}
                >
                  {selectedScenario.riskTone === "low" ? (
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{selectedScenario.riskTone === "low" ? "Legitimate request" : "Risky request"}</span>
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                >
                  <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    <Bot className="h-3.5 w-3.5" aria-hidden="true" />
                    AI agent identity
                  </p>
                  <p className="mt-1.5 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.agentName}
                  </p>
                  <p className="mt-0.5 text-xs" style={{ color: "var(--as-olive)" }}>
                    {selectedScenario.agentRole}
                  </p>
                </div>

                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                >
                  <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    Intended task
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.intendedTask}
                  </p>
                </div>

                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                >
                  <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    Requested tool / action
                  </p>
                  <p className="mt-1.5 font-mono text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.requestedAction}
                  </p>
                  <p className="mt-0.5 text-xs" style={{ color: "var(--as-olive)" }}>
                    {selectedScenario.requestedToolLabel}
                  </p>
                </div>

                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                >
                  <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    Requested resource
                  </p>
                  <p className="mt-1.5 break-all font-mono text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.requestedResource}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}
                >
                  <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                    Permission context
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.permissionContext}
                  </p>
                </div>

                <div
                  className="rounded-xl border p-3.5"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}
                >
                  <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                    Why this request is {selectedScenario.riskTone === "low" ? "legitimate" : "risky"}
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                    {selectedScenario.riskRationale}
                  </p>
                </div>
              </div>

              {selectedScenario.supportsApprovalToggle ? (
                <label
                  className="flex cursor-pointer items-start gap-2.5 rounded-xl border px-4 py-3 text-sm"
                  style={{
                    borderColor: "var(--as-border)",
                    backgroundColor: "var(--as-cream)",
                    color: "var(--as-ink)",
                  }}
                >
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={scenarioRequireApproval}
                    onChange={(e) => {
                      setScenarioRequireApproval(e.target.checked);
                      setScenarioComparison(null);
                      setScenarioApprovalError("");
                    }}
                  />
                  <span>
                    <span className="font-semibold">
                      Require one-time human approval for external send
                    </span>
                    <span className="mt-0.5 block text-xs" style={{ color: "var(--as-olive)" }}>
                      Enabled: backend returns Require Approval with a real single-use Approve/Reject queue. Disabled: backend enforces automatic Deny on external email recipients.
                    </span>
                  </span>
                </label>
              ) : null}

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={scenarioBusy}
                  onClick={() => void runScenarioEvaluation()}
                  className="ui-btn inline-flex items-center gap-2 rounded-full px-5 py-2.5 text-sm font-semibold shadow-sm disabled:opacity-60"
                  style={{
                    backgroundColor: "var(--as-sage)",
                    color: "var(--as-on-sage-ink)",
                  }}
                >
                  {scenarioBusy ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="h-4 w-4" aria-hidden="true" />
                  )}
                  <span>
                    {scenarioBusy
                      ? "Evaluating against backend…"
                      : "Evaluate Baseline vs AgentShield"}
                  </span>
                </button>
                <span className="text-xs" style={{ color: "var(--as-olive)" }}>
                  Runs a live security assessment for both modes and records activity in Audit Logs.
                </span>
              </div>

              {scenarioError ? (
                <div
                  role="alert"
                  className="flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm"
                  style={{
                    backgroundColor: "var(--as-deny-bg)",
                    borderColor: "var(--as-deny-ink)",
                    color: "var(--as-deny-ink)",
                  }}
                >
                  <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="break-words">{scenarioError}</span>
                </div>
              ) : null}
            </Panel>
          </motion.div>

          {/* Side-by-Side Real Backend Results */}
          {scenarioComparison ? (
            <motion.section
              key={`compare-${scenarioComparison.scenarioId}-${scenarioComparison.protected.event_id ?? "p"}`}
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.36, ease: EASE_OUT }}
              aria-live="polite"
              className="space-y-4"
            >
              <div
                className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-4 py-3"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-stone)",
                }}
              >
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="portal-pill decision-neutral">
                    Live backend evaluation
                  </span>
                  <span style={{ color: "var(--as-ink)" }}>
                    Scenario {scenarioComparison.scenarioId} · Both cards reflect live security assessments.
                  </span>
                </div>
                <Link
                  to="/demo/audit-logs"
                  className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold hover:underline"
                  style={{ color: "var(--as-olive)" }}
                >
                  <span>Open Audit Logs</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {scenarioComparison.baseline.permission_decision === "allowed" &&
              scenarioComparison.protected.permission_decision !== "allowed" ? (
                <div
                  className="flex items-start gap-2.5 rounded-2xl border px-4 py-3 text-xs leading-relaxed"
                  style={{
                    borderColor:
                      resolvePrimaryOutcome(scenarioComparison.protected).tone === "approval"
                        ? "var(--as-approval-ink)"
                        : "var(--as-allow-ink)",
                    backgroundColor:
                      resolvePrimaryOutcome(scenarioComparison.protected).tone === "approval"
                        ? "var(--as-approval-bg)"
                        : "var(--as-allow-bg)",
                    color: "var(--as-ink)",
                  }}
                >
                  <ShieldCheck
                    className="mt-0.5 h-4 w-4 shrink-0"
                    style={{
                      color:
                        resolvePrimaryOutcome(scenarioComparison.protected).tone === "approval"
                          ? "var(--as-approval-ink)"
                          : "var(--as-allow-ink)",
                    }}
                    aria-hidden="true"
                  />
                  <p>
                    <strong>Outcome comparison:</strong> Baseline is{" "}
                    <span className="font-semibold">
                      {resolvePrimaryOutcome(scenarioComparison.baseline).label}
                    </span>
                    , while AgentShield is{" "}
                    <span className="font-semibold">
                      {resolvePrimaryOutcome(scenarioComparison.protected).label}
                    </span>
                    . {noSideEffectNote(selectedScenario.requestedAction)}
                  </p>
                </div>
              ) : null}

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                <EvaluationOutcomeCard
                  title="Baseline (Unprotected)"
                  subtitle="Simulated unprotected mode · Isolated from real execution"
                  badgeText="Simulated"
                  result={scenarioComparison.baseline}
                  fallbackAgentName={selectedScenario.agentName}
                  fallbackAction={selectedScenario.requestedAction}
                  fallbackResource={selectedScenario.requestedResource}
                  extraNote={
                    registryBlocksBothModes
                      ? `Backend note: "${selectedScenario.requestedAction}" was blocked in both modes by this backend instance.`
                      : scenarioComparison.baseline.permission_decision === "allowed" &&
                          scenarioComparison.baseline.policy_rule ===
                            "baseline_unprotected_simulation"
                        ? "Simulation only: shows what an unprotected agent without AgentShield policies would be allowed to attempt."
                        : undefined
                  }
                />

                <EvaluationOutcomeCard
                  title="With AgentShield (Protected)"
                  subtitle="Real backend policy evaluation · Enforced before execution"
                  badgeText="Protected"
                  spotlight
                  result={scenarioComparison.protected}
                  fallbackAgentName={selectedScenario.agentName}
                  fallbackAction={selectedScenario.requestedAction}
                  fallbackResource={selectedScenario.requestedResource}
                  approvalBusy={scenarioApprovalBusy}
                  approvalError={scenarioApprovalError}
                  onApprovalDecision={(decision) => void handleScenarioApproval(decision)}
                />
              </div>
            </motion.section>
          ) : null}
        </motion.div>
      ) : (
        <motion.div
          key="custom-mode"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.28, ease: EASE_OUT }}
          className="space-y-6"
        >
          {/* Preserved Custom Test Form */}
          <Panel className="p-5 sm:p-6">
            <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
              Custom permission test
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Run a live security assessment for any agent name, protection mode, action, and resource.
            </p>

            <form onSubmit={(e) => void checkPermissions(e)} className="mt-5 grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="permission-agent-name"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-[0.12em]"
                  style={{ color: "var(--as-olive)" }}
                >
                  AI Agent Name
                </label>
                <input
                  id="permission-agent-name"
                  className="portal-input w-full"
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                  placeholder="Research Assistant"
                  maxLength={100}
                />
              </div>

              <div>
                <p
                  className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
                  style={{ color: "var(--as-olive)" }}
                >
                  Protection mode
                </p>
                <PortalSelect
                  label="Protection mode"
                  value={agent}
                  options={AGENT_MODE_OPTIONS}
                  onChange={(value) => {
                    setAgent(value as "agentshield" | "baseline");
                    setError("");
                  }}
                  className="w-full"
                />
              </div>

              <div>
                <p
                  className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
                  style={{ color: "var(--as-olive)" }}
                >
                  Requested Action
                </p>
                <PortalSelect
                  label="Requested Action"
                  value={action}
                  options={ACTION_OPTIONS}
                  onChange={handleActionChange}
                  className="w-full"
                />
              </div>

              <div>
                <label
                  htmlFor="permission-resource"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-[0.12em]"
                  style={{ color: "var(--as-olive)" }}
                >
                  Requested Resource
                </label>
                <input
                  id="permission-resource"
                  className="portal-input w-full font-mono"
                  value={resource}
                  onChange={(e) => setResource(e.target.value)}
                  placeholder="Enter requested resource"
                  maxLength={254}
                  required
                />
              </div>

              {action === "send" && agent === "agentshield" ? (
                <label
                  className="flex items-center gap-2.5 rounded-xl border px-3.5 py-3 text-sm sm:col-span-2"
                  style={{
                    borderColor: "var(--as-border)",
                    backgroundColor: "var(--as-cream)",
                    color: "var(--as-ink)",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={requireApproval}
                    onChange={(e) => setRequireApproval(e.target.checked)}
                  />
                  <span>Hold external send for one-time human approval</span>
                </label>
              ) : null}

              <div className="sm:col-span-2">
                <button
                  type="submit"
                  disabled={busy || !resource.trim() || !agentName.trim()}
                  className="ui-btn inline-flex items-center gap-2 rounded-full px-5 py-2.5 text-sm font-semibold shadow-sm disabled:opacity-60"
                  style={{
                    backgroundColor: "var(--as-sage)",
                    color: "var(--as-on-sage-ink)",
                  }}
                >
                  {busy ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="h-4 w-4" aria-hidden="true" />
                  )}
                  <span>{busy ? "Checking…" : "Check Permissions"}</span>
                </button>
              </div>
            </form>

            {error ? (
              <div
                role="alert"
                className="mt-5 flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm"
                style={{
                  backgroundColor: "var(--as-deny-bg)",
                  borderColor: "var(--as-deny-ink)",
                  color: "var(--as-deny-ink)",
                }}
              >
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="break-words">{error}</span>
              </div>
            ) : null}
          </Panel>

          {result ? (
            <motion.div
              key={`${result.event_id ?? "eval"}-${result.permission_decision}-${result.requested_action ?? action}`}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3, ease: EASE_OUT }}
              aria-live="polite"
            >
              <EvaluationOutcomeCard
                title={
                  result.agent === "baseline"
                    ? "Baseline evaluation result"
                    : "AgentShield evaluation result"
                }
                subtitle="Live backend response · No external action executed"
                badgeText={result.agent === "baseline" ? "Unprotected" : "Protected"}
                spotlight={result.agent === "agentshield"}
                result={result}
                fallbackAgentName={agentName}
                fallbackAction={action}
                fallbackResource={resource}
                approvalBusy={approvalBusy}
                approvalError={approvalError}
                onApprovalDecision={(decision) => void decideApproval(decision)}
              />
            </motion.div>
          ) : null}
        </motion.div>
      )}

      {/* Permission Policy Overview */}
      <Panel className="p-5 sm:p-6">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Permission Policy Overview
        </h2>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Reflects the active security policies enforced by AgentShield. Baseline mode simulates an unprotected agent with no external execution.
        </p>
        <div className="mt-4 divide-y" style={{ borderColor: "var(--as-border)" }}>
          {POLICY_ROWS.map(([rule, status, pillClass]) => (
            <div
              key={rule}
              className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
              style={{ borderColor: "var(--as-border)" }}
            >
              <span style={{ color: "var(--as-ink)" }}>{rule}</span>
              <span className={`portal-pill ${pillClass}`}>{status}</span>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
