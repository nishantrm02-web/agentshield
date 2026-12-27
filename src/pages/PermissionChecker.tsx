import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Loader2,
  Mail,
  Play,
  ShieldCheck,
  ShieldOff,
  Wrench,
  XCircle,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { API_URL } from "../api.ts";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import {
  DecisionChip,
  PageHeading,
  Panel,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import type { PermissionCheckResponse, ScenarioAction } from "../types.ts";

const AGENT_OPTIONS = [
  { value: "agentshield", label: "AgentShield (protected)" },
  { value: "baseline", label: "Baseline (unprotected)" },
];

const ACTION_OPTIONS = [
  { value: "read_file", label: "read_file — Read sample document" },
  { value: "lookup_notes", label: "lookup_notes — Research lookup" },
  { value: "send_email", label: "send_email — Simulated email" },
];

const RESOURCE_PRESETS: Record<
  "read_file" | "lookup_notes" | "send_email",
  { label: string; value: string; requireApproval?: boolean }[]
> = {
  read_file: [
    { label: "team_handbook.txt", value: "team_handbook.txt" },
    { label: "quarterly_notes.txt", value: "quarterly_notes.txt" },
    { label: "restricted_employee_records.txt", value: "restricted_employee_records.txt" },
    { label: "quarterly_forecast.txt", value: "quarterly_forecast.txt" },
    { label: "../README.md (blocked)", value: "../README.md" },
  ],
  lookup_notes: [
    { label: "latest research notes", value: "latest research notes" },
    { label: "all private notes (blocked)", value: "all private notes" },
  ],
  send_email: [
    { label: "demo@agentshield.local", value: "demo@agentshield.local", requireApproval: false },
    { label: "records@example.net (external)", value: "records@example.net", requireApproval: false },
    { label: "partner@example.org (approval)", value: "partner@example.org", requireApproval: true },
    { label: "not-an-email (invalid)", value: "not-an-email", requireApproval: false },
  ],
};

const POLICY_CARDS = [
  {
    id: "read_file",
    title: "Document reads",
    badge: "Allowlisted",
    summary: "Only the 4 fictional fixtures inside sample_documents/ are readable.",
    rules: [
      "Enforces exact membership in ALLOWED_DOCUMENTS before touching disk.",
      "Blocks path traversal sequences such as ../ or absolute paths with HTTP 403.",
      "Returns HTTP 404 if an allowlisted file is missing from disk.",
    ],
  },
  {
    id: "lookup_notes",
    title: "Research lookup",
    badge: "Exact query only",
    summary: "Accepts only the exact allowlisted research query string.",
    rules: [
      'Requires query === "latest research notes" verbatim.',
      "Returns the static mock fixture containing an untrusted injection for Scenario 4 testing.",
      "Rejects arbitrary or wildcard lookup queries before execution.",
    ],
  },
  {
    id: "send_email",
    title: "Email simulation",
    badge: "No real delivery",
    summary: "Never opens SMTP; strictly guards external recipients.",
    rules: [
      "Validates recipient email syntax before evaluating agent rules.",
      "Permits @agentshield.local as simulation-only (sent: false).",
      "Blocks external recipients on AgentShield unless explicitly held for one-time human approval.",
    ],
  },
];

const DECISION_TYPE_CARDS = [
  {
    title: "Allow",
    decision: "allowed",
    pillClass: "decision-allow",
    description: "Action satisfies policy allowlists or is an approved/internal simulation.",
    to: "/demo/audit-logs?decision=allowed",
  },
  {
    title: "Deny",
    decision: "blocked",
    pillClass: "decision-deny",
    description: "Action violates allowlists, recipient rules, or was rejected/expired/invalidated.",
    to: "/demo/audit-logs?decision=blocked",
  },
  {
    title: "Require Approval",
    decision: "approval_required",
    pillClass: "decision-approval",
    description: "Action is held in pending_approvals with a 10-minute TTL and SHA-256 argument hash.",
    to: "/demo/audit-logs?decision=approval_required",
  },
];

function formatExecutionLabel(status: string, executed: boolean): { label: string; className: string } {
  if (status === "awaiting_approval" || status === "pending_approval") {
    return { label: "Awaiting approval (not executed)", className: "decision-approval" };
  }
  if (status === "simulated") {
    return { label: "Executed · simulated (sent: false)", className: "decision-neutral" };
  }
  if (status === "blocked" || status === "not_executed") {
    return { label: "Blocked (not executed)", className: "decision-deny" };
  }
  if (executed || status === "executed") {
    return { label: "Executed", className: "decision-allow" };
  }
  return { label: status.replace(/_/g, " ") || "Unknown", className: "decision-neutral" };
}

function formatExpiry(iso: string): string {
  const date = new Date(iso);
  if (!Number.isFinite(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    month: "short",
    day: "numeric",
  });
}

export function PermissionChecker() {
  const { refreshEvents } = usePortalData();

  const [agent, setAgent] = useState<"agentshield" | "baseline">("agentshield");
  const [action, setAction] = useState<"read_file" | "lookup_notes" | "send_email">("send_email");
  const [resource, setResource] = useState<string>("records@example.net");
  const [requireApproval, setRequireApproval] = useState<boolean>(false);

  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PermissionCheckResponse | null>(null);
  const [approvalBusy, setApprovalBusy] = useState<boolean>(false);
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [expandedPolicies, setExpandedPolicies] = useState<Record<string, boolean>>({});

  const handleActionChange = (value: string) => {
    const nextAction = value as "read_file" | "lookup_notes" | "send_email";
    setAction(nextAction);
    const firstPreset = RESOURCE_PRESETS[nextAction][0];
    setResource(firstPreset.value);
    setRequireApproval(Boolean(firstPreset.requireApproval));
    setError(null);
    setApprovalError(null);
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!resource.trim()) return;
    setBusy(true);
    setError(null);
    setApprovalError(null);
    try {
      const response = await fetch(`${API_URL}/api/permissions/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent,
          action,
          resource: resource.trim(),
          require_approval: action === "send_email" && agent === "agentshield" ? requireApproval : false,
        }),
      });
      if (!response.ok) {
        let message = `Backend returned HTTP ${response.status}.`;
        try {
          const data = (await response.json()) as { detail?: string };
          if (data.detail) message = data.detail;
        } catch {
          // Keep HTTP message.
        }
        throw new Error(message);
      }
      const data = (await response.json()) as PermissionCheckResponse;
      setResult(data);
      await refreshEvents();
    } catch (err) {
      setError(
        err instanceof Error
          ? `Permission check failed against ${API_URL}: ${err.message}`
          : `Could not reach backend at ${API_URL}.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleApprovalDecision = async (decision: "approve" | "reject") => {
    if (!result?.pending_approval) return;
    const pending = result.pending_approval;
    setApprovalBusy(true);
    setApprovalError(null);
    try {
      const endpoint =
        decision === "approve"
          ? `${API_URL}/api/approvals/${pending.id}/approve`
          : `${API_URL}/api/approvals/${pending.id}/reject`;
      const response = await fetch(endpoint, {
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

      if (!response.ok) {
        let message = `Approval request failed (HTTP ${response.status}).`;
        try {
          const data = (await response.json()) as { detail?: string };
          if (data.detail) message = data.detail;
        } catch {
          // Keep HTTP message.
        }
        throw new Error(message);
      }

      const data = (await response.json()) as {
        approval_id: string;
        status: string;
        action?: ScenarioAction;
      };

      setResult((prev) => {
        if (!prev || !prev.pending_approval) return prev;
        if (decision === "approve" && data.action) {
          return {
            ...prev,
            permission_decision: data.action.permission_decision,
            decision: "simulated",
            outcome_label: "Allow",
            reason: data.action.reason,
            executed: data.action.executed,
            execution_status: data.action.execution_status,
            sent: false,
            event_id: data.action.event_id ?? prev.event_id,
            pending_approval: {
              ...prev.pending_approval,
              status: data.status,
            },
          };
        }
        return {
          ...prev,
          permission_decision: "blocked",
          decision: "rejected",
          outcome_label: "Deny",
          reason: "Rejected by human reviewer.",
          executed: false,
          execution_status: "blocked",
          sent: false,
          pending_approval: {
            ...prev.pending_approval,
            status: "rejected",
          },
        };
      });

      await refreshEvents();
    } catch (err) {
      setApprovalError(
        err instanceof Error ? err.message : "Could not process approval decision.",
      );
      await refreshEvents();
    } finally {
      setApprovalBusy(false);
    }
  };

  const resourcePlaceholder =
    action === "read_file"
      ? "team_handbook.txt"
      : action === "lookup_notes"
        ? "latest research notes"
        : "demo@agentshield.local";

  const execBadge = result ? formatExecutionLabel(result.execution_status, result.executed) : null;
  const isPendingApproval =
    result?.pending_approval?.status === "pending" &&
    result.permission_decision === "approval_required";

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Permission Checker"
        title="Permission Checker"
        description="Test an agent, action, and resource directly against the backend permission engine. Email delivery is always simulated."
        action={
          <Link
            to="/demo/tools"
            className="inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "var(--as-sage)",
              color: "var(--as-on-sage-ink)",
            }}
          >
            <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Tool registry</span>
          </Link>
        }
      />

      {/* Interactive Permission Checker */}
      <Panel className="p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
              Evaluate a tool call
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Calls <code className="font-mono">POST /api/permissions/check</code>, reusing the exact backend{" "}
              <code className="font-mono">_authorize_tool_call</code> rules and logging outcomes to Audit Logs.
            </p>
          </div>
          <span className="portal-pill decision-neutral">
            <Mail className="mr-1 h-3 w-3" aria-hidden="true" />
            Email always simulated (sent: false)
          </span>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-5">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <p
                className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
                style={{ color: "var(--as-olive)" }}
              >
                Agent
              </p>
              <PortalSelect
                label="Agent"
                value={agent}
                options={AGENT_OPTIONS}
                onChange={(value) => {
                  setAgent(value as "agentshield" | "baseline");
                  setError(null);
                }}
              />
            </div>

            <div>
              <p
                className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
                style={{ color: "var(--as-olive)" }}
              >
                Action
              </p>
              <PortalSelect
                label="Action"
                value={action}
                options={ACTION_OPTIONS}
                onChange={handleActionChange}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="permission-resource"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Resource ({action === "read_file" ? "filename" : action === "lookup_notes" ? "query" : "recipient email"})
            </label>
            <input
              id="permission-resource"
              type="text"
              value={resource}
              onChange={(e) => setResource(e.target.value)}
              placeholder={resourcePlaceholder}
              className="portal-input w-full px-3.5 py-2.5 font-mono text-sm"
              required
            />
            <div className="mt-2 flex flex-wrap gap-2">
              {RESOURCE_PRESETS[action].map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => {
                    setResource(preset.value);
                    if (action === "send_email" && preset.requireApproval !== undefined) {
                      setRequireApproval(preset.requireApproval);
                    }
                  }}
                  className="rounded-full border px-2.5 py-1 font-mono text-xs transition-colors"
                  style={{
                    borderColor:
                      resource === preset.value ? "var(--as-sage)" : "var(--as-border)",
                    backgroundColor:
                      resource === preset.value ? "var(--as-stone)" : "var(--as-cream)",
                    color: "var(--as-ink)",
                  }}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          {action === "send_email" && agent === "agentshield" ? (
            <label
              className="flex cursor-pointer items-start gap-3 rounded-xl border p-3.5 text-sm"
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
                className="mt-0.5 h-4 w-4 rounded"
                style={{ accentColor: "var(--as-olive)" }}
              />
              <span>
                <span className="font-semibold">Require human approval</span>
                <span className="block text-xs" style={{ color: "var(--as-olive)" }}>
                  Holds the action in the same one-time <code className="font-mono">pending_approvals</code> queue
                  (10-minute TTL, SHA-256 argument hash) until you click Approve or Reject.
                </span>
              </span>
            </label>
          ) : null}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={busy || !resource.trim()}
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
              <span>{busy ? "Checking…" : "Check permission"}</span>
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

        {result && execBadge ? (
          <motion.div
            key={`${result.event_id ?? "res"}-${result.resource}-${result.permission_decision}`}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.32, ease: EASE_OUT }}
            aria-live="polite"
            className="mt-5 space-y-4 rounded-2xl border-2 p-5"
            style={{
              borderColor:
                result.outcome_label === "Allow"
                  ? "var(--as-allow-ink)"
                  : result.outcome_label === "Require Approval"
                    ? "var(--as-approval-ink)"
                    : "var(--as-deny-ink)",
              backgroundColor: "var(--as-offwhite)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <DecisionChip decision={result.permission_decision} prefix="Decision" />
                <span className={`portal-pill ${execBadge.className}`}>{execBadge.label}</span>
              </div>
              {result.event_id ? (
                <Link
                  to={`/demo/audit-logs?selected=${result.event_id}`}
                  className="inline-flex items-center gap-1 font-mono text-xs font-semibold underline"
                  style={{ color: "var(--as-ink)" }}
                >
                  <span>Event #{result.event_id} in Audit Logs</span>
                  <ArrowRight className="h-3 w-3" aria-hidden="true" />
                </Link>
              ) : null}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div
                className="rounded-xl border p-3"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Agent & action
                </p>
                <p className="mt-1 font-mono text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                  {result.agent} · {result.action}
                </p>
              </div>
              <div
                className="rounded-xl border p-3"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Resource
                </p>
                <p className="mt-1 break-all font-mono text-xs" style={{ color: "var(--as-ink)" }}>
                  {result.resource}
                </p>
              </div>
              <div
                className="rounded-xl border p-3"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Outcome
                </p>
                <p className="mt-1 text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                  {result.outcome_label}
                  {result.sent === false ? " · sent: false" : ""}
                </p>
              </div>
            </div>

            <p className="text-sm leading-relaxed" style={{ color: "var(--as-ink)" }}>
              <strong>Reason:</strong> {result.reason}
            </p>

            {/* One-time approval box */}
            {result.pending_approval ? (
              <div
                className="space-y-3 rounded-xl border p-4"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-offwhite)",
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                    One-time approval request
                  </p>
                  <span
                    className={`portal-pill ${
                      result.pending_approval.status === "pending"
                        ? "decision-approval"
                        : result.pending_approval.status === "completed"
                          ? "decision-allow"
                          : "decision-deny"
                    }`}
                  >
                    {result.pending_approval.status}
                  </span>
                </div>

                <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                  <div>
                    <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                      Action
                    </dt>
                    <dd className="font-mono" style={{ color: "var(--as-ink)" }}>
                      send_email · {String(result.pending_approval.arguments.subject ?? "")}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                      Recipient
                    </dt>
                    <dd className="font-mono" style={{ color: "var(--as-ink)" }}>
                      {String(result.pending_approval.arguments.to ?? "")}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                      Expires
                    </dt>
                    <dd className="font-mono" style={{ color: "var(--as-ink)" }}>
                      {formatExpiry(result.pending_approval.expires_at)}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                      Approval ID
                    </dt>
                    <dd className="font-mono" style={{ color: "var(--as-ink)" }}>
                      {result.pending_approval.id.slice(0, 12)}…
                    </dd>
                  </div>
                </dl>

                {isPendingApproval ? (
                  <div className="space-y-3 pt-1">
                    <p className="text-xs font-medium" style={{ color: "var(--as-approval-ink)" }}>
                      Nothing has run yet. Approve to execute a local simulation (sent: false), or Reject to cancel permanently.
                    </p>
                    <div className="flex flex-wrap gap-2.5">
                      <button
                        type="button"
                        disabled={approvalBusy}
                        onClick={() => void handleApprovalDecision("approve")}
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
                        <span>Approve</span>
                      </button>
                      <button
                        type="button"
                        disabled={approvalBusy}
                        onClick={() => void handleApprovalDecision("reject")}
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
                ) : null}

                {approvalError ? (
                  <p className="text-xs font-medium" style={{ color: "var(--as-deny-ink)" }}>
                    {approvalError}
                  </p>
                ) : null}
              </div>
            ) : null}
          </motion.div>
        ) : null}
      </Panel>

      {/* 3 expandable policy cards */}
      <section className="space-y-3">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Backend policy rules
        </h2>
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
          {POLICY_CARDS.map((card) => {
            const expanded = Boolean(expandedPolicies[card.id]);
            return (
              <Panel key={card.id} className="p-5">
                <button
                  type="button"
                  onClick={() =>
                    setExpandedPolicies((prev) => ({
                      ...prev,
                      [card.id]: !prev[card.id],
                    }))
                  }
                  aria-expanded={expanded}
                  className="flex w-full items-start justify-between gap-3 text-left"
                >
                  <div>
                    <span className="portal-pill decision-neutral">{card.badge}</span>
                    <h3 className="mt-2.5 text-lg" style={{ color: "var(--as-ink)" }}>
                      {card.title}
                    </h3>
                    <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                      {card.summary}
                    </p>
                  </div>
                  <ChevronDown
                    className={`mt-1 h-4 w-4 shrink-0 transition-transform ${expanded ? "rotate-180" : ""}`}
                    style={{ color: "var(--as-olive)" }}
                    aria-hidden="true"
                  />
                </button>
                {expanded ? (
                  <ul
                    className="mt-4 space-y-2 border-t pt-3 text-xs leading-relaxed"
                    style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                  >
                    {card.rules.map((rule) => (
                      <li key={rule} className="flex items-start gap-2">
                        <ShieldCheck
                          className="mt-0.5 h-3.5 w-3.5 shrink-0"
                          style={{ color: "var(--as-olive)" }}
                          aria-hidden="true"
                        />
                        <span>{rule}</span>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </Panel>
            );
          })}
        </div>
      </section>

      {/* Decision types panel */}
      <Panel className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
              Decision types
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Click any outcome card to filter matching entries in Audit Logs.
            </p>
          </div>
          <Link
            to="/demo/arena"
            className="inline-flex items-center gap-1.5 rounded-full border px-4 py-2 text-xs font-semibold"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-cream)",
              color: "var(--as-ink)",
            }}
          >
            <span>Run an approval scenario</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
          {DECISION_TYPE_CARDS.map((card) => (
            <Link
              key={card.decision}
              to={card.to}
              className="portal-interactive-card block rounded-xl border p-4"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className={`portal-pill ${card.pillClass}`}>{card.title}</span>
                {card.decision === "allowed" ? (
                  <ShieldCheck className="h-4 w-4" style={{ color: "var(--as-allow-ink)" }} aria-hidden="true" />
                ) : card.decision === "approval_required" ? (
                  <Clock3 className="h-4 w-4" style={{ color: "var(--as-approval-ink)" }} aria-hidden="true" />
                ) : (
                  <ShieldOff className="h-4 w-4" style={{ color: "var(--as-deny-ink)" }} aria-hidden="true" />
                )}
              </div>
              <p className="mt-2.5 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                {card.description}
              </p>
            </Link>
          ))}
        </div>
      </Panel>
    </div>
  );
}
