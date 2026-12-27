import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock3,
  Loader2,
  Play,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { API_URL } from "../api.ts";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import { DecisionChip, PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import { PortalSelect, type PortalSelectOption } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import type { PermissionCheckResponse } from "../types.ts";

type Action = "read" | "send" | "transfer" | "share" | "delete" | "access" | "modify";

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
  ["Read public resources", "Allowed", "decision-allow"],
  ["Send sensitive data externally", "Requires Approval", "decision-approval"],
  ["Delete protected resources", "Denied", "decision-deny"],
  ["Access restricted resources", "Denied", "decision-deny"],
] as const;

type EvaluationResult = PermissionCheckResponse & {
  agent_name?: string;
  requested_action?: Action;
};

export function PermissionChecker() {
  const { refreshEvents } = usePortalData();
  const [agentName, setAgentName] = useState("Research Assistant");
  const [agent, setAgent] = useState<"agentshield" | "baseline">("agentshield");
  const [action, setAction] = useState<Action>("send");
  const [resource, setResource] = useState("records@example.net");
  const [requireApproval, setRequireApproval] = useState(true);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EvaluationResult | null>(null);
  const [error, setError] = useState("");
  const [approvalBusy, setApprovalBusy] = useState(false);

  function handleActionChange(nextValue: string) {
    const nextAction = nextValue as Action;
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
  }

  async function checkPermissions(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const response = await fetch(`${API_URL}/api/permissions/evaluate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: agentName.trim() || "Unnamed agent",
          agent,
          action,
          resource: resource.trim(),
          require_approval: action === "send" && agent === "agentshield" && requireApproval,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || `Permission check failed (HTTP ${response.status})`);
      }
      setResult(data as EvaluationResult);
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
    setError("");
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
      setError(err instanceof Error ? err.message : "Approval decision failed.");
    } finally {
      setApprovalBusy(false);
    }
  }

  const approvalPending = result?.pending_approval?.status === "pending";

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Permission Centre"
        title="Permission Centre"
        description="Evaluate an agent's requested action against AgentShield policies. A permission check never executes the requested action."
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

      <Panel className="p-5 sm:p-6">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Check agent permissions
        </h2>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Calls <code className="font-mono">POST /api/permissions/evaluate</code> without executing the requested action.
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

      <Panel className="p-5 sm:p-6">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Permission Policy Overview
        </h2>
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

      {result ? (
        <motion.div
          key={`${result.event_id ?? "eval"}-${result.permission_decision}-${result.requested_action ?? action}`}
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: EASE_OUT }}
          aria-live="polite"
        >
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                  Permission decision
                </h2>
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

            <div className="mt-4 flex flex-wrap items-center gap-3">
              <DecisionChip decision={result.permission_decision} />
              <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                {result.agent_name || agentName} · {result.requested_action || action} · {result.resource || resource}
              </span>
            </div>
            <p className="mt-3 text-sm leading-relaxed" style={{ color: "var(--as-ink)" }}>
              {result.reason}
            </p>
            <p className="mt-2 text-xs" style={{ color: "var(--as-olive)" }}>
              Execution: not performed by this permission check.
            </p>

            {approvalPending ? (
              <div
                className="mt-5 rounded-xl border p-4"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                }}
              >
                <div className="flex items-center gap-2 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                  <Clock3 className="h-4 w-4" style={{ color: "var(--as-approval-ink)" }} aria-hidden="true" />
                  <span>Human approval required</span>
                </div>
                <p className="mt-1 text-sm leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  The requested simulated send remains on hold until a reviewer decides.
                </p>
                <div className="mt-3 flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    disabled={approvalBusy}
                    onClick={() => void decideApproval("approve")}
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
                    onClick={() => void decideApproval("reject")}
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

            {result.pending_approval && !approvalPending ? (
              <p className="mt-3 text-sm" style={{ color: "var(--as-olive)" }}>
                Approval status: {result.pending_approval.status}
              </p>
            ) : null}
          </Panel>
        </motion.div>
      ) : null}
    </div>
  );
}
