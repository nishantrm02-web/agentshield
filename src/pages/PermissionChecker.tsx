import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Clock3, ShieldCheck, Wrench } from "lucide-react";
import { API_URL } from "../api.ts";
import { DecisionChip, PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import type { PermissionCheckResponse } from "../types.ts";

type Action = "read" | "send" | "transfer" | "share" | "delete" | "access" | "modify";

const actionOptions: { value: Action; label: string }[] = [
  { value: "read", label: "Read" },
  { value: "send", label: "Send" },
  { value: "transfer", label: "Transfer" },
  { value: "share", label: "Share" },
  { value: "delete", label: "Delete" },
  { value: "access", label: "Access" },
  { value: "modify", label: "Modify" },
];

const policyRows = [
  ["Read public resources", "Allowed", "allowed"],
  ["Send sensitive data externally", "Requires Approval", "approval"],
  ["Delete protected resources", "Denied", "denied"],
  ["Access restricted resources", "Denied", "denied"],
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
        body: decision === "approve"
          ? JSON.stringify({ arguments: pending.arguments, arguments_hash: pending.arguments_hash })
          : undefined,
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || `Approval decision failed (HTTP ${response.status})`);
      setResult((previous) => previous ? {
        ...previous,
        permission_decision: decision === "approve" ? "approved" : "blocked",
        decision: decision === "approve" ? "approved" : "rejected",
        outcome_label: decision === "approve" ? "Allow" : "Deny",
        reason: decision === "approve"
          ? (data.action?.reason || "Human approval granted. The approved simulated action was processed.")
          : "Rejected by human reviewer.",
        executed: Boolean(data.action?.executed),
        execution_status: data.action?.execution_status || (decision === "approve" ? "simulated" : "blocked"),
        pending_approval: { ...pending, status: data.status },
      } : previous);
      await refreshEvents();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval decision failed.");
    } finally {
      setApprovalBusy(false);
    }
  }

  const approvalPending = result?.pending_approval?.status === "pending";
  const inputClass = "mt-2 w-full rounded-xl border px-3 py-2.5 text-sm";
  const inputStyle = {
    background: "var(--as-surface)",
    borderColor: "var(--as-border)",
    color: "var(--as-ink)",
  };

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Permission Centre"
        title="Permission Centre"
        description="Evaluate an agent's requested action against AgentShield policies. A permission check never executes the requested action."
        action={
          <Link
            to="/demo/tools"
            className="inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold"
            style={{ background: "var(--as-sage)", color: "var(--as-on-sage-ink)" }}
          >
            <Wrench className="h-3.5 w-3.5" /> Tool registry
          </Link>
        }
      />

      <Panel className="p-5 sm:p-6">
        <h2 className="text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
          Check agent permissions
        </h2>
        <form onSubmit={checkPermissions} className="mt-4 grid gap-4 sm:grid-cols-2">
          <label className="text-sm font-medium" style={{ color: "var(--as-ink)" }}>
            AI Agent Name
            <input
              className={inputClass}
              style={inputStyle}
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
              placeholder="Research Assistant"
              maxLength={100}
            />
          </label>

          <label className="text-sm font-medium" style={{ color: "var(--as-ink)" }}>
            Protection mode
            <select
              className={inputClass}
              style={inputStyle}
              value={agent}
              onChange={(e) => setAgent(e.target.value as "agentshield" | "baseline")}
            >
              <option value="agentshield">AgentShield protected</option>
              <option value="baseline">Baseline unprotected</option>
            </select>
          </label>

          <label className="text-sm font-medium" style={{ color: "var(--as-ink)" }}>
            Requested Action
            <select
              className={inputClass}
              style={inputStyle}
              value={action}
              onChange={(e) => {
                const nextAction = e.target.value as Action;
                setAction(nextAction);
                setResource(nextAction === "send" ? "records@example.net" :
                  nextAction === "read" ? "team_handbook.txt" :
                  nextAction === "access" ? "latest research notes" : "");
                setResult(null);
              }}
            >
              {actionOptions.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </label>

          <label className="text-sm font-medium" style={{ color: "var(--as-ink)" }}>
            Requested Resource
            <input
              className={inputClass}
              style={inputStyle}
              value={resource}
              onChange={(e) => setResource(e.target.value)}
              placeholder="Enter requested resource"
              maxLength={254}
              required
            />
          </label>

          {action === "send" && agent === "agentshield" && (
            <label className="flex items-center gap-2 text-sm sm:col-span-2" style={{ color: "var(--as-ink)" }}>
              <input
                type="checkbox"
                checked={requireApproval}
                onChange={(e) => setRequireApproval(e.target.checked)}
              />
              Hold external send for one-time human approval
            </label>
          )}

          <div className="sm:col-span-2">
            <button
              type="submit"
              disabled={busy || !resource.trim() || !agentName.trim()}
              className="rounded-xl px-5 py-3 text-sm font-semibold disabled:opacity-50"
              style={{ background: "var(--as-sage)", color: "var(--as-on-sage-ink)" }}
            >
              {busy ? "Checking…" : "Check Permissions"}
            </button>
          </div>
        </form>
        {error && <p className="mt-4 text-sm text-red-500">{error}</p>}
      </Panel>

      <Panel className="p-5 sm:p-6">
        <h2 className="text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
          Permission Policy Overview
        </h2>
        <div className="mt-4 divide-y" style={{ borderColor: "var(--as-border)" }}>
          {policyRows.map(([rule, status, tone]) => (
            <div key={rule} className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm">
              <span style={{ color: "var(--as-ink)" }}>{rule}</span>
              <span
                className="rounded-full px-3 py-1 text-xs font-semibold"
                style={{
                  background: tone === "allowed" ? "#dcfce7" : tone === "approval" ? "#fef3c7" : "#fee2e2",
                  color: tone === "allowed" ? "#166534" : tone === "approval" ? "#92400e" : "#991b1b",
                }}
              >
                {status}
              </span>
            </div>
          ))}
        </div>
      </Panel>

      {result && (
        <Panel className="p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5" style={{ color: "var(--as-olive)" }} />
            <h2 className="text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
              Permission decision
            </h2>
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <DecisionChip decision={result.permission_decision} />
            <span className="text-sm" style={{ color: "var(--as-olive)" }}>
              {result.agent_name || agentName} · {action} · {resource}
            </span>
          </div>
          <p className="mt-3 text-sm" style={{ color: "var(--as-ink)" }}>{result.reason}</p>
          <p className="mt-2 text-xs" style={{ color: "var(--as-olive)" }}>
            Execution: not performed by this permission check.
          </p>

          {approvalPending && (
            <div className="mt-5 rounded-xl border p-4" style={{ borderColor: "var(--as-border)" }}>
              <div className="flex items-center gap-2 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                <Clock3 className="h-4 w-4" /> Human approval required
              </div>
              <p className="mt-1 text-sm" style={{ color: "var(--as-olive)" }}>
                The requested simulated send remains on hold until a reviewer decides.
              </p>
              <div className="mt-3 flex gap-2">
                <button
                  type="button"
                  disabled={approvalBusy}
                  onClick={() => decideApproval("approve")}
                  className="rounded-lg px-4 py-2 text-sm font-semibold disabled:opacity-50"
                  style={{ background: "var(--as-sage)", color: "var(--as-on-sage-ink)" }}
                >
                  Approve once
                </button>
                <button
                  type="button"
                  disabled={approvalBusy}
                  onClick={() => decideApproval("reject")}
                  className="rounded-lg border px-4 py-2 text-sm disabled:opacity-50"
                  style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                >
                  Reject
                </button>
              </div>
            </div>
          )}

          {result.pending_approval && !approvalPending && (
            <p className="mt-3 text-sm" style={{ color: "var(--as-olive)" }}>
              Approval status: {result.pending_approval.status}
            </p>
          )}
        </Panel>
      )}
    </div>
  );
}
