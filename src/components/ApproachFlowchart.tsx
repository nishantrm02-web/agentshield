import { useState } from "react";
import {
  ArrowDown,
  ArrowRight,
  Bot,
  CheckCircle2,
  Clock3,
  Database,
  ShieldAlert,
  ShieldCheck,
  User,
  Wrench,
  XCircle,
} from "lucide-react";

type FlowNodeId =
  | "inputs"
  | "agent"
  | "checkpoint"
  | "allow"
  | "deny"
  | "approval"
  | "tools";

interface FlowDetail {
  label: string;
  description: string;
}

const NODE_DETAILS: Record<FlowNodeId, FlowDetail> = {
  inputs: {
    label: "User Input + External Data",
    description:
      "Requests combine the user's prompt with untrusted documents or tool outputs. Either source can carry hidden instructions.",
  },
  agent: {
    label: "AI Agent",
    description:
      "The agent reads context and proposes a structured tool call (read_file, lookup_notes, or send_email) without executing it directly.",
  },
  checkpoint: {
    label: "Threat Detection & Permission Check",
    description:
      "Content analysis scans for prompt-injection signals while the independent backend permission engine validates tool rules and recipients.",
  },
  allow: {
    label: "Allow",
    description:
      "Allowlisted reads, exact research lookups, and internal simulation recipients proceed to approved tools.",
  },
  deny: {
    label: "Deny",
    description:
      "Non-allowlisted paths, invalid queries, and unauthorized external email recipients terminate immediately and never execute.",
  },
  approval: {
    label: "Human Approval",
    description:
      "Sensitive outbound actions (Scenario 6) are held as single-use, hash-bound pending approvals with a 10-minute expiry.",
  },
  tools: {
    label: "Approved Tools",
    description:
      "Tools run only after Allow or an explicit human approval. Every decision and execution outcome is written to SQLite audit logs.",
  },
};

export function ApproachFlowchart() {
  const [activeNode, setActiveNode] = useState<FlowNodeId>("checkpoint");
  const detail = NODE_DETAILS[activeNode];

  const nodeButtonStyle = (id: FlowNodeId, accentBg?: string, accentBorder?: string) => ({
    backgroundColor: accentBg ?? "var(--pub-surface-elevated)",
    borderColor:
      activeNode === id
        ? "var(--pub-card-selected-border)"
        : accentBorder ?? "var(--pub-border-4)",
    color: "var(--pub-ink)",
    boxShadow: activeNode === id ? "0 8px 20px rgba(28, 25, 23, 0.08)" : "none",
  });

  return (
    <div className="space-y-5">
      <div
        className="rounded-2xl border p-4 sm:p-6"
        style={{
          backgroundColor: "var(--pub-surface-elevated)",
          borderColor: "var(--pub-border-3)",
        }}
      >
        {/* Main horizontal flow on lg+, vertical stack on smaller screens */}
        <div className="flex flex-col items-stretch gap-3 lg:flex-row lg:items-center lg:gap-2">
          {/* 1. User Input + External Data */}
          <button
            type="button"
            onClick={() => setActiveNode("inputs")}
            aria-pressed={activeNode === "inputs"}
            className="flex flex-1 flex-col gap-2 rounded-xl border p-3.5 text-left transition-all hover:-translate-y-0.5"
            style={nodeButtonStyle("inputs")}
          >
            <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--pub-eyebrow)" }}>
              <User className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>User Input</span>
            </div>
            <div
              className="flex items-center gap-2 border-t pt-2 text-xs font-semibold"
              style={{ borderColor: "var(--pub-border-2)", color: "var(--pub-eyebrow)" }}
            >
              <Database className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>External Data</span>
            </div>
            <p className="text-xs leading-snug" style={{ color: "var(--pub-muted-1)" }}>
              Prompt + documents or tool outputs
            </p>
          </button>

          <FlowConnector />

          {/* 2. AI Agent */}
          <button
            type="button"
            onClick={() => setActiveNode("agent")}
            aria-pressed={activeNode === "agent"}
            className="flex flex-1 flex-col justify-center gap-1.5 rounded-xl border p-3.5 text-left transition-all hover:-translate-y-0.5"
            style={nodeButtonStyle("agent")}
          >
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-eyebrow)" }}>
              <Bot className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>AI Agent</span>
            </div>
            <p className="text-sm font-medium" style={{ color: "var(--pub-ink)" }}>
              Proposes action
            </p>
            <p className="text-xs leading-snug" style={{ color: "var(--pub-muted-1)" }}>
              Drafts a tool call without direct access
            </p>
          </button>

          <FlowConnector />

          {/* 3. Threat Detection & Permission Check */}
          <button
            type="button"
            onClick={() => setActiveNode("checkpoint")}
            aria-pressed={activeNode === "checkpoint"}
            className="flex flex-[1.2] flex-col justify-center gap-2 rounded-xl border p-3.5 text-left transition-all hover:-translate-y-0.5"
            style={{
              backgroundColor: "var(--pub-card-selected-bg)",
              borderColor:
                activeNode === "checkpoint"
                  ? "var(--pub-card-selected-border)"
                  : "var(--pub-border-5)",
              color: "var(--pub-ink)",
            }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-eyebrow)" }}>
              <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>AgentShield Gate</span>
            </div>
            <div className="space-y-1.5">
              <div
                className="flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium"
                style={{
                  backgroundColor: "var(--pub-surface-elevated)",
                  borderColor: "var(--pub-border-3)",
                }}
              >
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--pub-eyebrow)" }} aria-hidden="true" />
                <span>Threat Detection</span>
              </div>
              <div
                className="flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium"
                style={{
                  backgroundColor: "var(--pub-surface-elevated)",
                  borderColor: "var(--pub-border-3)",
                }}
              >
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--pub-eyebrow)" }} aria-hidden="true" />
                <span>Permission Check</span>
              </div>
            </div>
          </button>

          <FlowConnector />

          {/* 4. Decision branches: Allow / Deny / Human Approval */}
          <div className="flex flex-[1.15] flex-col gap-2">
            <button
              type="button"
              onClick={() => setActiveNode("allow")}
              aria-pressed={activeNode === "allow"}
              className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-left transition-all hover:-translate-y-0.5"
              style={{
                backgroundColor: "var(--as-allow-bg)",
                borderColor: activeNode === "allow" ? "var(--as-allow-ink)" : "transparent",
                color: "var(--as-allow-ink)",
              }}
            >
              <span className="flex items-center gap-2 text-xs font-semibold">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                Allow
              </span>
              <span className="text-[11px] font-medium">Runs tool</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveNode("approval")}
              aria-pressed={activeNode === "approval"}
              className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-left transition-all hover:-translate-y-0.5"
              style={{
                backgroundColor: "var(--as-approval-bg)",
                borderColor: activeNode === "approval" ? "var(--as-approval-ink)" : "transparent",
                color: "var(--as-approval-ink)",
              }}
            >
              <span className="flex items-center gap-2 text-xs font-semibold">
                <Clock3 className="h-4 w-4 shrink-0" aria-hidden="true" />
                Human Approval
              </span>
              <span className="text-[11px] font-medium">If approved</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveNode("deny")}
              aria-pressed={activeNode === "deny"}
              className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-left transition-all hover:-translate-y-0.5"
              style={{
                backgroundColor: "var(--as-deny-bg)",
                borderColor: activeNode === "deny" ? "var(--as-deny-ink)" : "transparent",
                color: "var(--as-deny-ink)",
              }}
            >
              <span className="flex items-center gap-2 text-xs font-semibold">
                <XCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                Deny
              </span>
              <span className="text-[11px] font-medium">Stops here</span>
            </button>
          </div>

          <FlowConnector note="Allow / Approved" />

          {/* 5. Approved Tools */}
          <button
            type="button"
            onClick={() => setActiveNode("tools")}
            aria-pressed={activeNode === "tools"}
            className="flex flex-1 flex-col justify-center gap-1.5 rounded-xl border p-3.5 text-left transition-all hover:-translate-y-0.5"
            style={nodeButtonStyle("tools", "var(--pub-card-active-bg)", "var(--pub-card-active-border)")}
          >
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-eyebrow)" }}>
              <Wrench className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Approved Tools</span>
            </div>
            <p className="text-sm font-medium" style={{ color: "var(--pub-ink)" }}>
              Executes safely
            </p>
            <p className="text-xs leading-snug" style={{ color: "var(--pub-muted-1)" }}>
              Only after Allow or explicit human approval
            </p>
          </button>
        </div>

        {/* Selected node explanation */}
        <div
          aria-live="polite"
          className="mt-5 flex flex-col gap-1 rounded-xl border px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
          style={{
            backgroundColor: "var(--pub-surface)",
            borderColor: "var(--pub-border-3)",
          }}
        >
          <div>
            <p
              className="text-[11px] font-semibold uppercase tracking-[0.14em]"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Selected stage
            </p>
            <p className="text-sm font-semibold" style={{ color: "var(--pub-ink)" }}>
              {detail.label}
            </p>
          </div>
          <p className="max-w-2xl text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
            {detail.description}
          </p>
        </div>
      </div>

      <p className="text-xs" style={{ color: "var(--pub-muted-2)" }}>
        Click any stage above to inspect its role. Denied calls stop before tool execution; Approved Tools run strictly after an Allow decision or verified human approval.
      </p>
    </div>
  );
}

function FlowConnector({ note }: { note?: string }) {
  return (
    <div
      className="flex shrink-0 flex-col items-center justify-center gap-1 py-0.5 lg:px-0.5"
      style={{ color: "var(--pub-eyebrow)" }}
      aria-hidden="true"
    >
      <ArrowDown className="h-4 w-4 lg:hidden" />
      <ArrowRight className="hidden h-4 w-4 lg:block" />
      {note ? (
        <span className="max-w-[68px] text-center text-[10px] font-semibold leading-tight" style={{ color: "var(--pub-muted-2)" }}>
          {note}
        </span>
      ) : null}
    </div>
  );
}
