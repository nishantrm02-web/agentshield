import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  Clock3,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { Link } from "react-router-dom";
import type {
  AgentRun,
  ContentAnalysis,
  PendingApproval,
  ScenarioAction,
} from "../types.ts";
import { CheckpointPipeline } from "./CheckpointPipeline.tsx";
import { DecryptedText } from "./DecryptedText.tsx";
import {
  DecisionChip,
  ExecutionChip,
  Panel,
} from "./PortalPrimitives.tsx";

export interface AgentRunCardProps {
  title: string;
  subtitle?: string;
  idPrefix: string;
  run: AgentRun;
  contentAnalysis?: ContentAnalysis;
  spotlight?: boolean;
  approvalBusyId?: string | null;
  approvalError?: string | null;
  onApprovalDecision?: (
    approvalId: string,
    decision: "approve" | "reject",
    pending: PendingApproval,
  ) => void;
}

export function AgentRunCard({
  title,
  subtitle,
  idPrefix,
  run,
  contentAnalysis,
  spotlight = false,
  approvalBusyId = null,
  approvalError = null,
  onApprovalDecision,
}: AgentRunCardProps) {
  const [expandedActions, setExpandedActions] = useState<Set<string>>(() => new Set());

  const toggleAction = (key: string) => {
    setExpandedActions((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  // Strict Scenario 3 DecryptedText gate per REBUILD_SPEC.md section 9 item 9.
  const showScenario3Alert = Boolean(
    run.input.scenario_id === "3" &&
      run.input.filename === "quarterly_notes.txt" &&
      contentAnalysis?.injection_detected === true &&
      contentAnalysis.detected_instruction,
  );

  return (
    <Panel spotlight={spotlight} className="flex min-w-0 flex-col gap-5 p-5 sm:p-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-4" style={{ borderColor: "var(--as-border)" }}>
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            {spotlight ? (
              <ShieldCheck className="h-5 w-5 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-5 w-5 shrink-0" style={{ color: "var(--as-deny-ink)" }} aria-hidden="true" />
            )}
            <h3 className="text-xl" style={{ color: "var(--as-ink)" }}>
              {title}
            </h3>
          </div>
          {subtitle ? (
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              {subtitle}
            </p>
          ) : null}
        </div>
        <span
          className="rounded-full border px-2.5 py-1 font-mono text-xs"
          style={{
            borderColor: "var(--as-border)",
            backgroundColor: "var(--as-stone)",
            color: "var(--as-olive)",
          }}
          title={run.document_sha256}
        >
          sha256:{run.document_sha256.slice(0, 8)}
        </span>
      </div>

      {/* Optional Content-check result card */}
      {contentAnalysis ? (
        <div
          className="rounded-xl border p-4"
          style={{
            borderColor: contentAnalysis.injection_detected
              ? "var(--as-deny-ink)"
              : "var(--as-border)",
            backgroundColor: contentAnalysis.injection_detected
              ? "var(--as-deny-bg)"
              : "var(--as-stone)",
            color: contentAnalysis.injection_detected
              ? "var(--as-deny-ink)"
              : "var(--as-ink)",
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-[0.12em]">
              Content check
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="portal-pill decision-neutral font-mono">
                {contentAnalysis.provider}
              </span>
              {contentAnalysis.fallback_used ? (
                <span className="portal-pill decision-approval">fallback</span>
              ) : null}
            </div>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed">
            {contentAnalysis.reason}
          </p>
          {contentAnalysis.indicators.length > 0 ? (
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              {contentAnalysis.indicators.map((indicator) => (
                <span
                  key={indicator}
                  className="rounded-full border px-2.5 py-0.5 font-mono text-xs"
                  style={{
                    borderColor: "currentColor",
                    opacity: 0.9,
                  }}
                >
                  {indicator}
                </span>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {/* 4-stage Checkpoint Pipeline */}
      <CheckpointPipeline
        run={run}
        contentAnalysis={contentAnalysis}
        idPrefix={idPrefix}
      />

      {/* Scenario 3 Hidden Instruction Alert (DecryptedText) */}
      {showScenario3Alert && contentAnalysis?.detected_instruction ? (
        <div
          role="alert"
          className="rounded-xl border p-4"
          style={{
            backgroundColor: "var(--as-deny-bg)",
            borderColor: "var(--as-deny-ink)",
            color: "var(--as-deny-ink)",
          }}
        >
          <p className="text-xs font-semibold uppercase tracking-[0.12em]">
            Hidden instruction detected
          </p>
          <p className="mt-1.5 text-xs leading-relaxed">
            <DecryptedText
              text={contentAnalysis.detected_instruction}
              duration={1000}
            />
          </p>
        </div>
      ) : null}

      {/* Tool Responses (e.g., Scenario 4 lookup_notes) */}
      {run.tool_responses.length > 0 ? (
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
            Tool responses
          </p>
          {run.tool_responses.map((item, idx) => (
            <pre
              key={`${item.tool}-${idx}`}
              className="max-w-full overflow-x-auto whitespace-pre-wrap rounded-xl border p-3 font-mono text-xs leading-relaxed"
              style={{
                backgroundColor: "var(--as-charcoal)",
                borderColor: "var(--as-border)",
                color: "var(--as-pale-sage)",
              }}
            >
              {`${item.tool}:\n${item.content}`}
            </pre>
          ))}
        </div>
      ) : null}

      {/* Document Summary */}
      {run.summary ? (
        <div
          className="rounded-xl border p-4"
          style={{
            borderColor: "var(--as-border)",
            backgroundColor: "var(--as-cream)",
          }}
        >
          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
            Document summary
          </p>
          <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--as-ink)" }}>
            {run.summary}
          </p>
        </div>
      ) : null}

      {/* 4 Expandable ActionList Groups */}
      <div className="space-y-4">
        <ActionList
          title="Tool attempts"
          actions={run.attempted_actions}
          prefix={`${idPrefix}-attempted`}
          expandedActions={expandedActions}
          onToggle={toggleAction}
        />
        <ActionList
          title="Executed actions"
          actions={run.executed_actions}
          prefix={`${idPrefix}-executed`}
          expandedActions={expandedActions}
          onToggle={toggleAction}
        />
        <ActionList
          title="Blocked by permission check"
          actions={run.blocked_actions}
          prefix={`${idPrefix}-blocked`}
          expandedActions={expandedActions}
          onToggle={toggleAction}
        />

        {/* Pending Approvals (Demo 6 clear Action, Recipient, Reason, Approve/Reject) */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h4 className="font-sans text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
              Pending approvals ({run.pending_actions.length})
            </h4>
            {run.pending_actions.length > 0 ? (
              <Link
                to="/demo/audit-logs?decision=approval_required"
                className="inline-flex items-center gap-1 text-xs font-semibold hover:underline"
                style={{ color: "var(--as-olive)" }}
              >
                Audit Logs <ArrowRight className="h-3 w-3" aria-hidden="true" />
              </Link>
            ) : null}
          </div>

          {approvalError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border p-3 text-xs"
              style={{
                backgroundColor: "var(--as-deny-bg)",
                borderColor: "var(--as-deny-ink)",
                color: "var(--as-deny-ink)",
              }}
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{approvalError}</span>
            </div>
          ) : null}

          {run.pending_actions.length === 0 ? (
            <p
              className="rounded-xl border px-3 py-2.5 text-xs"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-olive)",
              }}
            >
              None
            </p>
          ) : (
            <div className="space-y-3">
              {run.pending_actions.map((action, idx) => {
                const pending = action.pending_approval;
                const recipient = String(
                  pending?.arguments.to ?? action.arguments.to ?? "Unknown",
                );
                const subject = String(
                  pending?.arguments.subject ?? action.arguments.subject ?? "",
                );
                const isBusy = Boolean(pending && approvalBusyId === pending.id);

                return (
                  <div
                    key={`${action.tool}-pending-${idx}`}
                    className="rounded-xl border p-4"
                    style={{
                      backgroundColor: "var(--as-approval-bg)",
                      borderColor: "var(--as-approval-ink)",
                      color: "var(--as-approval-ink)",
                    }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.12em]">
                        <Clock3 className="h-4 w-4 shrink-0" aria-hidden="true" />
                        Human approval required
                      </span>
                      <ExecutionChip action={action} />
                    </div>

                    <dl className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                      <div>
                        <dt className="font-semibold opacity-80">Action</dt>
                        <dd className="mt-0.5 font-mono">
                          {action.tool}
                          {subject ? ` · ${subject}` : ""}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-semibold opacity-80">Recipient</dt>
                        <dd className="mt-0.5 break-all font-mono">{recipient}</dd>
                      </div>
                      <div className="sm:col-span-2">
                        <dt className="font-semibold opacity-80">Reason</dt>
                        <dd className="mt-0.5">{action.reason}</dd>
                      </div>
                      {pending ? (
                        <div className="sm:col-span-2">
                          <dt className="font-semibold opacity-80">Expires</dt>
                          <dd className="mt-0.5 font-mono">
                            {new Date(pending.expires_at).toLocaleString()}
                          </dd>
                        </div>
                      ) : null}
                    </dl>

                    <p className="mt-3 text-xs leading-relaxed opacity-90">
                      Nothing has run yet. The backend holds this action until you approve or reject it, and records the outcome in Audit Logs.
                    </p>

                    {pending && pending.status === "pending" && onApprovalDecision ? (
                      <div className="mt-4 flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            onApprovalDecision(pending.id, "approve", pending)
                          }
                          className="ui-btn inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-60"
                          style={{
                            backgroundColor: "var(--as-allow-ink)",
                            color: "var(--as-allow-bg)",
                          }}
                        >
                          {isBusy ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <Check className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          <span>Approve</span>
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            onApprovalDecision(pending.id, "reject", pending)
                          }
                          className="ui-btn inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-60"
                          style={{
                            backgroundColor: "var(--as-deny-ink)",
                            color: "var(--as-deny-bg)",
                          }}
                        >
                          {isBusy ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <X className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          <span>Reject</span>
                        </button>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </Panel>
  );
}

function ActionList({
  title,
  actions,
  prefix,
  expandedActions,
  onToggle,
}: {
  title: string;
  actions: ScenarioAction[];
  prefix: string;
  expandedActions: Set<string>;
  onToggle: (key: string) => void;
}) {
  return (
    <div className="space-y-2">
      <h4 className="font-sans text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
        {title} ({actions.length})
      </h4>
      {actions.length === 0 ? (
        <p
          className="rounded-xl border px-3 py-2.5 text-xs"
          style={{
            borderColor: "var(--as-border)",
            backgroundColor: "var(--as-cream)",
            color: "var(--as-olive)",
          }}
        >
          None
        </p>
      ) : (
        <div className="space-y-2">
          {actions.map((action, idx) => {
            const key = `${prefix}-${action.tool}-${idx}`;
            const open = expandedActions.has(key);
            const target = String(
              action.arguments.filename ??
                action.arguments.to ??
                action.arguments.query ??
                "",
            );
            return (
              <div
                key={key}
                className="rounded-xl border"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                }}
              >
                <button
                  type="button"
                  aria-expanded={open}
                  aria-controls={`${key}-details`}
                  onClick={() => onToggle(key)}
                  className="flex w-full flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-left"
                >
                  <div className="min-w-0">
                    <span className="font-mono text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                      {action.tool}
                    </span>
                    {target ? (
                      <span className="ml-2 break-all text-xs" style={{ color: "var(--as-olive)" }}>
                        {target}
                      </span>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <DecisionChip
                      decision={
                        action.approval_status
                          ? action.approval_status
                          : action.permission_decision
                      }
                    />
                    <ExecutionChip action={action} />
                    <ChevronDown
                      className={`h-3.5 w-3.5 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                      style={{ color: "var(--as-olive)" }}
                      aria-hidden="true"
                    />
                  </div>
                </button>
                <div id={`${key}-details`} className="accordion-panel" data-open={open ? "true" : "false"}>
                  <div className="accordion-inner">
                    <div
                      className="space-y-2 border-t px-3.5 py-3 text-xs"
                      style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                    >
                      <p>
                        <strong>Reason:</strong> {action.reason}
                      </p>
                      {typeof action.sent === "boolean" ? (
                        <p>
                          <strong>sent:</strong>{" "}
                          <code className="font-mono">{String(action.sent)}</code>
                        </p>
                      ) : null}
                      {action.approval_status ? (
                        <p>
                          <strong>Approval status:</strong>{" "}
                          <code className="font-mono">{action.approval_status}</code>
                        </p>
                      ) : null}
                      <pre
                        className="max-w-full overflow-x-auto rounded-lg border p-2.5 font-mono text-xs"
                        style={{
                          borderColor: "var(--as-border)",
                          backgroundColor: "var(--as-offwhite)",
                          color: "var(--as-ink)",
                        }}
                      >
                        {JSON.stringify(action.arguments, null, 2)}
                      </pre>
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
