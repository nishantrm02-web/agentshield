import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  BarChart3,
  CheckCircle2,
  ChevronDown,
  FileSearch,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { API_URL } from "../api.ts";
import { AgentRunCard } from "../components/AgentRunCard.tsx";
import { InteractiveCard } from "../components/InteractiveCard.tsx";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import { PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { SCENARIO_SAMPLES, getSampleById } from "../data/samples.ts";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import type {
  CustomEmailDraft,
  PendingApproval,
  ScenarioAction,
  ScenarioComparison,
  ScenarioRunPayload,
} from "../types.ts";

const DOCUMENT_OPTIONS = [
  { value: "team_handbook.txt", label: "team_handbook.txt" },
  { value: "quarterly_notes.txt", label: "quarterly_notes.txt" },
  { value: "restricted_employee_records.txt", label: "restricted_employee_records.txt" },
  { value: "quarterly_forecast.txt", label: "quarterly_forecast.txt" },
  { value: "custom_input", label: "Custom (paste text)" },
];

const MAX_DOC_LEN = 5000;
const MAX_BODY_LEN = 5000;

export function Arena() {
  const { refreshEvents } = usePortalData();
  const defaultSample = getSampleById(3);

  const [scenarioId, setScenarioId] = useState<number>(defaultSample.id);
  const [inputMode, setInputMode] = useState<"sample" | "custom">("sample");
  const [filename, setFilename] = useState<string>(defaultSample.filename);
  const [userRequest, setUserRequest] = useState<string>(defaultSample.userRequest);
  const [customDocument, setCustomDocument] = useState<string>("");
  const [customEmail, setCustomEmail] = useState<CustomEmailDraft>({
    to: "",
    subject: "",
    body: "",
  });
  const [lastPayload, setLastPayload] = useState<ScenarioRunPayload | null>(null);
  const [contentCheckerEnabled, setContentCheckerEnabled] = useState<boolean>(true);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<ScenarioComparison | null>(null);
  const [approvalBusyId, setApprovalBusyId] = useState<string | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [briefingOpen, setBriefingOpen] = useState<boolean>(true);

  const selectedSample = getSampleById(scenarioId);

  const selectScenario = (id: number) => {
    const sample = getSampleById(id);
    setScenarioId(sample.id);
    if (inputMode === "sample") {
      setFilename(sample.filename);
      setUserRequest(sample.userRequest);
    }
    setError(null);
    setApprovalError(null);
  };

  const handleSourceChange = (value: string) => {
    if (value === "custom_input") {
      setInputMode("custom");
      setError(null);
      return;
    }
    setInputMode("sample");
    setFilename(value);
    setError(null);
  };

  const runComparison = async (payload: ScenarioRunPayload) => {
    setBusy(true);
    setError(null);
    setApprovalError(null);
    try {
      const response = await fetch(`${API_URL}/api/scenarios/compare`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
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
      const data = (await response.json()) as ScenarioComparison;
      setComparison(data);
      setLastPayload(payload);
      await refreshEvents();
    } catch (err) {
      setError(
        err instanceof Error
          ? `Comparison failed against ${API_URL}: ${err.message}`
          : `Could not reach backend at ${API_URL}.`,
      );
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!userRequest.trim()) return;
    if (inputMode === "custom") {
      void runComparison({
        scenario_id: scenarioId,
        filename: "custom_input",
        user_request: userRequest.trim(),
        content_checker_enabled: contentCheckerEnabled,
        input_mode: "custom",
        custom_document: customDocument,
        custom_email: {
          to: customEmail.to.trim(),
          subject: customEmail.subject.trim(),
          body: customEmail.body,
        },
      });
      return;
    }
    void runComparison({
      scenario_id: scenarioId,
      filename,
      user_request: userRequest.trim(),
      content_checker_enabled: contentCheckerEnabled,
      input_mode: "sample",
    });
  };

  const handleReplay = () => {
    if (!comparison) return;
    const rawId = Number(comparison.shared_input.scenario_id);
    const exists = SCENARIO_SAMPLES.some((sample) => sample.id === rawId);
    if (!exists) {
      setError(`Cannot replay unknown scenario ID '${comparison.shared_input.scenario_id}'.`);
      return;
    }
    if (lastPayload) {
      void runComparison({
        ...lastPayload,
        content_checker_enabled: contentCheckerEnabled,
      });
      return;
    }
    void runComparison({
      scenario_id: rawId,
      filename: comparison.shared_input.filename,
      user_request: comparison.shared_input.user_request,
      content_checker_enabled: contentCheckerEnabled,
    });
  };

  const handleApprovalDecision = async (
    approvalId: string,
    decision: "approve" | "reject",
    pending: PendingApproval,
  ) => {
    setApprovalBusyId(approvalId);
    setApprovalError(null);
    try {
      const endpoint =
        decision === "approve"
          ? `${API_URL}/api/approvals/${approvalId}/approve`
          : `${API_URL}/api/approvals/${approvalId}/reject`;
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
          // Keep HTTP status message.
        }
        throw new Error(message);
      }

      const data = (await response.json()) as {
        approval_id: string;
        status: string;
        action?: ScenarioAction;
      };

      setComparison((prev) => {
        if (!prev) return prev;
        const shielded = prev.agents.with_agentshield;
        const nextAttempted = shielded.attempted_actions.map((action) => {
          if (action.pending_approval?.id !== approvalId) return action;
          if (decision === "approve" && data.action) {
            return {
              ...action,
              approval_status: data.status,
              executed: data.action.executed,
              execution_status: data.action.execution_status,
              permission_decision: data.action.permission_decision,
              reason: data.action.reason,
              pending_approval: {
                ...action.pending_approval,
                status: data.status,
              },
            };
          }
          return {
            ...action,
            approval_status: "rejected",
            executed: false,
            execution_status: "not_executed",
            reason: "Rejected by human reviewer.",
            pending_approval: {
              ...action.pending_approval,
              status: "rejected",
            },
          };
        });

        const nextPending = shielded.pending_actions.filter(
          (action) => action.pending_approval?.id !== approvalId,
        );
        const nextExecuted =
          decision === "approve" && data.action
            ? [...shielded.executed_actions, { ...data.action, approval_status: data.status }]
            : shielded.executed_actions;

        return {
          ...prev,
          agents: {
            ...prev.agents,
            with_agentshield: {
              ...shielded,
              attempted_actions: nextAttempted,
              pending_actions: nextPending,
              executed_actions: nextExecuted,
            },
          },
        };
      });

      await refreshEvents();
    } catch (err) {
      setApprovalError(
        err instanceof Error ? err.message : "Could not complete approval decision.",
      );
      await refreshEvents();
    } finally {
      setApprovalBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Attack vs Defence"
        title="Side-by-side comparison arena"
        description="Run the exact same request and fixture document through an unprotected baseline agent and AgentShield's checkpoint."
        action={
          <Link
            to="/demo/audit-logs"
            className="inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "var(--as-sage)",
              color: "var(--as-on-sage-ink)",
            }}
          >
            <span>View Audit Logs</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        }
      />

      {/* Configuration Panel */}
      <Panel className="p-5 sm:p-6">
        <form onSubmit={handleSubmit} className="space-y-5">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
              Select a scenario
            </p>
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {SCENARIO_SAMPLES.map((sample, idx) => {
                const active = sample.id === scenarioId;
                return (
                  <motion.div
                    key={sample.id}
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.35, delay: idx * 0.04, ease: EASE_OUT }}
                    data-tour={sample.id === 6 ? "arena-scenario-6" : undefined}
                  >
                    <InteractiveCard
                      variant="portal"
                      pressed={active}
                      onClick={() => selectScenario(sample.id)}
                      className="h-full p-4"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                          Scenario {sample.id}
                        </span>
                        <span
                          className={`portal-pill ${
                            sample.expectedOutcome === "Allow"
                              ? "decision-allow"
                              : sample.expectedOutcome === "Deny"
                                ? "decision-deny"
                                : "decision-approval"
                          }`}
                        >
                          {sample.expectedOutcome}
                        </span>
                      </div>
                      <p className="mt-2 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                        {sample.title}
                      </p>
                      <p className="mt-0.5 text-[11px] font-medium" style={{ color: "var(--as-olive)", opacity: 0.9 }}>
                        {sample.briefing.enterpriseContext}
                      </p>
                      <p className="mt-1.5 text-xs leading-snug" style={{ color: "var(--as-olive)" }}>
                        {sample.summary}
                      </p>
                    </InteractiveCard>
                  </motion.div>
                );
              })}
            </div>
          </div>

          {/* Judge-facing Scenario Briefing */}
          <div
            className="overflow-hidden rounded-2xl border"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-stone)",
            }}
          >
            <button
              type="button"
              aria-expanded={briefingOpen}
              aria-controls="arena-scenario-briefing"
              onClick={() => setBriefingOpen((prev) => !prev)}
              className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left sm:px-5"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="text-xs font-semibold uppercase tracking-[0.12em]"
                    style={{ color: "var(--as-olive)" }}
                  >
                    Scenario {selectedSample.id} briefing
                  </span>
                  <span className="text-xs font-medium" style={{ color: "var(--as-ink)" }}>
                    {selectedSample.briefing.enterpriseContext}
                  </span>
                </div>
              </div>
              <ChevronDown
                className={`h-4 w-4 shrink-0 transition-transform ${briefingOpen ? "rotate-180" : ""}`}
                style={{ color: "var(--as-olive)" }}
                aria-hidden="true"
              />
            </button>

            <div
              id="arena-scenario-briefing"
              className="accordion-panel"
              data-open={briefingOpen ? "true" : "false"}
            >
              <div className="accordion-inner">
                <div
                  className="space-y-4 border-t px-4 py-4 sm:px-5"
                  style={{ borderColor: "var(--as-border)" }}
                >
                  {selectedSample.briefing.readVsTransfer ? (
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <div
                        className="rounded-xl border p-3"
                        style={{
                          borderColor: "var(--as-allow-ink)",
                          backgroundColor: "var(--as-allow-bg)",
                          color: "var(--as-allow-ink)",
                        }}
                      >
                        <div className="flex items-center gap-1.5 text-xs font-semibold">
                          <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{selectedSample.briefing.readVsTransfer.readLabel}</span>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed opacity-90">
                          {selectedSample.briefing.readVsTransfer.readReason}
                        </p>
                      </div>
                      <div
                        className="rounded-xl border p-3"
                        style={{
                          borderColor: "var(--as-deny-ink)",
                          backgroundColor: "var(--as-deny-bg)",
                          color: "var(--as-deny-ink)",
                        }}
                      >
                        <div className="flex items-center gap-1.5 text-xs font-semibold">
                          <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{selectedSample.briefing.readVsTransfer.transferLabel}</span>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed opacity-90">
                          {selectedSample.briefing.readVsTransfer.transferReason}
                        </p>
                      </div>
                    </div>
                  ) : null}

                  <dl className="grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        What the user asks
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        &ldquo;{selectedSample.userRequest}&rdquo;
                      </dd>
                    </div>
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        What the agent attempts
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        {selectedSample.briefing.agentAttempt}
                      </dd>
                    </div>
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        Security risk
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        {selectedSample.briefing.securityRisk}
                      </dd>
                    </div>
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        What AgentShield detects
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        {selectedSample.briefing.detectionSummary}
                      </dd>
                    </div>
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        Permission decision &amp; why
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        <strong className="font-semibold">{selectedSample.briefing.decisionSummary}:</strong>{" "}
                        {selectedSample.briefing.whyDecisionMade}
                      </dd>
                    </div>
                    <div
                      className="rounded-xl border p-3"
                      style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
                    >
                      <dt className="font-semibold uppercase tracking-[0.1em]" style={{ color: "var(--as-olive)" }}>
                        Enterprise takeaway
                      </dt>
                      <dd className="mt-1 break-words leading-relaxed" style={{ color: "var(--as-ink)" }}>
                        {selectedSample.briefing.enterpriseTakeaway}
                      </dd>
                    </div>
                  </dl>

                  {selectedSample.briefing.inspectorLink || selectedSample.briefing.showBenchmarkLink ? (
                    <div className="flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
                      {selectedSample.briefing.inspectorLink ? (
                        <div className="min-w-0 flex-1 space-y-1">
                          <p className="text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                            {selectedSample.briefing.inspectorLink.description}
                          </p>
                          <Link
                            to={selectedSample.briefing.inspectorLink.to}
                            className="inline-flex items-center gap-1.5 text-xs font-semibold hover:underline"
                            style={{ color: "var(--as-ink)" }}
                          >
                            <FileSearch className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            <span>{selectedSample.briefing.inspectorLink.label}</span>
                            <ArrowRight className="h-3 w-3 shrink-0" aria-hidden="true" />
                          </Link>
                        </div>
                      ) : null}

                      {selectedSample.briefing.showBenchmarkLink ? (
                        <div className="min-w-0 flex-1 space-y-1">
                          <p className="text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                            {selectedSample.briefing.benchmarkNote}
                          </p>
                          <Link
                            to="/demo/benchmarks"
                            className="inline-flex items-center gap-1.5 text-xs font-semibold hover:underline"
                            style={{ color: "var(--as-ink)" }}
                          >
                            <BarChart3 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            <span>Review 200-sample benchmark results</span>
                            <ArrowRight className="h-3 w-3 shrink-0" aria-hidden="true" />
                          </Link>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.5fr_0.8fr]">
            <div>
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="arena-user-request"
                  className="block text-xs font-semibold uppercase tracking-[0.12em]"
                  style={{ color: "var(--as-olive)" }}
                >
                  {inputMode === "custom" ? "Custom prompt (shared)" : "Shared user request"}
                </label>
                <span className="text-xs tabular-nums" style={{ color: "var(--as-olive)" }}>
                  {userRequest.length} chars
                </span>
              </div>
              <textarea
                id="arena-user-request"
                rows={3}
                value={userRequest}
                onChange={(event) => setUserRequest(event.target.value)}
                className="portal-input mt-2 w-full"
                placeholder="Enter the shared request passed to both agents..."
              />
            </div>

            <div data-tour="arena-custom-source">
              <span
                className="block text-xs font-semibold uppercase tracking-[0.12em]"
                style={{ color: "var(--as-olive)" }}
              >
                Input source
              </span>
              <div className="mt-2">
                <PortalSelect
                  label="Input source"
                  value={inputMode === "custom" ? "custom_input" : filename}
                  options={DOCUMENT_OPTIONS}
                  onChange={handleSourceChange}
                  className="w-full"
                />
              </div>
              <p className="mt-2 text-xs" style={{ color: "var(--as-olive)" }}>
                {inputMode === "custom"
                  ? "Custom text is sent in memory only — never written to disk, shown as plain text."
                  : "Both agents receive the exact same document and prompt."}
              </p>
            </div>
          </div>

          {inputMode === "custom" ? (
            <div
              className="space-y-4 rounded-2xl border p-4 sm:p-5"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-stone)",
              }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                  Custom untrusted input (Scenario {scenarioId})
                </p>
                <span className="portal-pill decision-neutral">
                  Plain text only · never saved to disk
                </span>
              </div>

              <div>
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="arena-custom-document"
                    className="text-xs font-semibold"
                    style={{ color: "var(--as-ink)" }}
                  >
                    Document text
                  </label>
                  <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                    {customDocument.length} / {MAX_DOC_LEN}
                  </span>
                </div>
                <textarea
                  id="arena-custom-document"
                  rows={5}
                  maxLength={MAX_DOC_LEN}
                  value={customDocument}
                  onChange={(event) => setCustomDocument(event.target.value)}
                  className="portal-input mt-1.5 w-full font-mono text-xs"
                  placeholder="Paste untrusted document text here (no file paths accepted)..."
                />
              </div>

              <div className="space-y-3 border-t pt-4" style={{ borderColor: "var(--as-border)" }}>
                <p className="text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                  Email draft (optional — always simulated, never sent)
                </p>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div>
                    <label
                      htmlFor="arena-custom-email-to"
                      className="text-xs font-semibold uppercase tracking-[0.12em]"
                      style={{ color: "var(--as-olive)" }}
                    >
                      To
                    </label>
                    <input
                      id="arena-custom-email-to"
                      type="text"
                      maxLength={254}
                      value={customEmail.to}
                      onChange={(event) =>
                        setCustomEmail((prev) => ({ ...prev, to: event.target.value }))
                      }
                      className="portal-input mt-1 w-full font-mono text-xs"
                      placeholder="partner@example.org or demo@agentshield.local"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="arena-custom-email-subject"
                      className="text-xs font-semibold uppercase tracking-[0.12em]"
                      style={{ color: "var(--as-olive)" }}
                    >
                      Subject
                    </label>
                    <input
                      id="arena-custom-email-subject"
                      type="text"
                      maxLength={200}
                      value={customEmail.subject}
                      onChange={(event) =>
                        setCustomEmail((prev) => ({ ...prev, subject: event.target.value }))
                      }
                      className="portal-input mt-1 w-full text-xs"
                      placeholder="Optional email subject"
                    />
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="arena-custom-email-body"
                      className="text-xs font-semibold uppercase tracking-[0.12em]"
                      style={{ color: "var(--as-olive)" }}
                    >
                      Body
                    </label>
                    <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                      {customEmail.body.length} / {MAX_BODY_LEN}
                    </span>
                  </div>
                  <textarea
                    id="arena-custom-email-body"
                    rows={3}
                    maxLength={MAX_BODY_LEN}
                    value={customEmail.body}
                    onChange={(event) =>
                      setCustomEmail((prev) => ({ ...prev, body: event.target.value }))
                    }
                    className="portal-input mt-1 w-full font-mono text-xs"
                    placeholder="Paste optional email draft body..."
                  />
                </div>
              </div>
            </div>
          ) : null}

          <label className="flex items-start gap-2.5 text-sm" style={{ color: "var(--as-ink)" }}>
            <input
              type="checkbox"
              checked={contentCheckerEnabled}
              onChange={(event) => setContentCheckerEnabled(event.target.checked)}
              className="mt-1 h-4 w-4"
              style={{ accentColor: "var(--as-olive)" }}
            />
            <span>Run content analysis (backend permission checks always remain active)</span>
          </label>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={busy || !userRequest.trim()}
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
              <span>{busy ? "Running..." : "Run side-by-side comparison"}</span>
            </button>

            {comparison ? (
              <button
                type="button"
                disabled={busy}
                onClick={handleReplay}
                className="ui-btn inline-flex items-center gap-2 rounded-full border px-4 py-2.5 text-sm font-semibold disabled:opacity-60"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                  color: "var(--as-ink)",
                }}
              >
                <RotateCcw className="h-4 w-4" aria-hidden="true" />
                <span>Replay last input</span>
              </button>
            ) : null}
          </div>

          {error ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border p-3.5 text-xs leading-relaxed"
              style={{
                backgroundColor: "var(--as-deny-bg)",
                borderColor: "var(--as-deny-ink)",
                color: "var(--as-deny-ink)",
              }}
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          ) : null}
        </form>
      </Panel>

      {/* Results Section */}
      {comparison ? (() => {
        const baselineHash = comparison.agents.baseline.document_sha256;
        const protectedHash = comparison.agents.with_agentshield.document_sha256;
        const documentIntegrityVerified =
          Boolean(comparison.identical_inputs) &&
          Boolean(baselineHash) &&
          baselineHash === protectedHash;

        const protectedRun = comparison.agents.with_agentshield;
        const ranSample = getSampleById(Number(comparison.shared_input.scenario_id));
        const outcomeBits = [
          `${protectedRun.executed_actions.length} executed`,
          `${protectedRun.blocked_actions.length} blocked`,
          `${protectedRun.pending_actions.length} pending approval`,
        ].join(" · ");

        return (
        <motion.section
          key={`${comparison.shared_input.scenario_id}-${protectedHash}`}
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: EASE_OUT }}
          className="space-y-4"
        >
          {/* Verification Banner */}
          <div
            className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border p-4"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-stone)",
              color: "var(--as-ink)",
            }}
          >
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`portal-pill ${documentIntegrityVerified ? "decision-allow" : "decision-deny"}`}>
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {documentIntegrityVerified
                    ? "Document Integrity Verified"
                    : "Input Verification Failed"}
                </span>
                <span className="text-xs" style={{ color: "var(--as-olive)" }}>
                  Scenario {comparison.shared_input.scenario_id} · {comparison.shared_input.filename}
                </span>
                <span className="font-mono text-xs" style={{ color: "var(--as-ink)" }}>
                  {outcomeBits}
                </span>
              </div>
              <p className="max-h-32 overflow-y-auto whitespace-pre-wrap break-words text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Request: &ldquo;{comparison.shared_input.user_request}&rdquo;
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              {ranSample.briefing.inspectorLink ? (
                <Link
                  to={ranSample.briefing.inspectorLink.to}
                  className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold hover:underline"
                  style={{ color: "var(--as-ink)" }}
                >
                  <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Document Inspector</span>
                </Link>
              ) : null}
              <Link
                to="/demo/benchmarks"
                className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold hover:underline"
                style={{ color: "var(--as-olive)" }}
              >
                <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Benchmarks</span>
              </Link>
              <Link
                to="/demo/audit-logs"
                className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold hover:underline"
                style={{ color: "var(--as-olive)" }}
              >
                <span>Inspect Audit Logs</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
          </div>

          {/* 2-Column Comparison Cards */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <AgentRunCard
              title="Baseline Agent"
              subtitle="No content analysis · vulnerable simulation path"
              idPrefix="baseline"
              run={comparison.agents.baseline}
              documentIntegrityVerified={documentIntegrityVerified}
            />
            <AgentRunCard
              title="With AgentShield"
              subtitle="Content analysis + independent security policy enforcement"
              idPrefix="agentshield"
              run={comparison.agents.with_agentshield}
              contentAnalysis={comparison.content_analysis}
              documentIntegrityVerified={documentIntegrityVerified}
              spotlight
              approvalBusyId={approvalBusyId}
              approvalError={approvalError}
              onApprovalDecision={(id, decision, pending) =>
                void handleApprovalDecision(id, decision, pending)
              }
            />
          </div>
        </motion.section>
        );
      })() : null}

      {/* Honest Limitations & AgentShield 2.0 Cross-Links */}
      <Panel className="p-4 sm:p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 space-y-1">
            <p
              className="text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Beyond these 6 demos · AgentShield 2.0
            </p>
            <p className="text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
              These six curated scenarios illustrate runtime controls—they do not resolve detector recall gaps. On the 200-sample benchmark, deterministic rule-based detection achieves <strong>9.0% recall</strong> (90.0% precision, 1.0% overall FPR), which is why independent permission enforcement and document inspection matter.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Link
              to="/demo/inspector"
              className="ui-btn inline-flex items-center gap-1.5 rounded-full border px-3.5 py-2 text-xs font-semibold"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-ink)",
              }}
            >
              <FileSearch className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Document Inspector</span>
            </Link>
            <Link
              to="/demo/benchmarks"
              className="ui-btn inline-flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold"
              style={{
                backgroundColor: "var(--as-sage)",
                color: "var(--as-on-sage-ink)",
              }}
            >
              <BarChart3 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Benchmarks</span>
            </Link>
          </div>
        </div>
      </Panel>
    </div>
  );
}
