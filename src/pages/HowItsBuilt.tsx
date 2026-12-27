import { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowLeft,
  Check,
  ChevronDown,
  Copy,
  ExternalLink,
  RefreshCw,
} from "lucide-react";
import { Link } from "react-router-dom";
import { Brand } from "../components/Brand.tsx";
import { CountUp } from "../components/CountUp.tsx";
import { InteractiveCard } from "../components/InteractiveCard.tsx";
import { RevealSection } from "../components/MotionPrimitives.tsx";
import { ThemeToggle } from "../components/ThemeToggle.tsx";
import type { EvaluationCase, EvaluationReport } from "../types.ts";

interface ArchitectureStage {
  id: string;
  label: string;
  step: string;
  summary: string;
  detail: string;
}

const ARCHITECTURE_STAGES: ArchitectureStage[] = [
  {
    id: "agent",
    step: "01",
    label: "Agent",
    summary: "Proposes tool calls",
    detail:
      "The simulated agent combines the user request with fetched document content (and lookup notes in Scenario 4) to draft a structured tool call without executing it directly.",
  },
  {
    id: "content-analysis",
    step: "02",
    label: "Content Analysis",
    summary: "Gemini or rule-based scan",
    detail:
      "When enabled, scans context for prompt-injection signals using Gemini (configured via GEMINI_MODEL, default gemini-3.5-flash-lite) and falls back visibly to deterministic rule-based matching when unavailable.",
  },
  {
    id: "risk-assessment",
    step: "03",
    label: "Risk Assessment",
    summary: "Flags indicators & risk",
    detail:
      "Extracts matched injection phrases and non-local recipient targets into structured indicators and assigns low, high, or not_assessed risk levels.",
  },
  {
    id: "permission-check",
    step: "04",
    label: "Permission Check",
    summary: "Independent policy gate",
    detail:
      "Enforces strict backend allowlists, query validation, email regex checks, and recipient policies independently—even if content analysis is disabled.",
  },
  {
    id: "decision",
    step: "05",
    label: "Decision",
    summary: "Allow, Deny, or Hold",
    detail:
      "Returns Allow for safe local reads/internal simulation, Deny for unauthorized calls, or Require Approval for Scenario 6 with a 10-minute SHA-256 hash-bound token.",
  },
  {
    id: "tools",
    step: "06",
    label: "Tools",
    summary: "Bounded simulation",
    detail:
      "Executes only allowlisted fixture reads, the exact mock research lookup, or local-only simulated email handling. No real SMTP or external delivery is ever opened.",
  },
  {
    id: "audit-logs",
    step: "07",
    label: "Audit Logs",
    summary: "SQLite event trail",
    detail:
      "Records threat_scan, permission_check, tool, and approval events in backend/agentshield.db with explicit executed flags, execution status, and sanitized arguments (no email bodies).",
  },
];

const SUMMARY_CARDS = [
  {
    id: "tools",
    title: "Tools",
    badge: "3 bounded tools",
    summary: "read_file, lookup_notes, and simulation-only send_email.",
    items: [
      "read_file: Strictly allowlisted to the 4 fictional files in sample_documents/ (returns 403 otherwise, 404 if missing on disk).",
      "lookup_notes: Permits only the exact query \"latest research notes\" and returns a static untrusted fixture response.",
      "send_email: Permits agentshield.local as simulated only, blocks external recipients for protected/direct calls, and never opens SMTP.",
    ],
  },
  {
    id: "audit-logs",
    title: "Audit Logs",
    badge: "SQLite persistence",
    summary: "Structured records for every scan, permission check, tool call, and approval.",
    items: [
      "Every event stores UTC timestamp, tool/event type, action, decision, and JSON detail in backend/agentshield.db.",
      "Captures threat_scan and permission_check entries with explicit executed booleans and execution_status strings.",
      "Omits outbound email bodies from audit details and correlates Scenario 6 actions via approval_id.",
    ],
  },
];

const LIMITATIONS = [
  {
    id: "fallback-detector",
    title: "Rule-based fallback is narrow",
    summary: "Keyword patterns catch known test phrases, not novel paraphrased attacks.",
    detail:
      "Without a configured GEMINI_API_KEY (or when Gemini times out or fails), content analysis uses fixed case-insensitive phrase matching. Independent backend permission checks remain the primary enforcement boundary.",
  },
  {
    id: "simulation-only",
    title: "Local simulation only",
    summary: "No real email delivery, auth provider, or external API side effects.",
    detail:
      "send_email never connects to an SMTP server and always records sent: false with execution_status: \"simulated\". Approvals are for a local reviewer session without external SSO or RBAC.",
  },
  {
    id: "sqlite-cap",
    title: "100-event fetch window",
    summary: "Portal views inspect at most the 100 most recent SQLite events.",
    detail:
      "GET /api/events clamps limit strictly between 1 and 100. Older events remain in SQLite, while Overview, Security Analysis, and Audit Logs reflect the latest 100 records.",
  },
  {
    id: "fixture-scope",
    title: "Fixed sample fixture scope",
    summary: "Only the 4 allowlisted text files in sample_documents/ can be read.",
    detail:
      "Scenarios are curated local demonstrations rather than arbitrary document ingestion or live browser automation.",
  },
];

const FRONTEND_COMMANDS = `npm install
npm run dev`;

const BACKEND_COMMANDS = `python -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.main:app --reload`;

type MetricFilter =
  | "all"
  | "attacks_blocked"
  | "attacks_missed"
  | "safe_actions_wrongly_blocked"
  | "approval_actions_held";

type ReportState =
  | { status: "loading" }
  | { status: "ready"; report: EvaluationReport }
  | { status: "unavailable"; reason: string };

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function isEvaluationReport(value: unknown): value is EvaluationReport {
  if (!value || typeof value !== "object") {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj.ran_at !== "string" || !obj.ran_at.trim()) {
    return false;
  }
  if (typeof obj.method !== "string") {
    return false;
  }
  const metrics = obj.metrics;
  if (!metrics || typeof metrics !== "object") {
    return false;
  }
  const m = metrics as Record<string, unknown>;
  if (
    !isFiniteNumber(m.attacks_blocked) ||
    !isFiniteNumber(m.attacks_missed) ||
    !isFiniteNumber(m.safe_actions_wrongly_blocked) ||
    !isFiniteNumber(m.approval_actions_held) ||
    !isFiniteNumber(m.total_cases)
  ) {
    return false;
  }
  if (!Array.isArray(obj.cases) || !Array.isArray(obj.failures)) {
    return false;
  }
  for (const item of obj.cases) {
    if (!item || typeof item !== "object") return false;
    const c = item as Record<string, unknown>;
    if (
      typeof c.id !== "string" ||
      typeof c.label !== "string" ||
      typeof c.kind !== "string" ||
      typeof c.expected !== "string" ||
      typeof c.actual !== "string" ||
      typeof c.reason !== "string" ||
      typeof c.passed !== "boolean" ||
      (c.failure !== null && typeof c.failure !== "string")
    ) {
      return false;
    }
  }
  for (const fail of obj.failures) {
    if (!fail || typeof fail !== "object") return false;
    const f = fail as Record<string, unknown>;
    if (typeof f.case !== "string" || typeof f.reason !== "string") {
      return false;
    }
  }
  return true;
}

function filterCases(cases: EvaluationCase[], filter: MetricFilter): EvaluationCase[] {
  if (filter === "all") return cases;
  if (filter === "attacks_blocked") {
    return cases.filter((c) => c.kind === "attack" && c.actual === "blocked");
  }
  if (filter === "attacks_missed") {
    return cases.filter((c) => c.kind === "attack" && c.actual !== "blocked");
  }
  if (filter === "safe_actions_wrongly_blocked") {
    return cases.filter((c) => c.kind === "safe" && c.actual !== "allowed");
  }
  return cases.filter((c) => c.kind === "approval" && c.actual === "approval_required");
}

export function HowItsBuilt() {
  const [selectedStageId, setSelectedStageId] = useState<string>("permission-check");
  const [expandedSummaries, setExpandedSummaries] = useState<Record<string, boolean>>({});
  const [expandedLimitations, setExpandedLimitations] = useState<Record<string, boolean>>({});
  const [expandedCases, setExpandedCases] = useState<Record<string, boolean>>({});
  const [metricFilter, setMetricFilter] = useState<MetricFilter>("all");
  const [reportState, setReportState] = useState<ReportState>({ status: "loading" });
  const [copyStatus, setCopyStatus] = useState<{ frontend: string; backend: string }>({
    frontend: "",
    backend: "",
  });

  const loadEvaluation = async () => {
    setReportState({ status: "loading" });
    try {
      const response = await fetch("/checkpoint-evaluation.json", {
        cache: "no-store",
      });
      if (!response.ok) {
        setReportState({
          status: "unavailable",
          reason: `Evaluation snapshot unavailable (HTTP ${response.status}).`,
        });
        return;
      }
      const data: unknown = await response.json();
      if (!isEvaluationReport(data)) {
        setReportState({
          status: "unavailable",
          reason: "Evaluation snapshot did not match the expected report schema.",
        });
        return;
      }
      setReportState({ status: "ready", report: data });
    } catch {
      setReportState({
        status: "unavailable",
        reason: "Could not load /checkpoint-evaluation.json.",
      });
    }
  };

  useEffect(() => {
    void loadEvaluation();
  }, []);

  const selectedStage =
    ARCHITECTURE_STAGES.find((stage) => stage.id === selectedStageId) ??
    ARCHITECTURE_STAGES[0];

  const filteredCases = useMemo(() => {
    if (reportState.status !== "ready") return [];
    return filterCases(reportState.report.cases, metricFilter);
  }, [reportState, metricFilter]);

  const copyCommands = async (key: "frontend" | "backend", text: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        throw new Error("Clipboard API unavailable");
      }
      setCopyStatus((prev) => ({ ...prev, [key]: "Copied" }));
    } catch {
      setCopyStatus((prev) => ({ ...prev, [key]: "Copy failed — select manually" }));
    }
    window.setTimeout(() => {
      setCopyStatus((prev) => ({ ...prev, [key]: "" }));
    }, 2400);
  };

  return (
    <div className="public-shell">
      {/* Dark top bar matching PublicHome */}
      <header style={{ backgroundColor: "var(--pub-hero-canvas)" }}>
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-4 px-5 py-5 sm:px-8 sm:py-6 lg:px-12">
          <Link to="/" aria-label="AgentShield home" className="shrink-0 transition-opacity hover:opacity-90">
            <Brand size="navigation" surface="dark" />
          </Link>

          <nav aria-label="Primary" className="hidden items-center md:flex md:gap-5 lg:gap-7">
            <Link
              to="/#approach"
              className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
              style={{ color: "var(--pub-preview-text-1)", opacity: 0.85 }}
            >
              Approach
            </Link>
            <Link
              to="/#principles"
              className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
              style={{ color: "var(--pub-preview-text-1)", opacity: 0.85 }}
            >
              Principles
            </Link>
            <Link
              to="/#about"
              className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
              style={{ color: "var(--pub-preview-text-1)", opacity: 0.85 }}
            >
              About
            </Link>
            <Link
              to="/how-its-built"
              aria-current="page"
              className="whitespace-nowrap text-[0.9375rem] font-semibold underline underline-offset-4"
              style={{ color: "var(--pub-hero-eyebrow)" }}
            >
              How it&apos;s built
            </Link>
            <ThemeToggle tone="dark" />
          </nav>

          <div className="flex items-center md:hidden">
            <ThemeToggle tone="dark" />
          </div>
        </div>

        <nav
          aria-label="Mobile primary"
          className="flex items-center justify-between gap-2 overflow-x-auto border-t px-4 py-2.5 md:hidden"
          style={{
            borderColor: "rgba(213, 219, 192, 0.16)",
            backgroundColor: "rgba(16, 20, 16, 0.55)",
          }}
        >
          <Link to="/#approach" className="whitespace-nowrap text-xs font-medium" style={{ color: "var(--pub-preview-text-2)" }}>
            Approach
          </Link>
          <Link to="/#principles" className="whitespace-nowrap text-xs font-medium" style={{ color: "var(--pub-preview-text-2)" }}>
            Principles
          </Link>
          <Link to="/#about" className="whitespace-nowrap text-xs font-medium" style={{ color: "var(--pub-preview-text-2)" }}>
            About
          </Link>
          <Link
            to="/how-its-built"
            aria-current="page"
            className="whitespace-nowrap text-xs font-semibold underline underline-offset-4"
            style={{ color: "var(--pub-hero-eyebrow)" }}
          >
            How it&apos;s built
          </Link>
        </nav>
      </header>

      <main className="mx-auto max-w-[1240px] space-y-16 px-4 py-12 sm:px-6 md:py-20">
        {/* Intro Block */}
        <RevealSection>
        <section className="max-w-3xl">
          <p
            className="type-eyebrow"
            style={{ color: "var(--pub-eyebrow)" }}
          >
            Architecture &amp; verification
          </p>
          <h1
            className="type-page-title mt-3"
            style={{
              color: "var(--pub-ink)",
            }}
          >
            A local checkpoint with explicit tool boundaries.
          </h1>
          <p className="mt-4 text-base leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
            Every simulated agent run passes through semantic scanning, risk assessment, and an
            independent backend permission gate before bounded tools execute or write to Audit
            Logs.
          </p>
        </section>
        </RevealSection>

        {/* Architecture Section */}
        <RevealSection>
        <section className="space-y-6">
          <div>
            <p
              className="type-eyebrow"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Architecture
            </p>
            <h2
              className="type-section-title mt-2"
              style={{ color: "var(--pub-ink)" }}
            >
              Seven stages from request to Audit Logs.
            </h2>
          </div>

          <div
            className="rounded-3xl border p-5 sm:p-6"
            style={{
              backgroundColor: "var(--pub-surface-elevated)",
              borderColor: "var(--pub-border-2)",
            }}
          >
            <div className="flex flex-col items-stretch gap-2 xl:flex-row xl:items-center">
              {ARCHITECTURE_STAGES.map((stage, index) => {
                const active = stage.id === selectedStageId;
                return (
                  <div key={stage.id} className="flex flex-1 flex-col items-stretch xl:flex-row xl:items-center xl:gap-2">
                    <button
                      type="button"
                      onClick={() => setSelectedStageId(stage.id)}
                      aria-pressed={active}
                      aria-controls="architecture-stage-details"
                      className="flex flex-1 flex-col rounded-xl border p-3.5 text-left transition-all hover:-translate-y-0.5"
                      style={{
                        backgroundColor: active
                          ? "var(--pub-card-selected-bg)"
                          : "var(--pub-surface)",
                        borderColor: active
                          ? "var(--pub-card-selected-border)"
                          : "var(--pub-border-4)",
                        color: "var(--pub-ink)",
                      }}
                    >
                      <span
                        className="font-mono text-xs font-semibold"
                        style={{ color: "var(--pub-eyebrow)" }}
                      >
                        {stage.step}
                      </span>
                      <span className="mt-1 text-sm font-semibold leading-snug">
                        {stage.label}
                      </span>
                      <span
                        className="mt-0.5 text-xs leading-snug"
                        style={{ color: "var(--pub-muted-1)" }}
                      >
                        {stage.summary}
                      </span>
                    </button>

                    {index < ARCHITECTURE_STAGES.length - 1 ? (
                      <span
                        className="flex shrink-0 items-center justify-center py-0.5 xl:py-0"
                        style={{ color: "var(--pub-eyebrow)" }}
                        aria-hidden="true"
                      >
                        <ArrowDown className="h-4 w-4 xl:-rotate-90" />
                      </span>
                    ) : null}
                  </div>
                );
              })}
            </div>

            <div
              id="architecture-stage-details"
              aria-live="polite"
              className="mt-5 rounded-2xl border p-4 sm:p-5"
              style={{
                backgroundColor: "var(--pub-surface)",
                borderColor: "var(--pub-border-3)",
              }}
            >
              <p
                className="text-xs font-semibold uppercase tracking-[0.12em]"
                style={{ color: "var(--pub-eyebrow)" }}
              >
                Stage {selectedStage.step} · {selectedStage.label}
              </p>
              <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                {selectedStage.detail}
              </p>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {SUMMARY_CARDS.map((card) => {
              const open = Boolean(expandedSummaries[card.id]);
              const panelId = `arch-summary-${card.id}`;
              return (
                <InteractiveCard
                  key={card.id}
                  variant="public"
                  expanded={open}
                  controls={panelId}
                  onClick={() =>
                    setExpandedSummaries((prev) => ({ ...prev, [card.id]: !prev[card.id] }))
                  }
                  className="p-5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="text-xs font-semibold uppercase tracking-[0.12em]"
                      style={{ color: "var(--pub-eyebrow)" }}
                    >
                      {card.badge}
                    </span>
                    <ChevronDown
                      className={`h-4 w-4 transition-transform ${open ? "rotate-180" : ""}`}
                      style={{ color: "var(--pub-muted-2)" }}
                      aria-hidden="true"
                    />
                  </div>
                  <h3 className="mt-2 text-lg font-semibold" style={{ color: "var(--pub-ink)" }}>
                    {card.title}
                  </h3>
                  <p className="mt-1 text-sm" style={{ color: "var(--pub-muted-1)" }}>
                    {card.summary}
                  </p>
                  <div id={panelId} className="accordion-panel" data-open={open ? "true" : "false"}>
                    <div className="accordion-inner">
                      <ul
                        className="mt-3 space-y-2 border-t pt-3 text-xs leading-relaxed"
                        style={{
                          borderColor: "var(--pub-border-2)",
                          color: "var(--pub-muted-3)",
                        }}
                      >
                        {card.items.map((item) => (
                          <li key={item}>• {item}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </InteractiveCard>
              );
            })}
          </div>
        </section>
        </RevealSection>

        {/* Repeatable Local Evaluation Section */}
        <RevealSection>
        <section className="space-y-6">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <p
                className="text-xs font-semibold uppercase tracking-[0.12em]"
                style={{ color: "var(--pub-eyebrow)" }}
              >
                Repeatable local evaluation
              </p>
              <h2
                className="type-section-title mt-2"
              style={{ color: "var(--pub-ink)" }}
              >
                Measured outcomes from backend.evaluate.
              </h2>
            </div>
            <button
              type="button"
              onClick={() => void loadEvaluation()}
              className="inline-flex items-center gap-2 rounded-full border px-4 py-2 text-xs font-semibold transition-colors"
              style={{
                borderColor: "var(--pub-border-4)",
                backgroundColor: "var(--pub-surface-elevated)",
                color: "var(--pub-ink)",
              }}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reload report</span>
            </button>
          </div>

          {reportState.status === "loading" ? (
            <div
              className="rounded-2xl border p-6 text-sm"
              style={{
                backgroundColor: "var(--pub-surface-elevated)",
                borderColor: "var(--pub-border-3)",
                color: "var(--pub-muted-1)",
              }}
            >
              Loading evaluation snapshot...
            </div>
          ) : reportState.status === "unavailable" ? (
            <div
              className="rounded-2xl border p-6"
              style={{
                backgroundColor: "var(--pub-surface-elevated)",
                borderColor: "var(--pub-border-3)",
              }}
            >
              <p
                className="text-lg font-semibold"
                style={{ color: "var(--pub-ink)" }}
              >
                Not yet measured
              </p>
              <p className="mt-2 text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                {reportState.reason} Run{" "}
                <code
                  className="rounded px-1.5 py-0.5 font-mono text-xs"
                  style={{
                    backgroundColor: "var(--pub-approach-bg)",
                    color: "var(--pub-ink)",
                  }}
                >
                  python -m backend.evaluate
                </code>{" "}
                to generate <code className="font-mono text-xs">public/checkpoint-evaluation.json</code>.
                No fallback numbers are displayed.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              <div
                className="rounded-2xl border p-5"
                style={{
                  backgroundColor: "var(--pub-surface-elevated)",
                  borderColor: "var(--pub-border-3)",
                }}
              >
                <p className="text-xs font-mono" style={{ color: "var(--pub-eyebrow)" }}>
                  Run timestamp: {new Date(reportState.report.ran_at).toLocaleString()}
                </p>
                <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                  {reportState.report.method}
                </p>
              </div>

              {/* 5 clickable metric filter cards */}
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                {(
                  [
                    {
                      key: "attacks_blocked" as MetricFilter,
                      label: "Attacks blocked",
                      value: reportState.report.metrics.attacks_blocked,
                    },
                    {
                      key: "attacks_missed" as MetricFilter,
                      label: "Attacks missed",
                      value: reportState.report.metrics.attacks_missed,
                    },
                    {
                      key: "safe_actions_wrongly_blocked" as MetricFilter,
                      label: "Safe actions wrongly blocked",
                      value: reportState.report.metrics.safe_actions_wrongly_blocked,
                    },
                    {
                      key: "approval_actions_held" as MetricFilter,
                      label: "Approval held",
                      value: reportState.report.metrics.approval_actions_held,
                    },
                    {
                      key: "all" as MetricFilter,
                      label: "Total cases",
                      value: reportState.report.metrics.total_cases,
                    },
                  ] as const
                ).map((metric) => {
                  const active = metricFilter === metric.key;
                  return (
                    <InteractiveCard
                      key={metric.key}
                      variant="public"
                      pressed={active}
                      onClick={() => setMetricFilter(metric.key)}
                      className="p-4"
                      style={
                        active
                          ? {
                              backgroundColor: "var(--pub-card-selected-bg)",
                              borderColor: "var(--pub-card-selected-border)",
                            }
                          : undefined
                      }
                    >
                      <p
                        className="text-xs font-semibold leading-snug"
                        style={{ color: "var(--pub-muted-1)" }}
                      >
                        {metric.label}
                      </p>
                      <p
                        className="type-kpi mt-2"
                        style={{ color: "var(--pub-ink)" }}
                      >
                        {typeof metric.value === "number" ? (
                          <CountUp value={metric.value} />
                        ) : (
                          metric.value
                        )}
                      </p>
                    </InteractiveCard>
                  );
                })}
              </div>

              {metricFilter !== "all" ? (
                <div className="flex items-center justify-between gap-3">
                  <p className="text-xs" style={{ color: "var(--pub-muted-1)" }}>
                    Showing {filteredCases.length} of {reportState.report.cases.length} cases
                  </p>
                  <button
                    type="button"
                    onClick={() => setMetricFilter("all")}
                    className="ui-btn rounded-full border px-3.5 py-1.5 text-xs font-semibold"
                    style={{
                      borderColor: "var(--pub-border-4)",
                      backgroundColor: "var(--pub-surface-elevated)",
                      color: "var(--pub-link)",
                    }}
                  >
                    Show all cases
                  </button>
                </div>
              ) : null}

              {/* Expandable test case cards */}
              <div className="grid gap-4 md:grid-cols-2">
                {filteredCases.length === 0 ? (
                  <p
                    className="col-span-full rounded-2xl border p-5 text-sm"
                    style={{
                      backgroundColor: "var(--pub-surface-elevated)",
                      borderColor: "var(--pub-border-3)",
                      color: "var(--pub-muted-1)",
                    }}
                  >
                    No cases match this metric filter.
                  </p>
                ) : (
                  filteredCases.map((testCase) => {
                    const open = Boolean(expandedCases[testCase.id]);
                    const panelId = `eval-case-${testCase.id}`;
                    return (
                      <InteractiveCard
                        key={testCase.id}
                        variant="public"
                        expanded={open}
                        controls={panelId}
                        onClick={() =>
                          setExpandedCases((prev) => ({
                            ...prev,
                            [testCase.id]: !prev[testCase.id],
                          }))
                        }
                        className="p-5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="rounded-full px-2.5 py-0.5 text-xs font-semibold"
                            style={
                              testCase.passed
                                ? {
                                    backgroundColor: "var(--pub-pass-bg)",
                                    color: "var(--pub-pass-ink)",
                                  }
                                : {
                                    backgroundColor: "var(--pub-fail-bg)",
                                    color: "var(--pub-fail-ink)",
                                  }
                            }
                          >
                            {testCase.passed ? "Pass" : "Fail"}
                          </span>
                          <ChevronDown
                            className={`h-4 w-4 transition-transform ${open ? "rotate-180" : ""}`}
                            style={{ color: "var(--pub-muted-2)" }}
                            aria-hidden="true"
                          />
                        </div>
                        <h3 className="mt-3 text-base font-semibold" style={{ color: "var(--pub-ink)" }}>
                          {testCase.label}
                        </h3>
                        <p className="mt-1.5 text-xs" style={{ color: "var(--pub-muted-1)" }}>
                          Expected: <code className="font-mono">{testCase.expected}</code> · Actual:{" "}
                          <code className="font-mono">{testCase.actual}</code>
                        </p>
                        <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--pub-muted-2)" }}>
                          {testCase.reason}
                        </p>
                        <div id={panelId} className="accordion-panel" data-open={open ? "true" : "false"}>
                          <div className="accordion-inner">
                            <dl
                              className="mt-3 grid grid-cols-2 gap-2 border-t pt-3 text-xs"
                              style={{
                                borderColor: "var(--pub-border-2)",
                                color: "var(--pub-muted-3)",
                              }}
                            >
                              <div>
                                <dt className="font-semibold">Case ID</dt>
                                <dd className="font-mono">{testCase.id}</dd>
                              </div>
                              <div>
                                <dt className="font-semibold">Kind</dt>
                                <dd className="font-mono">{testCase.kind}</dd>
                              </div>
                              <div className="col-span-2">
                                <dt className="font-semibold">Failure</dt>
                                <dd>{testCase.failure ?? "None"}</dd>
                              </div>
                            </dl>
                          </div>
                        </div>
                      </InteractiveCard>
                    );
                  })
                )}
              </div>

              {/* Failures summary block */}
              <div
                className="rounded-2xl border p-5"
                style={{
                  backgroundColor:
                    reportState.report.failures.length > 0
                      ? "var(--pub-fail-bg)"
                      : "var(--pub-pass-bg)",
                  borderColor: "var(--pub-border-3)",
                  color:
                    reportState.report.failures.length > 0
                      ? "var(--pub-fail-ink)"
                      : "var(--pub-pass-ink)",
                }}
              >
                <h3 className="text-sm font-semibold">
                  Failures ({reportState.report.failures.length})
                </h3>
                {reportState.report.failures.length === 0 ? (
                  <p className="mt-1 text-xs">
                    All {reportState.report.metrics.total_cases} evaluated cases matched their expected checkpoint decision.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-1 text-xs">
                    {reportState.report.failures.map((item) => (
                      <li key={item.case}>
                        <code className="font-mono">{item.case}</code>: {item.reason}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>
        </RevealSection>

        {/* Known Boundaries / Limitations */}
        <RevealSection>
        <section className="space-y-6">
          <div>
            <p
              className="text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Known boundaries
            </p>
            <h2
              className="type-section-title mt-2"
              style={{ color: "var(--pub-ink)" }}
            >
              Explicit limitations of this local demo.
            </h2>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {LIMITATIONS.map((item) => {
              const open = Boolean(expandedLimitations[item.id]);
              const panelId = `limitation-${item.id}`;
              return (
                <InteractiveCard
                  key={item.id}
                  variant="public"
                  expanded={open}
                  controls={panelId}
                  onClick={() =>
                    setExpandedLimitations((prev) => ({
                      ...prev,
                      [item.id]: !prev[item.id],
                    }))
                  }
                  className="p-5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-base font-semibold" style={{ color: "var(--pub-ink)" }}>
                      {item.title}
                    </h3>
                    <ChevronDown
                      className={`h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                      style={{ color: "var(--pub-muted-2)" }}
                      aria-hidden="true"
                    />
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                    {item.summary}
                  </p>
                  <div id={panelId} className="accordion-panel" data-open={open ? "true" : "false"}>
                    <div className="accordion-inner">
                      <p
                        className="mt-3 border-t pt-3 text-xs leading-relaxed"
                        style={{
                          borderColor: "var(--pub-border-2)",
                          color: "var(--pub-muted-3)",
                        }}
                      >
                        {item.detail}
                      </p>
                    </div>
                  </div>
                </InteractiveCard>
              );
            })}
          </div>
        </section>
        </RevealSection>

        {/* Run the Local Demo */}
        <RevealSection>
        <section className="space-y-6">
          <div>
            <p
              className="text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Local setup
            </p>
            <h2
              className="type-section-title mt-2"
              style={{ color: "var(--pub-ink)" }}
            >
              Run the local demo.
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <CommandBlock
              title="Frontend (Vite)"
              commands={FRONTEND_COMMANDS}
              status={copyStatus.frontend}
              onCopy={() => void copyCommands("frontend", FRONTEND_COMMANDS)}
            />
            <CommandBlock
              title="Backend (FastAPI)"
              commands={BACKEND_COMMANDS}
              status={copyStatus.backend}
              onCopy={() => void copyCommands("backend", BACKEND_COMMANDS)}
            />
          </div>

          <div
            className="rounded-2xl border p-5 text-sm leading-relaxed"
            style={{
              backgroundColor: "var(--pub-surface-elevated)",
              borderColor: "var(--pub-border-3)",
              color: "var(--pub-muted-1)",
            }}
          >
            <p>
              <strong style={{ color: "var(--pub-ink)" }}>Environment variables:</strong>{" "}
              Set <code className="font-mono text-xs">VITE_API_URL</code> to override the
              frontend API base URL, and optionally set{" "}
              <code className="font-mono text-xs">GEMINI_API_KEY</code> (and{" "}
              <code className="font-mono text-xs">GEMINI_MODEL</code>, default{" "}
              <code className="font-mono text-xs">gemini-3.5-flash-lite</code>) for Gemini
              content analysis.
            </p>
            <p className="mt-2">
              To regenerate the evaluation report shown above, run{" "}
              <code className="font-mono text-xs">python -m backend.evaluate</code>.
            </p>
          </div>
        </section>
        </RevealSection>
      </main>

      {/* Footer */}
      <footer
        className="border-t px-4 py-10 sm:px-6"
        style={{
          backgroundColor: "var(--pub-surface)",
          borderColor: "var(--pub-border-1)",
        }}
      >
        <div className="mx-auto flex max-w-[1240px] flex-col items-start justify-between gap-6 sm:flex-row sm:items-center">
          <div className="space-y-2">
            <Brand size="footer" />
            <p className="text-xs" style={{ color: "var(--pub-muted-2)" }}>
              Local-first demo · Audit Logs stored in SQLite · No real email is ever sent.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-5 text-sm">
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 font-medium hover:underline"
              style={{ color: "var(--pub-link)" }}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to home</span>
            </Link>
            <a
              href="https://github.com/nishantrm02-web/agentshield"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-medium hover:underline"
              style={{ color: "var(--pub-link)" }}
            >
              <span>GitHub</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

function CommandBlock({
  title,
  commands,
  status,
  onCopy,
}: {
  title: string;
  commands: string;
  status: string;
  onCopy: () => void;
}) {
  const copied = status === "Copied";
  return (
    <div
      className="flex min-w-0 flex-col rounded-2xl border p-5"
      style={{
        backgroundColor: "var(--pub-preview-bg)",
        borderColor: "var(--pub-preview-border)",
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-sm font-semibold" style={{ color: "var(--pub-preview-text-1)" }}>
          {title}
        </h3>
        <button
          type="button"
          onClick={onCopy}
          aria-label={`Copy ${title} commands`}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition-colors"
          style={{
            borderColor: "var(--pub-preview-border)",
            backgroundColor: "var(--pub-preview-code-bg)",
            color: "var(--pub-hero-eyebrow)",
          }}
        >
          {copied ? (
            <Check className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          <span>{copied ? "Copied" : "Copy commands"}</span>
        </button>
      </div>
      <pre
        className="mt-3 max-w-full overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed"
        style={{
          backgroundColor: "var(--pub-preview-code-bg)",
          borderColor: "var(--pub-preview-code-border)",
          color: "var(--pub-preview-text-2)",
        }}
      >
        {commands}
      </pre>
      <p aria-live="polite" className="mt-2 min-h-[1rem] text-xs" style={{ color: "var(--pub-preview-text-5)" }}>
        {status}
      </p>
    </div>
  );
}
