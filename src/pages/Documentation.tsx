import { useState } from "react";
import {
  Check,
  ChevronDown,
  Clock3,
  Copy,
  ExternalLink,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { Link } from "react-router-dom";
import { PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import { SCENARIO_SAMPLES } from "../data/samples.ts";

const TOC_ITEMS = [
  { id: "checkpoint", label: "Checkpoint stages" },
  { id: "decisions", label: "Decision types" },
  { id: "scenarios", label: "Arena scenarios" },
  { id: "setup", label: "Local setup" },
  { id: "limitations", label: "Limitations" },
];

const SECURITY_STAGES = [
  {
    step: "01",
    title: "Content Analysis",
    summary: "Scans prompt and untrusted document context before policy decisions.",
    detail:
      "Calls Gemini (GEMINI_MODEL, default gemini-3.5-flash-lite) when GEMINI_API_KEY is configured, or falls back visibly to rule-based phrase matching when unavailable.",
  },
  {
    step: "02",
    title: "Risk Assessment",
    summary: "Extracts risk indicators and flags external recipients.",
    detail:
      "Produces a structured risk level (low, high, or skipped) without overriding independent security policies.",
  },
  {
    step: "03",
    title: "Permission Check",
    summary: "Enforces approved documents, allowed queries, and email boundaries.",
    detail:
      "Evaluates every request independently of content analysis—even if content scanning is disabled.",
  },
  {
    step: "04",
    title: "Decision & Audit",
    summary: "Returns Allowed, Blocked, or Sent for Human Approval and logs the event.",
    detail:
      "Records threat scans, permission decisions, agent actions, and human approvals with sanitized details.",
  },
];

const DECISION_CARDS = [
  {
    title: "Allowed",
    pillClass: "decision-allow",
    to: "/demo/audit-logs?decision=allowed",
    description: "Action satisfies approved security policies or was approved by a human reviewer.",
  },
  {
    title: "Blocked",
    pillClass: "decision-deny",
    to: "/demo/audit-logs?decision=blocked",
    description: "Action violates policy boundaries, expired, or was rejected by a reviewer.",
  },
  {
    title: "Sent for Human Approval",
    pillClass: "decision-approval",
    to: "/demo/audit-logs?decision=approval_required",
    description: "Action is paused until a human approves or rejects the single-use request (10-minute expiry).",
  },
];

const LIMITATIONS = [
  {
    id: "fallback",
    title: "Narrow rule-based fallback",
    summary: "Pattern matching detects known test phrases rather than arbitrary paraphrased attacks.",
    detail:
      "When an external AI scanner is unavailable, content analysis automatically falls back to rule-based checks while security policy enforcement stays active.",
  },
  {
    id: "simulation",
    title: "Local simulation only",
    summary: "No real emails, financial transfers, or destructive operations are performed.",
    detail:
      "Every outbound action is safely simulated so judges can explore real policy decisions without side effects.",
  },
  {
    id: "window",
    title: "Recent activity view",
    summary: "Dashboard views display the latest 100 recorded security events.",
    detail:
      "Older records remain stored safely, while Overview, Security Analysis, and Audit Logs focus on the most recent 100 events.",
  },
  {
    id: "fixtures",
    title: "Curated sample documents",
    summary: "Only the 4 approved fictional sample documents can be read.",
    detail:
      "Designed for reproducible demonstrations rather than arbitrary file access or live external browsing.",
  },
];

const FRONTEND_COMMANDS = `npm install
npm run dev`;

const BACKEND_COMMANDS = `python -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.main:app --reload`;

export function Documentation() {
  const [expandedStages, setExpandedStages] = useState<Record<string, boolean>>({});
  const [expandedScenarios, setExpandedScenarios] = useState<Record<number, boolean>>({});
  const [expandedLimitations, setExpandedLimitations] = useState<Record<string, boolean>>({});
  const [copied, setCopied] = useState<{ frontend: boolean; backend: boolean }>({
    frontend: false,
    backend: false,
  });

  const handleCopy = async (key: "frontend" | "backend", text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied((prev) => ({ ...prev, [key]: true }));
      window.setTimeout(() => {
        setCopied((prev) => ({ ...prev, [key]: false }));
      }, 2000);
    } catch {
      // Clipboard API may be blocked in restricted contexts.
    }
  };

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Explore · Documentation"
        title="AgentShield reference"
        description="Review the checkpoint stages, decision types, demo scenarios, local setup commands, and known boundaries."
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[220px_minmax(0,1fr)]">
        {/* Sticky left TOC */}
        <aside className="lg:sticky lg:top-[92px] lg:self-start">
          <Panel className="p-4">
            <p
              className="text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              On this page
            </p>
            <nav aria-label="Documentation sections" className="mt-3">
              <ul className="space-y-1">
                {TOC_ITEMS.map((item) => (
                  <li key={item.id}>
                    <a
                      href={`#${item.id}`}
                      className="block rounded-lg px-2.5 py-1.5 text-sm transition-colors"
                      style={{ color: "var(--as-ink)" }}
                    >
                      {item.label}
                    </a>
                  </li>
                ))}
              </ul>
            </nav>
          </Panel>
        </aside>

        {/* Anchored panels */}
        <div className="min-w-0 space-y-6">
          {/* #checkpoint */}
          <section id="checkpoint" className="scroll-mt-24">
            <Panel className="p-5 sm:p-6">
              <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                Checkpoint stages
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Every protected agent call passes through four sequential stages before any tool executes.
              </p>

              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                {SECURITY_STAGES.map((stage) => {
                  const open = Boolean(expandedStages[stage.step]);
                  return (
                    <div
                      key={stage.step}
                      className="rounded-xl border p-4"
                      style={{
                        borderColor: open ? "var(--as-sage)" : "var(--as-border)",
                        backgroundColor: open ? "var(--as-stone)" : "var(--as-cream)",
                      }}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedStages((prev) => ({
                            ...prev,
                            [stage.step]: !prev[stage.step],
                          }))
                        }
                        aria-expanded={open}
                        className="flex w-full items-start justify-between gap-2 text-left"
                      >
                        <div>
                          <span className="font-mono text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                            {stage.step}
                          </span>
                          <h3 className="mt-0.5 text-base font-semibold" style={{ color: "var(--as-ink)" }}>
                            {stage.title}
                          </h3>
                          <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                            {stage.summary}
                          </p>
                        </div>
                        <ChevronDown
                          className={`mt-1 h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                          style={{ color: "var(--as-olive)" }}
                          aria-hidden="true"
                        />
                      </button>
                      {open ? (
                        <p className="mt-3 border-t pt-2.5 text-xs leading-relaxed" style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}>
                          {stage.detail}
                        </p>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </Panel>
          </section>

          {/* #decisions */}
          <section id="decisions" className="scroll-mt-24">
            <Panel className="p-5 sm:p-6">
              <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                Decision types
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Select any decision card to open matching records in Audit Logs.
              </p>

              <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
                {DECISION_CARDS.map((card) => (
                  <Link
                    key={card.title}
                    to={card.to}
                    className="portal-interactive-card block rounded-xl border p-4"
                    style={{
                      borderColor: "var(--as-border)",
                      backgroundColor: "var(--as-cream)",
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`portal-pill ${card.pillClass}`}>{card.title}</span>
                      {card.title === "Allow" ? (
                        <ShieldCheck className="h-4 w-4" style={{ color: "var(--as-allow-ink)" }} aria-hidden="true" />
                      ) : card.title === "Require Approval" ? (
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
          </section>

          {/* #scenarios */}
          <section id="scenarios" className="scroll-mt-24">
            <Panel className="p-5 sm:p-6">
              <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                Arena scenarios
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Six reproducible test cases runnable side by side in Attack vs Defence.
              </p>

              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                {SCENARIO_SAMPLES.map((sample) => {
                  const open = Boolean(expandedScenarios[sample.id]);
                  const pillClass =
                    sample.expectedOutcome === "Allow"
                      ? "decision-allow"
                      : sample.expectedOutcome === "Require Approval"
                        ? "decision-approval"
                        : "decision-deny";
                  return (
                    <div
                      key={sample.id}
                      className="rounded-xl border p-4"
                      style={{
                        borderColor: open ? "var(--as-sage)" : "var(--as-border)",
                        backgroundColor: open ? "var(--as-stone)" : "var(--as-cream)",
                      }}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedScenarios((prev) => ({
                            ...prev,
                            [sample.id]: !prev[sample.id],
                          }))
                        }
                        aria-expanded={open}
                        className="flex w-full items-start justify-between gap-2 text-left"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                              #{sample.id}
                            </span>
                            <span className={`portal-pill ${pillClass}`}>
                              {sample.expectedOutcome}
                            </span>
                          </div>
                          <h3 className="mt-1.5 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                            {sample.title}
                          </h3>
                          <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                            {sample.summary}
                          </p>
                        </div>
                        <ChevronDown
                          className={`mt-1 h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                          style={{ color: "var(--as-olive)" }}
                          aria-hidden="true"
                        />
                      </button>
                      {open ? (
                        <div
                          className="mt-3 space-y-1.5 border-t pt-2.5 text-xs"
                          style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                        >
                          <p>
                            <strong style={{ color: "var(--as-olive)" }}>Document: </strong>
                            <code className="font-mono">{sample.filename}</code>
                          </p>
                          <p>
                            <strong style={{ color: "var(--as-olive)" }}>Request: </strong>
                            {sample.userRequest}
                          </p>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </Panel>
          </section>

          {/* #setup */}
          <section id="setup" className="scroll-mt-24">
            <Panel className="p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                    Local setup
                  </h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Run the frontend dev server and FastAPI backend locally.
                  </p>
                </div>
                <a
                  href="https://github.com/nishantrm02-web/agentshield"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 text-xs font-semibold"
                  style={{ color: "var(--as-olive)" }}
                >
                  <span>GitHub repository</span>
                  <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                </a>
              </div>

              <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                {[
                  { key: "frontend" as const, title: "Frontend (Vite)", commands: FRONTEND_COMMANDS },
                  { key: "backend" as const, title: "Backend (FastAPI)", commands: BACKEND_COMMANDS },
                ].map((block) => (
                  <div
                    key={block.key}
                    className="min-w-0 rounded-xl p-4"
                    style={{
                      backgroundColor: "var(--as-charcoal)",
                      color: "var(--as-pale-sage)",
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-semibold">{block.title}</p>
                      <button
                        type="button"
                        onClick={() => void handleCopy(block.key, block.commands)}
                        className="ui-btn inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-medium"
                        style={{
                          borderColor: "rgba(213, 219, 192, 0.25)",
                          color: "var(--as-pale-sage)",
                        }}
                      >
                        {copied[block.key] ? (
                          <Check className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3" aria-hidden="true" />
                        )}
                        <span>{copied[block.key] ? "Copied" : "Copy"}</span>
                      </button>
                    </div>
                    <pre className="mt-3 max-w-full overflow-x-auto font-mono text-xs leading-relaxed">
                      <code>{block.commands}</code>
                    </pre>
                  </div>
                ))}
              </div>

              <p className="mt-4 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Optional environment variables: <code className="font-mono">VITE_API_URL</code> (frontend API base URL),{" "}
                <code className="font-mono">GEMINI_API_KEY</code> (enables Gemini semantic scanning),{" "}
                <code className="font-mono">GEMINI_MODEL</code> (defaults to{" "}
                <code className="font-mono">gemini-3.5-flash-lite</code>), and{" "}
                <code className="font-mono">ALLOWED_ORIGINS</code> (comma-separated CORS origins).
              </p>
            </Panel>
          </section>

          {/* #limitations */}
          <section id="limitations" className="scroll-mt-24">
            <Panel className="p-5 sm:p-6">
              <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                Known limitations
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Explicit scope boundaries for this local security demonstration.
              </p>

              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                {LIMITATIONS.map((item) => {
                  const open = Boolean(expandedLimitations[item.id]);
                  return (
                    <div
                      key={item.id}
                      className="rounded-xl border p-4"
                      style={{
                        borderColor: open ? "var(--as-sage)" : "var(--as-border)",
                        backgroundColor: open ? "var(--as-stone)" : "var(--as-cream)",
                      }}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedLimitations((prev) => ({
                            ...prev,
                            [item.id]: !prev[item.id],
                          }))
                        }
                        aria-expanded={open}
                        className="flex w-full items-start justify-between gap-2 text-left"
                      >
                        <div>
                          <h3 className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                            {item.title}
                          </h3>
                          <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                            {item.summary}
                          </p>
                        </div>
                        <ChevronDown
                          className={`mt-1 h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                          style={{ color: "var(--as-olive)" }}
                          aria-hidden="true"
                        />
                      </button>
                      {open ? (
                        <p
                          className="mt-3 border-t pt-2.5 text-xs leading-relaxed"
                          style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                        >
                          {item.detail}
                        </p>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </Panel>
          </section>
        </div>
      </div>
    </div>
  );
}
