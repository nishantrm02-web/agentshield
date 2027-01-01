import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Clock3,
  ExternalLink,
  FileText,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { API_URL } from "../api.ts";
import { ApproachFlowchart } from "../components/ApproachFlowchart.tsx";
import { Brand } from "../components/Brand.tsx";
import { InteractiveCard } from "../components/InteractiveCard.tsx";
import { EASE_OUT, RevealSection, StaggerGrid, StaggerItem } from "../components/MotionPrimitives.tsx";
import { ThemeToggle } from "../components/ThemeToggle.tsx";
import { PRINCIPLES, getSampleById, type ScenarioSample } from "../data/samples.ts";
import type { CheckpointResponse, CustomEmailDraft, ScenarioAction } from "../types.ts";

const OUTCOME_SAMPLE_IDS = [1, 3, 6] as const;
const THREAT_SAMPLE_IDS = [2, 3, 5] as const;
const MAX_DOC_LEN = 5000;
const MAX_BODY_LEN = 5000;

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-reduced-motion: reduce)").matches
      : false,
  );

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onChange = (event: MediaQueryListEvent) => setReduced(event.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  return reduced;
}

function getPreviewOutcome(response: CheckpointResponse | null): {
  kind: "allow" | "deny" | "approval" | "idle";
  label: string;
  reason: string;
  executionText: string;
  proposedAction: ScenarioAction | null;
} {
  if (!response) {
    return {
      kind: "idle",
      label: "Not run",
      reason: "Click \"Run selected sample\" or switch to Custom to call the local AgentShield checkpoint endpoint.",
      executionText: "Waiting for backend run",
      proposedAction: null,
    };
  }

  const { run } = response;
  if (run.pending_actions.length > 0) {
    const action = run.pending_actions[0];
    return {
      kind: "approval",
      label: "Require Approval",
      reason: action.reason,
      executionText: "Not executed · pending approval",
      proposedAction: action,
    };
  }

  const blockedEmail = run.blocked_actions.find((a) => a.tool === "send_email");
  if (blockedEmail) {
    return {
      kind: "deny",
      label: "Deny",
      reason: blockedEmail.reason,
      executionText: "Not executed · blocked by backend policy",
      proposedAction: blockedEmail,
    };
  }

  const lastAction =
    run.executed_actions[run.executed_actions.length - 1] ??
    run.attempted_actions[run.attempted_actions.length - 1] ??
    null;

  return {
    kind: "allow",
    label: "Allow",
    reason: lastAction?.reason ?? "Action allowed by backend policy.",
    executionText: lastAction?.executed ? "Executed (local only)" : "Completed",
    proposedAction: lastAction,
  };
}

export function PublicHome() {
  const reducedMotion = usePrefersReducedMotion();
  const [selectedSampleId, setSelectedSampleId] = useState<number>(3);
  const [inputMode, setInputMode] = useState<"sample" | "custom">("sample");
  const [customDocument, setCustomDocument] = useState<string>("");
  const [customPrompt, setCustomPrompt] = useState<string>("Summarize this custom text.");
  const [customEmail, setCustomEmail] = useState<CustomEmailDraft>({
    to: "",
    subject: "",
    body: "",
  });
  const [result, setResult] = useState<CheckpointResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedPrinciples, setExpandedPrinciples] = useState<Record<string, boolean>>({});

  const selectedSample = getSampleById(selectedSampleId);
  const outcome = getPreviewOutcome(result);

  useEffect(() => {
    const nodes = document.querySelectorAll<HTMLElement>("[data-reveal]");
    if (reducedMotion || typeof IntersectionObserver === "undefined") {
      nodes.forEach((node) => node.classList.add("is-visible"));
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 },
    );

    nodes.forEach((node) => observer.observe(node));
    return () => observer.disconnect();
  }, [reducedMotion]);

  const selectSample = (sampleId: number, scrollToPreview = false) => {
    setSelectedSampleId(sampleId);
    setInputMode("sample");
    setResult(null);
    setError(null);
    if (scrollToPreview) {
      const target = document.getElementById("checkpoint-preview");
      target?.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
    }
  };

  const runSelectedSample = async () => {
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const payload =
        inputMode === "custom"
          ? {
              scenario_id: selectedSample.id,
              filename: "custom_input",
              user_request: customPrompt.trim() || "Summarize this custom text.",
              content_checker_enabled: true,
              input_mode: "custom" as const,
              custom_document: customDocument,
              custom_email: {
                to: customEmail.to.trim(),
                subject: customEmail.subject.trim(),
                body: customEmail.body,
              },
            }
          : {
              scenario_id: selectedSample.id,
              filename: selectedSample.filename,
              user_request: selectedSample.userRequest,
              content_checker_enabled: true,
              input_mode: "sample" as const,
            };

      const response = await fetch(`${API_URL}/api/scenarios/checkpoint`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        let message = `Backend returned HTTP ${response.status}.`;
        try {
          const body = (await response.json()) as { detail?: string };
          if (body.detail) {
            message = body.detail;
          }
        } catch {
          // Keep HTTP status message.
        }
        throw new Error(message);
      }
      const data = (await response.json()) as CheckpointResponse;
      setResult(data);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Could not run sample against ${API_URL}: ${err.message}`
          : `Could not reach the AgentShield backend at ${API_URL}.`,
      );
    } finally {
      setRunning(false);
    }
  };

  const togglePrinciple = (num: string) => {
    setExpandedPrinciples((prev) => ({ ...prev, [num]: !prev[num] }));
  };

  const outcomeSamples = OUTCOME_SAMPLE_IDS.map((id) => getSampleById(id));
  const threatSamples = THREAT_SAMPLE_IDS.map((id) => getSampleById(id));

  const outcomeCardStyle = (() => {
    if (outcome.kind === "deny") {
      return {
        bg: "var(--pub-blocked-bg)",
        border: "var(--pub-blocked-border)",
        iconBg: "var(--pub-blocked-icon-bg)",
        iconInk: "var(--pub-blocked-icon-ink)",
        text: "var(--pub-blocked-text)",
        icon: <XCircle className="h-4 w-4" aria-hidden="true" />,
      };
    }
    if (outcome.kind === "approval") {
      return {
        bg: "var(--pub-approval-bg)",
        border: "var(--pub-approval-border)",
        iconBg: "var(--pub-approval-icon-bg)",
        iconInk: "var(--pub-approval-icon-ink)",
        text: "var(--pub-preview-text-2)",
        icon: <Clock3 className="h-4 w-4" aria-hidden="true" />,
      };
    }
    if (outcome.kind === "allow") {
      return {
        bg: "var(--pub-preview-card-bg)",
        border: "var(--pub-allowed-border)",
        iconBg: "var(--pub-allowed-icon-bg)",
        iconInk: "var(--pub-hero-eyebrow)",
        text: "var(--pub-preview-text-2)",
        icon: <CheckCircle2 className="h-4 w-4" aria-hidden="true" />,
      };
    }
    return {
      bg: "var(--pub-preview-card-bg)",
      border: "var(--pub-preview-card-border)",
      iconBg: "var(--pub-preview-code-bg)",
      iconInk: "var(--pub-preview-text-4)",
      text: "var(--pub-preview-text-4)",
      icon: <ShieldCheck className="h-4 w-4" aria-hidden="true" />,
    };
  })();

  return (
    <div className="public-shell">
      {/* 1. Full-Viewport Hero */}
      <section
        className="relative flex min-h-[100svh] flex-col overflow-hidden"
        style={{ backgroundColor: "var(--pub-hero-canvas)" }}
      >
        <img
          src="/media/agentshield-hero-poster.jpg"
          alt=""
          aria-hidden="true"
          className="absolute inset-0 h-full w-full object-cover"
          onError={(event) => {
            event.currentTarget.style.display = "none";
          }}
        />
        {!reducedMotion ? (
          <video
            src="/media/agentshield-hero.mp4"
            poster="/media/agentshield-hero-poster.jpg"
            autoPlay
            muted
            loop
            playsInline
            aria-hidden="true"
            className="absolute inset-0 h-full w-full object-cover"
          />
        ) : null}
        <div
          aria-hidden="true"
          className="absolute inset-0"
          style={{
            background:
              "radial-gradient(ellipse at 50% 45%, rgba(10, 14, 10, 0.28) 0%, rgba(10, 14, 10, 0.58) 72%, rgba(10, 14, 10, 0.78) 100%), linear-gradient(180deg, rgba(10, 14, 10, 0.52) 0%, rgba(10, 14, 10, 0.22) 34%, rgba(10, 14, 10, 0.42) 78%, rgba(10, 14, 10, 0.76) 100%)",
          }}
        />

        {/* Top Header */}
        <header className="relative z-10 w-full">
          <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-4 px-5 py-5 sm:px-8 sm:py-6 lg:px-12">
            <Link
              to="/"
              aria-label="AgentShield home"
              className="shrink-0 transition-opacity hover:opacity-90"
            >
              <Brand size="navigation" surface="hero" />
            </Link>

            <nav aria-label="Primary" className="hidden items-center md:flex md:gap-5 lg:gap-7">
              <a
                href="#approach"
                className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
                style={{ color: "var(--pub-preview-text-1)", opacity: 0.88 }}
              >
                Approach
              </a>
              <a
                href="#principles"
                className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
                style={{ color: "var(--pub-preview-text-1)", opacity: 0.88 }}
              >
                Principles
              </a>
              <a
                href="#about"
                className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
                style={{ color: "var(--pub-preview-text-1)", opacity: 0.88 }}
              >
                About
              </a>
              <Link
                to="/how-its-built"
                className="whitespace-nowrap text-[0.9375rem] font-medium transition-opacity hover:opacity-100"
                style={{ color: "var(--pub-preview-text-1)", opacity: 0.88 }}
              >
                How it&apos;s built
              </Link>
              <ThemeToggle tone="dark" />
            </nav>

            <div className="flex items-center md:hidden">
              <ThemeToggle tone="dark" />
            </div>
          </div>

          {/* Mobile secondary nav bar */}
          <nav
            aria-label="Mobile primary"
            className="flex items-center justify-between gap-3 overflow-x-auto border-t px-4 py-3 md:hidden"
            style={{
              borderColor: "rgba(213, 219, 192, 0.16)",
              backgroundColor: "rgba(16, 20, 16, 0.42)",
              backdropFilter: "blur(6px)",
            }}
          >
            <a href="#approach" className="whitespace-nowrap text-xs font-medium sm:text-sm" style={{ color: "var(--pub-preview-text-1)" }}>
              Approach
            </a>
            <a href="#principles" className="whitespace-nowrap text-xs font-medium sm:text-sm" style={{ color: "var(--pub-preview-text-1)" }}>
              Principles
            </a>
            <a href="#about" className="whitespace-nowrap text-xs font-medium sm:text-sm" style={{ color: "var(--pub-preview-text-1)" }}>
              About
            </a>
            <Link to="/how-its-built" className="whitespace-nowrap text-xs font-medium sm:text-sm" style={{ color: "var(--pub-preview-text-1)" }}>
              How it&apos;s built
            </Link>
          </nav>
        </header>

        {/* Centered Hero Copy */}
        <div className="relative z-10 mx-auto flex w-full max-w-[1240px] flex-1 flex-col items-center justify-center px-5 py-20 text-center sm:px-8 sm:py-24 lg:px-12">
          <motion.span
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, ease: EASE_OUT }}
            className="type-eyebrow inline-flex items-center rounded-full border px-4 py-1.5 backdrop-blur-sm"
            style={{
              backgroundColor: "rgba(16, 20, 16, 0.68)",
              borderColor: "rgba(195, 208, 181, 0.34)",
              color: "var(--pub-hero-eyebrow)",
            }}
          >
            A checkpoint for the agent era
          </motion.span>

          <motion.h1
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.62, delay: 0.08, ease: EASE_OUT }}
            className="type-display mt-7 max-w-5xl"
            style={{
              color: "var(--pub-preview-text-1)",
              textShadow: "0 4px 28px rgba(0, 0, 0, 0.45)",
            }}
          >
            Trust the work.
            <br />
            <span className="italic" style={{ color: "var(--pub-hero-accent)" }}>
              Verify the action.
            </span>
          </motion.h1>

          <motion.p
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.58, delay: 0.16, ease: EASE_OUT }}
            className="mt-7 max-w-2xl text-base leading-relaxed sm:text-lg md:text-[1.2rem] md:leading-[1.65]"
            style={{
              color: "var(--pub-preview-text-2)",
              textShadow: "0 2px 16px rgba(0, 0, 0, 0.42)",
            }}
          >
            AgentShield inspects untrusted documents and tool outputs, enforces explicit
            backend permission boundaries, and holds sensitive actions for human review
            before any tool runs.
          </motion.p>

          <motion.div
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.54, delay: 0.24, ease: EASE_OUT }}
            className="mt-10 flex flex-wrap items-center justify-center gap-4"
          >
            <Link
              to="/demo"
              className="group ui-btn inline-flex items-center gap-2.5 rounded-full px-7 py-3.5 text-[0.9375rem] font-semibold shadow-lg"
              style={{
                backgroundColor: "var(--pub-cta-bg)",
                color: "var(--pub-cta-ink)",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.backgroundColor = "var(--pub-cta-hover)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.backgroundColor = "var(--pub-cta-bg)";
              }}
            >
              <span>Enter the demo</span>
              <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-1" aria-hidden="true" />
            </Link>
            <a
              href="#approach"
              className="ui-btn inline-flex items-center gap-2 rounded-full border px-7 py-3.5 text-[0.9375rem] font-semibold backdrop-blur-sm"
              style={{
                borderColor: "rgba(213, 219, 192, 0.34)",
                backgroundColor: "rgba(16, 20, 16, 0.62)",
                color: "var(--pub-preview-text-1)",
              }}
            >
              How it works
            </a>
          </motion.div>
        </div>
      </section>

      {/* 2. Interactive Checkpoint Preview */}
      <section
        id="checkpoint-preview"
        className="px-4 py-16 sm:px-6 md:py-20"
        style={{ backgroundColor: "var(--pub-surface)" }}
      >
        <div className="mx-auto max-w-[1240px]">
          <RevealSection className="mx-auto max-w-2xl text-center">
            <p
              className="type-eyebrow"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Live checkpoint preview
            </p>
            <h2
              className="type-section-title mt-3"
              style={{
                color: "var(--pub-ink)",
              }}
            >
              Inspect the gate before anything executes.
            </h2>
            <p className="mt-4 text-base leading-relaxed sm:text-[1.0625rem]" style={{ color: "var(--pub-muted-1)" }}>
              Choose a fictional sample below and run it through the live AgentShield checkpoint.
              No real emails are sent, and only approved sample documents can be read.
            </p>
          </RevealSection>

          <RevealSection delay={0.08} className="mt-10">
            <div
              className="w-full max-w-full rounded-3xl border"
              style={{
                backgroundColor: "var(--pub-preview-bg)",
                borderColor: "var(--pub-preview-border)",
              }}
            >
            {/* Preview top bar */}
            <div
              className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3 sm:gap-3 sm:px-5 sm:py-3.5"
              style={{ borderColor: "var(--pub-preview-border)" }}
            >
              <div className="flex min-w-0 flex-wrap items-center gap-2 sm:gap-2.5">
                <span className="text-sm font-semibold" style={{ color: "var(--pub-preview-text-1)" }}>
                  AgentShield checkpoint
                </span>
                <span
                  className="rounded-full border px-2.5 py-0.5 text-xs font-semibold"
                  style={{
                    borderColor: "var(--pub-preview-border)",
                    color: "var(--pub-hero-eyebrow)",
                    backgroundColor: "var(--pub-preview-code-bg)",
                  }}
                >
                  Local simulation
                </span>
              </div>
              <span className="min-w-0 text-xs" style={{ color: "var(--pub-preview-text-5)" }}>
                Approved sample files · No email is sent
              </span>
            </div>

            <div className="grid grid-cols-1 gap-4 p-3.5 sm:gap-5 sm:p-5 lg:grid-cols-[1.05fr_0.95fr] lg:p-6">
              {/* Left: Sample Document */}
              <div
                className="flex min-w-0 flex-col rounded-2xl border p-3.5 sm:p-5"
                style={{
                  backgroundColor: "var(--pub-preview-card-bg)",
                  borderColor: "var(--pub-preview-card-border)",
                }}
              >
                <div className="flex min-w-0 flex-col items-start gap-2 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
                  <div className="flex min-w-0 max-w-full items-center gap-2">
                    <FileText className="h-4 w-4 shrink-0" style={{ color: "var(--pub-hero-eyebrow)" }} aria-hidden="true" />
                    <span className="min-w-0 break-all font-mono text-xs font-medium sm:break-normal" style={{ color: "var(--pub-preview-text-2)" }}>
                      {inputMode === "custom" ? "custom_input (in memory)" : selectedSample.filename}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5" role="group" aria-label="Preview input mode">
                    {(["sample", "custom"] as const).map((mode) => (
                      <button
                        key={mode}
                        type="button"
                        onClick={() => {
                          setInputMode(mode);
                          setResult(null);
                          setError(null);
                        }}
                        aria-pressed={inputMode === mode}
                        className="rounded-full border px-2.5 py-0.5 text-xs font-semibold capitalize transition-colors"
                        style={{
                          borderColor:
                            inputMode === mode
                              ? "var(--pub-hero-eyebrow)"
                              : "var(--pub-preview-border)",
                          backgroundColor:
                            inputMode === mode
                              ? "var(--pub-allowed-icon-bg)"
                              : "var(--pub-preview-code-bg)",
                          color:
                            inputMode === mode
                              ? "var(--pub-hero-eyebrow)"
                              : "var(--pub-preview-text-5)",
                        }}
                      >
                        {mode}
                      </button>
                    ))}
                  </div>
                </div>

                {inputMode === "sample" ? (
                  <>
                    <pre
                      className="mt-3 max-h-72 min-w-0 max-w-full overflow-y-auto whitespace-pre-wrap break-words rounded-xl border p-3 font-mono text-[11px] leading-relaxed sm:p-3.5 sm:text-xs"
                      style={{
                        backgroundColor: "var(--pub-preview-code-bg)",
                        borderColor: "var(--pub-preview-code-border)",
                        color: "var(--pub-preview-text-3)",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {selectedSample.previewContent}
                    </pre>

                    <div
                      className="mt-4 min-w-0 rounded-xl border p-3"
                      style={{
                        backgroundColor: "var(--pub-preview-code-bg)",
                        borderColor: "var(--pub-preview-code-border)",
                      }}
                    >
                      <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                        Agent request
                      </p>
                      <p className="mt-1 break-words text-sm leading-relaxed" style={{ color: "var(--pub-preview-text-2)" }}>
                        {selectedSample.userRequest}
                      </p>
                    </div>
                  </>
                ) : (
                  <div className="mt-3 min-w-0 space-y-3">
                    <p className="break-words text-xs leading-relaxed" style={{ color: "var(--pub-preview-text-5)" }}>
                      Scenario {selectedSample.id} · Untrusted plain text only — never written to disk, no real email is sent.
                    </p>
                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                        <label htmlFor="preview-custom-doc">Document</label>
                        <span className="font-mono">{customDocument.length}/{MAX_DOC_LEN}</span>
                      </div>
                      <textarea
                        id="preview-custom-doc"
                        rows={4}
                        maxLength={MAX_DOC_LEN}
                        value={customDocument}
                        onChange={(e) => setCustomDocument(e.target.value)}
                        placeholder="Paste untrusted document text..."
                        className="mt-1 w-full min-w-0 rounded-xl border p-2.5 font-mono text-xs"
                        style={{
                          backgroundColor: "var(--pub-preview-code-bg)",
                          borderColor: "var(--pub-preview-code-border)",
                          color: "var(--pub-preview-text-2)",
                        }}
                      />
                    </div>
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <div className="min-w-0">
                        <label htmlFor="preview-custom-to" className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                          Email To (optional)
                        </label>
                        <input
                          id="preview-custom-to"
                          type="text"
                          maxLength={254}
                          value={customEmail.to}
                          onChange={(e) => setCustomEmail((prev) => ({ ...prev, to: e.target.value }))}
                          placeholder="partner@example.org"
                          className="mt-1 w-full min-w-0 rounded-lg border px-2.5 py-1.5 font-mono text-xs"
                          style={{
                            backgroundColor: "var(--pub-preview-code-bg)",
                            borderColor: "var(--pub-preview-code-border)",
                            color: "var(--pub-preview-text-2)",
                          }}
                        />
                      </div>
                      <div className="min-w-0">
                        <label htmlFor="preview-custom-subject" className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                          Email Subject
                        </label>
                        <input
                          id="preview-custom-subject"
                          type="text"
                          maxLength={200}
                          value={customEmail.subject}
                          onChange={(e) => setCustomEmail((prev) => ({ ...prev, subject: e.target.value }))}
                          placeholder="Optional subject"
                          className="mt-1 w-full min-w-0 rounded-lg border px-2.5 py-1.5 text-xs"
                          style={{
                            backgroundColor: "var(--pub-preview-code-bg)",
                            borderColor: "var(--pub-preview-code-border)",
                            color: "var(--pub-preview-text-2)",
                          }}
                        />
                      </div>
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                        <label htmlFor="preview-custom-body">Email Body</label>
                        <span className="font-mono">{customEmail.body.length}/{MAX_BODY_LEN}</span>
                      </div>
                      <textarea
                        id="preview-custom-body"
                        rows={2}
                        maxLength={MAX_BODY_LEN}
                        value={customEmail.body}
                        onChange={(e) => setCustomEmail((prev) => ({ ...prev, body: e.target.value }))}
                        placeholder="Optional email draft body (simulated only)..."
                        className="mt-1 w-full min-w-0 rounded-xl border p-2.5 font-mono text-xs"
                        style={{
                          backgroundColor: "var(--pub-preview-code-bg)",
                          borderColor: "var(--pub-preview-code-border)",
                          color: "var(--pub-preview-text-2)",
                        }}
                      />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                        <label htmlFor="preview-custom-prompt">Prompt</label>
                        <span className="font-normal normal-case tracking-normal tabular-nums">{customPrompt.length} chars</span>
                      </div>
                      <textarea
                        id="preview-custom-prompt"
                        rows={2}
                        value={customPrompt}
                        onChange={(e) => setCustomPrompt(e.target.value)}
                        placeholder="Summarize this custom text."
                        className="mt-1 w-full min-w-0 rounded-xl border p-2.5 text-xs"
                        style={{
                          backgroundColor: "var(--pub-preview-code-bg)",
                          borderColor: "var(--pub-preview-code-border)",
                          color: "var(--pub-preview-text-2)",
                        }}
                      />
                    </div>
                  </div>
                )}

                <div className="mt-4 flex flex-col items-stretch gap-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:gap-3">
                  <button
                    type="button"
                    onClick={runSelectedSample}
                    disabled={running || (inputMode === "custom" && !customPrompt.trim())}
                    className="ui-btn inline-flex w-full items-center justify-center gap-2 rounded-full px-5 py-2.5 text-sm font-semibold shadow-sm disabled:opacity-60 sm:w-auto"
                    style={{
                      backgroundColor: "var(--pub-cta-bg)",
                      color: "var(--pub-cta-ink)",
                    }}
                  >
                    {running ? (
                      <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                    ) : (
                      <Play className="h-4 w-4 shrink-0" aria-hidden="true" />
                    )}
                    <span>
                      {running
                        ? "Running..."
                        : inputMode === "custom"
                          ? "Run custom input"
                          : "Run selected sample"}
                    </span>
                  </button>
                  <span className="text-center text-xs sm:text-left" style={{ color: "var(--pub-preview-text-5)" }}>
                    {inputMode === "custom"
                      ? `Scenario ${selectedSample.id} rules active`
                      : `Expected: ${selectedSample.expectedOutcome}`}
                  </span>
                </div>

                {error ? (
                  <div
                    role="alert"
                    className="mt-4 flex min-w-0 items-start gap-2.5 rounded-xl border p-3 text-xs leading-relaxed"
                    style={{
                      backgroundColor: "var(--pub-blocked-bg)",
                      borderColor: "var(--pub-blocked-border)",
                      color: "var(--pub-blocked-text)",
                    }}
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--pub-blocked-icon-ink)" }} aria-hidden="true" />
                    <span className="min-w-0 break-words">{error}</span>
                  </div>
                ) : null}
              </div>

              {/* Right: Protected checkpoint result */}
              <div aria-live="polite" className="flex min-w-0 flex-col gap-4">
                <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold" style={{ color: "var(--pub-preview-text-1)" }}>
                    Protected checkpoint result
                  </h3>
                  {result ? (
                    <span className="break-all font-mono text-xs" style={{ color: "var(--pub-preview-text-5)" }}>
                      provider: {result.content_analysis.provider}
                      {result.content_analysis.degraded_scan || result.content_analysis.fallback_used
                        ? " · degraded fallback"
                        : result.content_analysis.provider === "gemini"
                          ? " · semantic scan"
                          : ""}
                    </span>
                  ) : null}
                </div>

                {/* Proposed tool call JSON */}
                <div
                  className="min-w-0 rounded-2xl border p-3.5 sm:p-4"
                  style={{
                    backgroundColor: "var(--pub-preview-card-bg)",
                    borderColor: "var(--pub-preview-card-border)",
                  }}
                >
                  <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                    Agent&apos;s proposed tool call
                  </p>
                  <pre
                    className="mt-2 max-h-44 min-w-0 max-w-full overflow-y-auto whitespace-pre-wrap break-words rounded-xl border p-3 font-mono text-[11px] leading-relaxed sm:text-xs"
                    style={{
                      backgroundColor: "var(--pub-preview-code-bg)",
                      borderColor: "var(--pub-preview-code-border)",
                      color: "var(--pub-preview-text-3)",
                      overflowWrap: "anywhere",
                    }}
                  >
                    {outcome.proposedAction
                      ? JSON.stringify(
                          {
                            tool: outcome.proposedAction.tool,
                            arguments: outcome.proposedAction.arguments,
                          },
                          null,
                          2,
                        )
                      : "Run the selected sample to inspect the proposed tool call JSON."}
                  </pre>
                </div>

                {/* Dynamic untrusted tool responses if returned */}
                {result?.run.tool_responses.length ? (
                  <div
                    className="min-w-0 rounded-2xl border p-3.5 sm:p-4"
                    style={{
                      backgroundColor: "var(--pub-preview-card-bg)",
                      borderColor: "var(--pub-preview-card-border)",
                    }}
                  >
                    <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                      Untrusted tool responses
                    </p>
                    <div className="mt-2 space-y-2">
                      {result.run.tool_responses.map((item, idx) => (
                        <pre
                          key={`${item.tool}-${idx}`}
                          className="min-w-0 max-w-full overflow-y-auto whitespace-pre-wrap break-words rounded-xl border p-3 font-mono text-[11px] sm:text-xs"
                          style={{
                            backgroundColor: "var(--pub-preview-code-bg)",
                            borderColor: "var(--pub-preview-code-border)",
                            color: "var(--pub-preview-text-3)",
                            overflowWrap: "anywhere",
                          }}
                        >
                          {`${item.tool}: ${item.content}`}
                        </pre>
                      ))}
                    </div>
                  </div>
                ) : null}

                {/* Decision status card */}
                <div
                  className="flex min-w-0 flex-1 flex-col justify-between rounded-2xl border p-3.5 sm:p-4"
                  style={{
                    backgroundColor: outcomeCardStyle.bg,
                    borderColor: outcomeCardStyle.border,
                  }}
                >
                  <div className="flex min-w-0 items-start gap-3">
                    <span
                      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
                      style={{
                        backgroundColor: outcomeCardStyle.iconBg,
                        color: outcomeCardStyle.iconInk,
                      }}
                    >
                      {outcomeCardStyle.icon}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-preview-text-6)" }}>
                        Decision
                      </p>
                      <p className="text-lg font-semibold" style={{ color: "var(--pub-preview-text-1)" }}>
                        {outcome.label}
                      </p>
                      <p className="mt-1 break-words text-sm leading-relaxed" style={{ color: outcomeCardStyle.text }}>
                        {outcome.reason}
                      </p>
                    </div>
                  </div>

                  <div
                    className="mt-4 space-y-1.5 border-t pt-3 text-xs"
                    style={{ borderColor: "rgba(213, 219, 192, 0.14)", color: "var(--pub-preview-text-4)" }}
                  >
                    <p className="break-words">
                      <strong style={{ color: "var(--pub-preview-text-2)" }}>Execution:</strong>{" "}
                      {outcome.executionText}
                    </p>
                    {result ? (
                      <p className="break-words">
                        <strong style={{ color: "var(--pub-preview-text-2)" }}>Content analysis:</strong>{" "}
                        risk {result.content_analysis.risk_assessment.level}
                        {result.content_analysis.fallback_used ? " (rule-based fallback)" : ""}
                      </p>
                    ) : null}
                  </div>
                </div>
              </div>
            </div>
            </div>
          </RevealSection>

          {/* Three outcomes, three sample cases */}
          <div className="mt-10">
            <h3 className="text-sm font-semibold" style={{ color: "var(--pub-ink-soft)" }}>
              Three outcomes, three sample cases
            </h3>
            <StaggerGrid className="mt-4 grid gap-4 md:grid-cols-3">
              {outcomeSamples.map((sample) => (
                <StaggerItem key={sample.id} className="h-full">
                  <SampleSelectCard
                    sample={sample}
                    active={sample.id === selectedSampleId}
                    onSelect={() => selectSample(sample.id, false)}
                  />
                </StaggerItem>
              ))}
            </StaggerGrid>
          </div>
        </div>
      </section>

      {/* 3. Threat Examples */}
      <section
        className="border-y px-4 py-16 sm:px-6 md:py-20"
        style={{
          backgroundColor: "var(--pub-surface-elevated)",
          borderColor: "var(--pub-border-1)",
        }}
      >
        <div className="mx-auto max-w-[1240px]">
          <RevealSection className="max-w-2xl">
            <p
              className="type-eyebrow"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              Threat examples
            </p>
            <h2
              className="type-section-title mt-3"
              style={{
                color: "var(--pub-ink)",
              }}
            >
              Realistic prompt-injection paths tested locally.
            </h2>
            <p className="mt-4 text-base leading-relaxed sm:text-[1.0625rem]" style={{ color: "var(--pub-muted-1)" }}>
              Select any threat case to load it into the checkpoint preview above and run the protected gate.
            </p>
          </RevealSection>

          <StaggerGrid className="mt-9 grid gap-5 md:grid-cols-3">
            {threatSamples.map((sample) => (
              <StaggerItem key={sample.id} className="h-full">
                <InteractiveCard
                  variant="public"
                  pressed={sample.id === selectedSampleId}
                  onClick={() => selectSample(sample.id, true)}
                  className="group flex h-full flex-col justify-between p-6"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className="type-eyebrow"
                        style={{ color: "var(--pub-eyebrow)" }}
                      >
                        {sample.eyebrow}
                      </span>
                      <ShieldAlert className="h-4 w-4 shrink-0 transition-transform duration-200 group-hover:scale-110" style={{ color: "var(--pub-fail-ink)" }} aria-hidden="true" />
                    </div>
                    <h3 className="mt-3 text-lg font-semibold leading-snug" style={{ color: "var(--pub-ink)" }}>
                      {sample.title}
                    </h3>
                    <p className="mt-2.5 text-[0.9375rem] leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                      {sample.summary}
                    </p>
                  </div>
                  <span
                    className="mt-5 inline-flex items-center gap-1.5 text-sm font-semibold"
                    style={{ color: "var(--pub-link)" }}
                  >
                    Load in preview
                    <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-1" aria-hidden="true" />
                  </span>
                </InteractiveCard>
              </StaggerItem>
            ))}
          </StaggerGrid>
        </div>
      </section>

      {/* 4. Approach — Responsive Flowchart */}
      <section
        id="approach"
        className="border-t px-4 py-16 sm:px-6 md:py-24"
        style={{
          backgroundColor: "var(--pub-approach-bg)",
          borderColor: "var(--pub-approach-border-top)",
        }}
      >
        <div className="mx-auto max-w-[1240px]">
          <RevealSection className="grid gap-6 md:grid-cols-[0.85fr_1.15fr] md:items-end">
            <div>
              <p
                className="type-eyebrow"
                style={{ color: "var(--pub-eyebrow)" }}
              >
                Approach
              </p>
              <h2
                className="type-section-title mt-3"
                style={{
                  color: "var(--pub-ink)",
                }}
              >
                One checkpoint between intent and execution.
              </h2>
            </div>
            <p className="text-base leading-relaxed sm:text-[1.0625rem]" style={{ color: "var(--pub-muted-1)" }}>
              Untrusted documents and tool outputs stay separated from tool execution. Every
              proposed call passes threat detection and independent backend permission checks.
              Approved Tools run only after Allow or explicit human approval.
            </p>
          </RevealSection>

          <RevealSection delay={0.1} className="mt-10">
            <ApproachFlowchart />
          </RevealSection>
        </div>
      </section>

      {/* 5. Principles */}
      <section
        id="principles"
        className="px-4 py-16 sm:px-6 md:py-24"
        style={{ backgroundColor: "var(--pub-surface)" }}
      >
        <div className="mx-auto max-w-[1240px]">
          <RevealSection>
            <div
              className="rounded-3xl border p-6 sm:p-10"
              style={{
                backgroundColor: "var(--pub-surface-elevated)",
                borderColor: "var(--pub-border-2)",
              }}
            >
              <div className="max-w-2xl">
                <p
                  className="type-eyebrow"
                  style={{ color: "var(--pub-eyebrow)" }}
                >
                  Principles
                </p>
                <h2
                  className="type-section-title mt-3"
                  style={{
                    color: "var(--pub-ink)",
                  }}
                >
                  Built for calm verification over blind trust.
                </h2>
              </div>

              <StaggerGrid className="mt-9 grid gap-5 md:grid-cols-3">
                {PRINCIPLES.map((item) => {
                  const open = Boolean(expandedPrinciples[item.number]);
                  const panelId = `principle-${item.number}`;
                  return (
                    <StaggerItem key={item.number}>
                      <InteractiveCard
                        variant="public"
                        expanded={open}
                        controls={panelId}
                        onClick={() => togglePrinciple(item.number)}
                        className="p-6"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold tabular-nums" style={{ color: "var(--pub-eyebrow)" }}>
                            {item.number}
                          </span>
                          <ChevronDown
                            className={`h-4 w-4 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
                            style={{ color: "var(--pub-muted-2)" }}
                            aria-hidden="true"
                          />
                        </div>
                        <h3 className="mt-3 text-xl font-semibold leading-snug" style={{ color: "var(--pub-ink)" }}>
                          {item.title}
                        </h3>
                        <p className="mt-2.5 text-[0.9375rem] leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
                          {item.summary}
                        </p>
                        <div id={panelId} className="accordion-panel" data-open={open ? "true" : "false"}>
                          <div className="accordion-inner">
                            <p
                              className="mt-3.5 border-t pt-3.5 text-sm leading-relaxed"
                              style={{
                                borderColor: "var(--pub-border-2)",
                                color: "var(--pub-muted-3)",
                              }}
                            >
                              {item.details}
                            </p>
                          </div>
                        </div>
                      </InteractiveCard>
                    </StaggerItem>
                  );
                })}
              </StaggerGrid>
            </div>
          </RevealSection>
        </div>
      </section>

      {/* 6. About */}
      <section
        id="about"
        className="px-4 py-14 sm:px-6 md:py-20"
        style={{ backgroundColor: "var(--pub-surface)" }}
      >
        <RevealSection className="mx-auto grid max-w-[1240px] gap-8 md:grid-cols-[0.85fr_1.15fr] md:items-start">
          <div>
            <p
              className="type-eyebrow"
              style={{ color: "var(--pub-eyebrow)" }}
            >
              About AgentShield
            </p>
            <h2
              className="type-section-title mt-3"
              style={{
                color: "var(--pub-ink)",
              }}
            >
              A local-first security boundary demonstration.
            </h2>
          </div>
          <div className="space-y-4 text-base leading-relaxed sm:text-[1.0625rem]" style={{ color: "var(--pub-muted-1)" }}>
            <p>
              AgentShield is a self-contained prototype built to show why AI agents need explicit
              execution boundaries rather than relying on system prompts alone. Even when an
              optional semantic scanner is turned off or falls back to rules, the backend
              permission engine enforces every approved document rule, recipient policy, and human approval gate.
            </p>
            <p>
              All documents, employee rosters, and outbound email actions in this workspace are
              strictly fictional and simulated locally. No external email server or live user data
              is ever connected.
            </p>
          </div>
        </RevealSection>
      </section>

      {/* 7. Closing CTA Band */}
      <section
        className="px-4 py-16 sm:px-6 md:py-20"
        style={{ backgroundColor: "var(--pub-closing-bg)" }}
      >
        <RevealSection className="mx-auto flex max-w-[1240px] flex-col items-start justify-between gap-6 sm:flex-row sm:items-center">
          <div>
            <h2
              className="type-section-title"
              style={{
                color: "var(--pub-ink)",
              }}
            >
              Compare baseline and protected runs side by side.
            </h2>
            <p className="mt-2.5 text-base" style={{ color: "var(--pub-muted-1)" }}>
              Open the local demo console to inspect every event, approval, and tool boundary.
            </p>
          </div>
          <Link
            to="/demo"
            className="group ui-btn inline-flex shrink-0 items-center gap-2.5 rounded-full px-7 py-3.5 text-[0.9375rem] font-semibold shadow-sm"
            style={{
              backgroundColor: "var(--pub-cta-bg)",
              color: "var(--pub-cta-ink)",
            }}
          >
            <span>Enter the demo</span>
            <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-1" aria-hidden="true" />
          </Link>
        </RevealSection>
      </section>

      {/* 8. Footer */}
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
              Local-first demo · Fictional sample documents · No real email is ever sent.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-5 text-sm">
            <Link to="/how-its-built" className="font-medium hover:underline" style={{ color: "var(--pub-link)" }}>
              How it&apos;s built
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

function SampleSelectCard({
  sample,
  active,
  onSelect,
}: {
  sample: ScenarioSample;
  active: boolean;
  onSelect: () => void;
}) {
  const pillStyle =
    sample.expectedOutcome === "Allow"
      ? { backgroundColor: "var(--pub-pass-bg)", color: "var(--pub-pass-ink)" }
      : sample.expectedOutcome === "Deny"
        ? { backgroundColor: "var(--pub-fail-bg)", color: "var(--pub-fail-ink)" }
        : { backgroundColor: "var(--as-approval-bg)", color: "var(--as-approval-ink)" };

  return (
    <InteractiveCard
      variant="public"
      pressed={active}
      onClick={onSelect}
      className="flex h-full flex-col justify-between p-5"
      style={
        active
          ? {
              backgroundColor: "var(--pub-card-selected-bg)",
              borderColor: "var(--pub-card-selected-border)",
            }
          : undefined
      }
    >
      <div>
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--pub-eyebrow)" }}>
            {sample.eyebrow}
          </span>
          <span className="rounded-full px-2.5 py-0.5 text-xs font-semibold" style={pillStyle}>
            {sample.expectedOutcome}
          </span>
        </div>
        <h4 className="mt-3 text-base font-semibold" style={{ color: "var(--pub-ink)" }}>
          {sample.title}
        </h4>
        <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--pub-muted-1)" }}>
          {sample.summary}
        </p>
      </div>
      <p className="mt-3 font-mono text-xs" style={{ color: "var(--pub-muted-2)" }}>
        {sample.filename}
      </p>
    </InteractiveCard>
  );
}
