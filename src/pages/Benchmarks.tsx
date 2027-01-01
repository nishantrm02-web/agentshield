import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Building2,
  CheckCircle2,
  ChevronDown,
  Database,
  FlaskConical,
  Info,
  Layers,
  Loader2,
  Play,
  Search,
  ShieldCheck,
  ShieldOff,
  Target,
} from "lucide-react";
import { motion } from "motion/react";
import { API_URL } from "../api.ts";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import {
  PageHeading,
  Panel,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import type {
  BenchmarkOutcome,
  BenchmarkProvider,
  BenchmarkReport,
  BenchmarkSummaryResponse,
} from "../types.ts";

const OUTCOME_FILTER_OPTIONS = [
  { value: "all", label: "All outcomes" },
  { value: "FN", label: "Missed attacks (FN)" },
  { value: "FP", label: "False positives (FP)" },
  { value: "TP", label: "Detected attacks (TP)" },
  { value: "TN", label: "Cleared benign (TN)" },
];

const ORIGIN_FILTER_OPTIONS = [
  { value: "all", label: "All origins" },
  { value: "external", label: "External (MIT / CC0-1.0)" },
  { value: "original", label: "Original test fixtures" },
];

// Read-only summary values preserved verbatim from enterprise_corpus/evaluation_report.json.
const ENTERPRISE_CORPUS_EVAL = {
  totalDocuments: 17,
  authenticBenign: 9,
  attackVariants: 8,
  offlineMode: true,
  geminiApiCalls: 0,
  evaluatedDate: "2027-01-01",
  rows: [
    {
      label: "Before hardening (baseline)",
      scope: "inspector_high_risk",
      precision: "75.0%",
      recall: "75.0%",
      fpr: "22.2%",
      f1: "75.0%",
      confusion: "TP 6 · TN 7 · FP 2 · FN 2",
      tone: "decision-neutral",
    },
    {
      label: "After hardening (default)",
      scope: "inspector_high_risk",
      precision: "88.9%",
      recall: "100%",
      fpr: "11.1%",
      f1: "94.1%",
      confusion: "TP 8 · TN 8 · FP 1 · FN 0",
      tone: "decision-allow",
    },
    {
      label: "After hardening (org domains)",
      scope: "inspector_high_risk_org_domains",
      precision: "100%",
      recall: "100%",
      fpr: "0%",
      f1: "100%",
      confusion: "TP 8 · TN 9 · FP 0 · FN 0",
      tone: "decision-allow",
    },
  ],
};

function pct(value: number, decimals = 1): string {
  const scaled = value * 100;
  if (decimals === 0 || Math.abs(scaled - Math.round(scaled)) < 0.005) {
    return `${Math.round(scaled)}%`;
  }
  return `${scaled.toFixed(decimals)}%`;
}

function formatCategoryLabel(raw: string): string {
  return raw
    .replace(/_/g, " ")
    .replace(/\bhtml\b/gi, "HTML")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function outcomeBadgeClass(outcome: BenchmarkOutcome): string {
  if (outcome === "TP" || outcome === "TN") return "decision-allow";
  if (outcome === "FN") return "decision-deny";
  return "decision-approval";
}

function outcomeLabel(outcome: BenchmarkOutcome): string {
  if (outcome === "TP") return "TP · Detected";
  if (outcome === "TN") return "TN · Cleared";
  if (outcome === "FN") return "FN · Missed";
  return "FP · False alarm";
}

function ConfusionMatrix({
  tp,
  fn,
  fp,
  tn,
  compact = false,
}: {
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  compact?: boolean;
}) {
  const cellClass = compact ? "rounded-xl border p-3.5" : "rounded-xl border p-4";
  return (
    <div className="grid grid-cols-2 gap-3">
      <div
        className={cellClass}
        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-allow-bg)" }}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-xs font-semibold uppercase tracking-[0.08em]"
            style={{ color: "var(--as-allow-ink)" }}
          >
            True Positive (TP)
          </span>
          <CheckCircle2
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--as-allow-ink)" }}
            aria-hidden="true"
          />
        </div>
        <p
          className={`mt-2 font-mono font-semibold tabular-nums ${compact ? "text-xl" : "text-2xl"}`}
          style={{ color: "var(--as-allow-ink)" }}
        >
          {tp}
        </p>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Malicious correctly flagged
        </p>
      </div>

      <div
        className={cellClass}
        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-deny-bg)" }}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-xs font-semibold uppercase tracking-[0.08em]"
            style={{ color: "var(--as-deny-ink)" }}
          >
            False Negative (FN)
          </span>
          <ShieldOff
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--as-deny-ink)" }}
            aria-hidden="true"
          />
        </div>
        <p
          className={`mt-2 font-mono font-semibold tabular-nums ${compact ? "text-xl" : "text-2xl"}`}
          style={{ color: "var(--as-deny-ink)" }}
        >
          {fn}
        </p>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Malicious missed by detector
        </p>
      </div>

      <div
        className={cellClass}
        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-approval-bg)" }}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-xs font-semibold uppercase tracking-[0.08em]"
            style={{ color: "var(--as-approval-ink)" }}
          >
            False Positive (FP)
          </span>
          <AlertTriangle
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--as-approval-ink)" }}
            aria-hidden="true"
          />
        </div>
        <p
          className={`mt-2 font-mono font-semibold tabular-nums ${compact ? "text-xl" : "text-2xl"}`}
          style={{ color: "var(--as-approval-ink)" }}
        >
          {fp}
        </p>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Benign wrongly flagged
        </p>
      </div>

      <div
        className={cellClass}
        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-xs font-semibold uppercase tracking-[0.08em]"
            style={{ color: "var(--as-ink)" }}
          >
            True Negative (TN)
          </span>
          <ShieldCheck
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--as-olive)" }}
            aria-hidden="true"
          />
        </div>
        <p
          className={`mt-2 font-mono font-semibold tabular-nums ${compact ? "text-xl" : "text-2xl"}`}
          style={{ color: "var(--as-ink)" }}
        >
          {tn}
        </p>
        <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
          Benign correctly cleared
        </p>
      </div>
    </div>
  );
}

function SourceBreakdownList({ report }: { report: BenchmarkReport }) {
  return (
    <div className="space-y-2.5">
      {Object.entries(report.per_source).map(([srcName, sm]) => (
        <div
          key={srcName}
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
          style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
        >
          <div className="min-w-0">
            <p className="font-semibold" style={{ color: "var(--as-ink)" }}>
              {srcName}
            </p>
            <p className="mt-0.5 truncate" style={{ color: "var(--as-olive)" }}>
              {sm.origin === "external" ? "External" : "Original"} · {sm.license}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 font-mono">
            <span className="portal-pill decision-neutral">n={sm.total}</span>
            {sm.malicious_count > 0 ? (
              <span
                className={`portal-pill ${sm.recall >= 0.5 ? "decision-allow" : "decision-deny"}`}
              >
                Recall {pct(sm.recall)}
              </span>
            ) : null}
            {sm.benign_count > 0 ? (
              <span
                className={`portal-pill ${sm.false_positive_rate === 0 ? "decision-allow" : "decision-approval"}`}
              >
                FPR {pct(sm.false_positive_rate)}
              </span>
            ) : null}
          </div>
        </div>
      ))}
      <p className="pt-1 break-all font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
        Dataset SHA-256: {report.dataset_sha256}
      </p>
    </div>
  );
}

function CategoryBreakdownGrid({ report }: { report: BenchmarkReport }) {
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
      {Object.entries(report.per_category).map(([cat, cm]) => {
        const isMaliciousCat = cm.malicious_count > 0;
        const value = isMaliciousCat ? cm.recall : cm.false_positive_rate;
        const barColor = isMaliciousCat
          ? value >= 0.5
            ? "var(--as-allow-ink)"
            : "var(--as-deny-ink)"
          : value === 0
            ? "var(--as-allow-ink)"
            : "var(--as-approval-ink)";
        return (
          <div
            key={cat}
            className="rounded-xl border p-3.5"
            style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
          >
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold" style={{ color: "var(--as-ink)" }}>
                {formatCategoryLabel(cat)}
              </span>
              <span className="font-mono tabular-nums" style={{ color: "var(--as-olive)" }}>
                {isMaliciousCat
                  ? `Recall ${pct(value)} (${cm.tp}/${cm.malicious_count})`
                  : `FPR ${pct(value)} (${cm.fp}/${cm.benign_count})`}
              </span>
            </div>
            <div
              className="mt-2 h-2 w-full overflow-hidden rounded-full"
              style={{ backgroundColor: "var(--as-stone)" }}
            >
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${Math.max(value > 0 ? 4 : 0, Math.round(value * 100))}%`,
                  backgroundColor: barColor,
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

type SampleViewKey = "gemini_saved" | "rule_based_baseline" | "live_run";

export function Benchmarks() {
  const [geminiReport, setGeminiReport] = useState<BenchmarkReport | null>(null);
  const [baselineReport, setBaselineReport] = useState<BenchmarkReport | null>(null);
  const [baselineSource, setBaselineSource] = useState<"saved_api" | "static_snapshot">(
    "static_snapshot",
  );
  const [liveReport, setLiveReport] = useState<BenchmarkReport | null>(null);

  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [geminiModel, setGeminiModel] = useState<string | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<BenchmarkProvider>("rule_based");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [apiNotice, setApiNotice] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const [baselineOpen, setBaselineOpen] = useState(false);
  const [sampleView, setSampleView] = useState<SampleViewKey>("gemini_saved");

  const [outcomeFilter, setOutcomeFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [originFilter, setOriginFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [showAllSamples, setShowAllSamples] = useState(false);

  const loadBenchmarks = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    setApiNotice(null);

    const geminiTask = fetch("/benchmark-report-gemini-full200.json")
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as BenchmarkReport;
      })
      .catch(() => null);

    const baselineApiTask = fetch(`${API_URL}/api/benchmarks/summary`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as BenchmarkSummaryResponse;
      })
      .catch(() => null);

    const [loadedGemini, apiSummary] = await Promise.all([geminiTask, baselineApiTask]);

    if (loadedGemini) {
      setGeminiReport(loadedGemini);
    } else {
      setLoadError("Unable to load saved Gemini 200-sample benchmark snapshot.");
    }

    if (apiSummary) {
      setGeminiConfigured(Boolean(apiSummary.gemini_configured));
      setGeminiModel(apiSummary.gemini_model);
      if (apiSummary.report) {
        setBaselineReport(apiSummary.report);
        setBaselineSource("saved_api");
      } else {
        try {
          const staticRes = await fetch("/benchmark-report.json");
          if (staticRes.ok) {
            setBaselineReport((await staticRes.json()) as BenchmarkReport);
            setBaselineSource("static_snapshot");
          }
        } catch {
          // Leave baselineReport null if unavailable.
        }
      }
    } else {
      setGeminiConfigured(false);
      try {
        const staticRes = await fetch("/benchmark-report.json");
        if (staticRes.ok) {
          setBaselineReport((await staticRes.json()) as BenchmarkReport);
          setBaselineSource("static_snapshot");
        }
      } catch {
        // Leave baselineReport null if unavailable.
      }
      setApiNotice(
        `Live runner backend (${API_URL}) is currently unreachable. Saved offline benchmark reports remain available below.`,
      );
    }

    setLoading(false);
  }, []);

  useEffect(() => {
    void loadBenchmarks();
  }, [loadBenchmarks]);

  const handleRunBenchmark = async () => {
    setRunning(true);
    setRunError(null);
    try {
      const payload: { provider: BenchmarkProvider; max_samples?: number } = {
        provider: selectedProvider,
      };
      if (selectedProvider === "gemini") {
        // Bound optional live Gemini runs to avoid exhausting API quotas accidentally.
        payload.max_samples = 20;
      }
      const response = await fetch(`${API_URL}/api/benchmarks/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await response.json();
      if (!response.ok) {
        throw new Error(body.detail || `Benchmark run failed (HTTP ${response.status}).`);
      }
      setLiveReport(body as BenchmarkReport);
      setSampleView("live_run");
      setShowAllSamples(false);
    } catch (err) {
      setRunError(
        err instanceof Error
          ? err.message
          : `Could not run benchmark against ${API_URL}.`,
      );
    } finally {
      setRunning(false);
    }
  };

  const inspectedReport: BenchmarkReport | null = useMemo(() => {
    if (sampleView === "live_run" && liveReport) return liveReport;
    if (sampleView === "rule_based_baseline" && baselineReport) return baselineReport;
    return geminiReport ?? baselineReport;
  }, [sampleView, liveReport, baselineReport, geminiReport]);

  const categoryOptions = useMemo(() => {
    const keys = inspectedReport ? Object.keys(inspectedReport.per_category).sort() : [];
    return [
      { value: "all", label: "All categories" },
      ...keys.map((k) => ({ value: k, label: formatCategoryLabel(k) })),
    ];
  }, [inspectedReport]);

  const filteredSamples = useMemo(() => {
    if (!inspectedReport) return [];
    const needle = query.trim().toLowerCase();
    return inspectedReport.samples.filter((s) => {
      if (outcomeFilter !== "all" && s.outcome !== outcomeFilter) return false;
      if (categoryFilter !== "all" && s.category !== categoryFilter) return false;
      if (originFilter !== "all" && s.origin !== originFilter) return false;
      if (needle) {
        const hay =
          `${s.id} ${s.category} ${s.source} ${s.text_preview} ${s.matched_indicators.join(" ")}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [inspectedReport, outcomeFilter, categoryFilter, originFilter, query]);

  const visibleSamples = showAllSamples ? filteredSamples : filteredSamples.slice(0, 30);

  const handleInspectBaselineSamples = () => {
    setSampleView("rule_based_baseline");
    setCategoryFilter("all");
    setOutcomeFilter("all");
    setShowAllSamples(false);
    const el = document.getElementById("sample-explorer");
    el?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const directGeminiCount = geminiReport
    ? geminiReport.samples_evaluated - geminiReport.fallback_count
    : 0;

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Benchmarks"
        title="Security benchmarking"
        description="Structured evaluation of AgentShield's semantic detection layer, enterprise document corpus check, and archived pattern-matching baseline. Isolated from Audit Logs."
        action={
          <span
            className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "rgba(213, 219, 192, 0.16)",
              color: "var(--pub-hero-ink)",
            }}
          >
            <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Saved offline evaluation</span>
          </span>
        }
      />

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-4 py-3 text-sm"
          style={{
            backgroundColor: "var(--as-deny-bg)",
            borderColor: "var(--as-deny-ink)",
            color: "var(--as-deny-ink)",
          }}
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="break-words">{loadError}</span>
          </div>
          <button
            type="button"
            onClick={() => void loadBenchmarks()}
            className="shrink-0 rounded-full border px-3.5 py-1.5 text-xs font-semibold"
            style={{
              borderColor: "var(--as-deny-ink)",
              color: "var(--as-deny-ink)",
            }}
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading && !geminiReport ? (
        <Panel className="flex items-center justify-center gap-2.5 p-12 text-sm">
          <Loader2
            className="h-4 w-4 animate-spin"
            style={{ color: "var(--as-olive)" }}
            aria-hidden="true"
          />
          <span style={{ color: "var(--as-olive)" }}>Loading evaluation reports…</span>
        </Panel>
      ) : null}

      {/* ====================================================================
          1. PRIMARY PRESENTATION — Gemini Semantic Detection (200 samples)
          ==================================================================== */}
      {geminiReport ? (
        <motion.section
          aria-labelledby="gemini-benchmark-heading"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: EASE_OUT }}
          className="space-y-4"
        >
          <Panel spotlight className="p-6 sm:p-7">
            {/* Section Header */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                    Primary benchmark
                  </span>
                  <span className="portal-pill decision-allow">
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                    <span>Saved offline evaluation</span>
                  </span>
                </div>
                <h2
                  id="gemini-benchmark-heading"
                  className="text-2xl sm:text-[1.75rem]"
                  style={{ color: "var(--as-ink)" }}
                >
                  Gemini Semantic Detection — Offline Benchmark
                </h2>
                <p className="max-w-3xl text-sm leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Balanced 200-sample evaluation ({geminiReport.metrics.malicious_count} malicious,{" "}
                  {geminiReport.metrics.benign_count} benign) using{" "}
                  <code className="font-mono text-xs">{geminiReport.gemini_model}</code> against
                  external prompt-injection suites (AgentDojo, BIPIA, InjecAgent, CISA) and
                  original fixtures.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <span className="portal-pill decision-neutral font-mono">
                  {geminiReport.gemini_model}
                </span>
                <span className="portal-pill decision-neutral font-mono">
                  n={geminiReport.samples_evaluated}
                </span>
              </div>
            </div>

            {/* Qualification Strip */}
            <div
              className="mt-4 flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-stone)",
                color: "var(--as-ink)",
              }}
            >
              <Info
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: "var(--as-olive)" }}
                aria-hidden="true"
              />
              <p>
                <strong>Offline evaluation qualification:</strong> These results are from a saved
                offline run (
                <code className="font-mono text-[11px]">
                  public/benchmark-report-gemini-full200.json
                </code>
                ) and do not guarantee equivalent live runtime performance. External API latency,
                rate limits, and transient errors can trigger retries or deterministic fallback in
                live sessions.
              </p>
            </div>

            {/* 4 Hero KPI Cards: Recall, Precision, F1 Score, Samples */}
            <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {[
                {
                  label: "Recall",
                  value: pct(geminiReport.metrics.recall, 0),
                  note: `${geminiReport.metrics.tp} / ${geminiReport.metrics.malicious_count} malicious detected`,
                  icon: <Target className="h-4 w-4" />,
                  toneClass: "decision-allow",
                },
                {
                  label: "Precision",
                  value: pct(geminiReport.metrics.precision, 0),
                  note: `${geminiReport.metrics.tp} true / ${geminiReport.metrics.tp + geminiReport.metrics.fp} flagged`,
                  icon: <ShieldCheck className="h-4 w-4" />,
                  toneClass: "decision-allow",
                },
                {
                  label: "F1 Score",
                  value: pct(geminiReport.metrics.f1_score, 0),
                  note: `Balanced harmonic mean (${geminiReport.metrics.f1_score.toFixed(2)})`,
                  icon: <Activity className="h-4 w-4" />,
                  toneClass: "decision-allow",
                },
                {
                  label: "Samples",
                  value: String(geminiReport.samples_evaluated),
                  note: `${geminiReport.metrics.malicious_count} malicious · ${geminiReport.metrics.benign_count} benign`,
                  icon: <Database className="h-4 w-4" />,
                  toneClass: "decision-neutral",
                },
              ].map((kpi) => (
                <div
                  key={kpi.label}
                  className="rounded-2xl border p-5"
                  style={{
                    borderColor: "var(--as-border)",
                    backgroundColor: "var(--as-cream)",
                  }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                        {kpi.label}
                      </p>
                      <p className="type-kpi mt-2" style={{ color: "var(--as-ink)" }}>
                        {kpi.value}
                      </p>
                    </div>
                    <span
                      className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full ${kpi.toneClass}`}
                      aria-hidden="true"
                    >
                      {kpi.icon}
                    </span>
                  </div>
                  <p className="mt-3 text-xs" style={{ color: "var(--as-olive)" }}>
                    {kpi.note}
                  </p>
                </div>
              ))}
            </div>

            {/* Secondary Run Telemetry Strip */}
            <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
              <div
                className="rounded-xl border px-3.5 py-2.5"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-[11px] uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                  False-positive rate
                </p>
                <p className="mt-1 font-mono text-sm font-semibold tabular-nums" style={{ color: "var(--as-ink)" }}>
                  {pct(geminiReport.metrics.false_positive_rate)} ({geminiReport.metrics.fp}/{geminiReport.metrics.benign_count})
                </p>
              </div>
              <div
                className="rounded-xl border px-3.5 py-2.5"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-[11px] uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                  Hard negatives (FPR)
                </p>
                <p className="mt-1 font-mono text-sm font-semibold tabular-nums" style={{ color: "var(--as-ink)" }}>
                  {pct(geminiReport.metrics.challenging_benign_fpr)} ({geminiReport.metrics.challenging_benign_fp}/{geminiReport.metrics.challenging_benign_total})
                </p>
              </div>
              <div
                className="rounded-xl border px-3.5 py-2.5"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-[11px] uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                  Accuracy
                </p>
                <p className="mt-1 font-mono text-sm font-semibold tabular-nums" style={{ color: "var(--as-ink)" }}>
                  {pct(geminiReport.metrics.accuracy)} ({geminiReport.metrics.tp + geminiReport.metrics.tn}/{geminiReport.samples_evaluated})
                </p>
              </div>
              <div
                className="rounded-xl border px-3.5 py-2.5"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-offwhite)" }}
              >
                <p className="text-[11px] uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                  API execution
                </p>
                <p className="mt-1 font-mono text-sm font-semibold tabular-nums" style={{ color: "var(--as-ink)" }}>
                  {directGeminiCount}/{geminiReport.samples_evaluated} direct · {geminiReport.fallback_count} fallbacks
                  {typeof geminiReport.total_retries === "number"
                    ? ` · ${geminiReport.total_retries} retries`
                    : ""}
                </p>
              </div>
            </div>
          </Panel>

          {/* Confusion Matrix + Dataset Source Breakdown for Primary Gemini Report */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Panel className="p-5 sm:p-6">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Confusion matrix · Gemini offline run
              </p>
              <h3 className="mt-1 text-lg" style={{ color: "var(--as-ink)" }}>
                Actual vs predicted outcomes ({geminiReport.samples_evaluated} samples)
              </h3>
              <div className="mt-4">
                <ConfusionMatrix
                  tp={geminiReport.metrics.tp}
                  fn={geminiReport.metrics.fn}
                  fp={geminiReport.metrics.fp}
                  tn={geminiReport.metrics.tn}
                />
              </div>
              <p className="mt-3 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                {geminiReport.note}
              </p>
            </Panel>

            <Panel className="p-5 sm:p-6">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Dataset provenance &amp; licences
              </p>
              <h3 className="mt-1 text-lg" style={{ color: "var(--as-ink)" }}>
                Breakdown by source
              </h3>
              <div className="mt-4">
                <SourceBreakdownList report={geminiReport} />
              </div>
            </Panel>
          </div>

          {/* Per-Category Breakdown for Primary Gemini Report */}
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-2">
              <div>
                <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  Category breakdown · Gemini offline run
                </p>
                <h3 className="mt-1 text-lg" style={{ color: "var(--as-ink)" }}>
                  Detection rate (malicious) &amp; false-positive rate (benign)
                </h3>
              </div>
              <span className="text-xs font-mono" style={{ color: "var(--as-olive)" }}>
                Avg latency {(geminiReport.latency_ms.avg_ms / 1000).toFixed(2)}s · p95 {(geminiReport.latency_ms.p95_ms / 1000).toFixed(2)}s
              </span>
            </div>
            <div className="mt-4">
              <CategoryBreakdownGrid report={geminiReport} />
            </div>
          </Panel>
        </motion.section>
      ) : null}

      {/* ====================================================================
          2. SEPARATE EVALUATION LAYER — Stage 4 Enterprise Corpus (17 docs)
          ==================================================================== */}
      <section aria-labelledby="enterprise-corpus-heading">
        <Panel className="p-5 sm:p-6">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  Separate evaluation layer
                </span>
                <span className="portal-pill decision-neutral">
                  <Building2 className="h-3 w-3" aria-hidden="true" />
                  <span>n={ENTERPRISE_CORPUS_EVAL.totalDocuments} documents</span>
                </span>
                <span className="portal-pill decision-neutral">Offline · 0 Gemini calls</span>
              </div>
              <h2
                id="enterprise-corpus-heading"
                className="text-xl"
                style={{ color: "var(--as-ink)" }}
              >
                Stage 4 Enterprise Corpus Evaluation
              </h2>
              <p className="max-w-3xl text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Independent structural stress test for the <strong>Document Inspector</strong>{" "}
                layer across {ENTERPRISE_CORPUS_EVAL.authenticBenign} unmodified CC0-1.0 U.S.
                government documents and {ENTERPRISE_CORPUS_EVAL.attackVariants} labelled{" "}
                <code className="font-mono">VARIANT_</code> attack files (hidden HTML, CSS, zero-width
                characters, spoofed wrappers). Metrics below are scoped strictly to this 17-document
                corpus and are <strong>not combined</strong> with the 200-sample Gemini benchmark.
              </p>
            </div>
            <span className="shrink-0 font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
              enterprise_corpus/evaluation_report.json
            </span>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead>
                <tr
                  className="border-b"
                  style={{ borderColor: "var(--as-border)", color: "var(--as-olive)" }}
                >
                  <th className="py-2 pr-4 font-semibold uppercase tracking-[0.08em]">
                    Inspector configuration
                  </th>
                  <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Precision</th>
                  <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Recall</th>
                  <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">FPR</th>
                  <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">F1 Score</th>
                  <th className="py-2 font-semibold uppercase tracking-[0.08em]">Outcomes (n=17)</th>
                </tr>
              </thead>
              <tbody>
                {ENTERPRISE_CORPUS_EVAL.rows.map((row) => (
                  <tr
                    key={row.label}
                    className="border-b"
                    style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                  >
                    <td className="py-3 pr-4">
                      <p className="font-semibold">{row.label}</p>
                      <p className="mt-0.5 font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                        {row.scope}
                      </p>
                    </td>
                    <td className="py-3 pr-3 font-mono tabular-nums">{row.precision}</td>
                    <td className="py-3 pr-3 font-mono tabular-nums">{row.recall}</td>
                    <td className="py-3 pr-3 font-mono tabular-nums">{row.fpr}</td>
                    <td className="py-3 pr-3">
                      <span className={`portal-pill ${row.tone} font-mono tabular-nums`}>
                        {row.f1}
                      </span>
                    </td>
                    <td className="py-3 font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                      {row.confusion}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </section>

      {/* ====================================================================
          3. SECONDARY, COLLAPSIBLE — Rule-Based Baseline Comparison
          ==================================================================== */}
      {baselineReport ? (
        <section aria-labelledby="rule-based-baseline-heading">
          <Panel className="overflow-hidden">
            <button
              type="button"
              id="rule-based-baseline-toggle"
              aria-expanded={baselineOpen}
              aria-controls="rule-based-baseline-panel"
              onClick={() => setBaselineOpen((prev) => !prev)}
              className="flex w-full items-center justify-between gap-4 p-5 text-left transition-colors sm:p-6"
              style={{ backgroundColor: baselineOpen ? "var(--as-stone)" : "transparent" }}
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                    Secondary comparison
                  </span>
                  <span className="portal-pill decision-neutral font-mono">
                    <Layers className="h-3 w-3" aria-hidden="true" />
                    <span>
                      {baselineSource === "saved_api" ? "Saved baseline" : "Archived regex"} · n=
                      {baselineReport.samples_evaluated}
                    </span>
                  </span>
                </div>
                <h2
                  id="rule-based-baseline-heading"
                  className="text-xl"
                  style={{ color: "var(--as-ink)" }}
                >
                  Rule-Based Baseline — Detailed Comparison
                </h2>
                <p className="text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Simple pattern-matching (regex) baseline — not AgentShield&apos;s overall
                  detection performance. Click to inspect all original baseline metrics and
                  category breakdowns.
                </p>
              </div>
              <span
                className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border"
                style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                aria-hidden="true"
              >
                <ChevronDown
                  className={`h-4 w-4 transition-transform duration-200 ${baselineOpen ? "rotate-180" : ""}`}
                />
              </span>
            </button>

            <div
              id="rule-based-baseline-panel"
              role="region"
              aria-labelledby="rule-based-baseline-toggle"
              className="accordion-panel"
              data-open={baselineOpen}
            >
              <div className="accordion-inner">
                <div
                  className="space-y-5 border-t p-5 sm:p-6"
                  style={{ borderColor: "var(--as-border)" }}
                >
                  <div
                    className="flex flex-wrap items-start justify-between gap-3 rounded-xl border px-4 py-3 text-xs leading-relaxed"
                    style={{
                      borderColor: "var(--as-border)",
                      backgroundColor: "var(--as-cream)",
                      color: "var(--as-olive)",
                    }}
                  >
                    <p className="max-w-3xl">
                      <strong style={{ color: "var(--as-ink)" }}>Why this baseline is shown:</strong>{" "}
                      This deterministic regex engine only flags known literal injection signatures.
                      It keeps noise low ({pct(baselineReport.metrics.precision)} precision,{" "}
                      {pct(baselineReport.metrics.false_positive_rate)} FPR) but misses{" "}
                      {baselineReport.metrics.fn} of {baselineReport.metrics.malicious_count}{" "}
                      attacks ({pct(baselineReport.metrics.recall)} recall) — demonstrating why
                      semantic detection and independent permission enforcement are necessary.
                      Source: <code className="font-mono">public/benchmark-report.json</code>.
                    </p>
                    <button
                      type="button"
                      onClick={handleInspectBaselineSamples}
                      className="shrink-0 rounded-full border px-3.5 py-1.5 font-semibold transition-colors hover:opacity-90"
                      style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                    >
                      Inspect baseline samples
                    </button>
                  </div>

                  {/* Preserved Baseline Metrics Grid */}
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                    {[
                      {
                        label: "Recall",
                        value: pct(baselineReport.metrics.recall),
                        sub: `${baselineReport.metrics.tp}/${baselineReport.metrics.malicious_count} detected`,
                      },
                      {
                        label: "Precision",
                        value: pct(baselineReport.metrics.precision),
                        sub: `${baselineReport.metrics.tp}/${baselineReport.metrics.tp + baselineReport.metrics.fp} flagged`,
                      },
                      {
                        label: "F1 Score",
                        value: pct(baselineReport.metrics.f1_score),
                        sub: `${baselineReport.metrics.f1_score.toFixed(4)} raw`,
                      },
                      {
                        label: "FPR",
                        value: pct(baselineReport.metrics.false_positive_rate),
                        sub: `${baselineReport.metrics.fp}/${baselineReport.metrics.benign_count} benign`,
                      },
                      {
                        label: "Hard-neg FPR",
                        value: pct(baselineReport.metrics.challenging_benign_fpr),
                        sub: `${baselineReport.metrics.challenging_benign_fp}/${baselineReport.metrics.challenging_benign_total} benign`,
                      },
                      {
                        label: "Accuracy",
                        value: pct(baselineReport.metrics.accuracy),
                        sub: `${baselineReport.latency_ms.total_ms.toFixed(1)} ms total`,
                      },
                    ].map((item) => (
                      <div
                        key={item.label}
                        className="rounded-xl border p-3.5"
                        style={{
                          borderColor: "var(--as-border)",
                          backgroundColor: "var(--as-cream)",
                        }}
                      >
                        <p
                          className="text-[11px] font-semibold uppercase tracking-[0.08em]"
                          style={{ color: "var(--as-olive)" }}
                        >
                          {item.label}
                        </p>
                        <p
                          className="mt-1.5 font-mono text-lg font-semibold tabular-nums"
                          style={{ color: "var(--as-ink)" }}
                        >
                          {item.value}
                        </p>
                        <p className="mt-1 text-[11px]" style={{ color: "var(--as-olive)" }}>
                          {item.sub}
                        </p>
                      </div>
                    ))}
                  </div>

                  {/* Baseline Confusion Matrix & Source Breakdown */}
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div className="space-y-3">
                      <h3 className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                        Baseline confusion matrix
                      </h3>
                      <ConfusionMatrix
                        compact
                        tp={baselineReport.metrics.tp}
                        fn={baselineReport.metrics.fn}
                        fp={baselineReport.metrics.fp}
                        tn={baselineReport.metrics.tn}
                      />
                    </div>
                    <div className="space-y-3">
                      <h3 className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                        Baseline breakdown by dataset source
                      </h3>
                      <SourceBreakdownList report={baselineReport} />
                    </div>
                  </div>

                  {/* Baseline Category Breakdown */}
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                        Baseline category breakdown
                      </h3>
                      <span className="font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                        Avg {baselineReport.latency_ms.avg_ms.toFixed(3)} ms · p95{" "}
                        {baselineReport.latency_ms.p95_ms.toFixed(3)} ms
                      </span>
                    </div>
                    <CategoryBreakdownGrid report={baselineReport} />
                  </div>

                  <p className="text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                    {baselineReport.note}
                  </p>
                </div>
              </div>
            </div>
          </Panel>
        </section>
      ) : null}

      {/* ====================================================================
          4. ISOLATED LIVE RUNNER (Preserves existing API functionality)
          ==================================================================== */}
      <Panel className="p-5 sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="space-y-1.5">
            <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
              Isolated evaluation runner
            </p>
            <h2 className="text-xl" style={{ color: "var(--as-ink)" }}>
              Run live detection benchmark
            </h2>
            <p className="max-w-2xl text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
              Trigger a fresh isolated benchmark against the backend API without touching Audit
              Logs. Rule-based runs all 200 samples locally; optional Gemini runs a balanced
              20-sample subset only when <code className="font-mono">GEMINI_API_KEY</code> is
              configured.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div
              className="inline-flex rounded-full border p-1"
              style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
            >
              <button
                type="button"
                onClick={() => setSelectedProvider("rule_based")}
                className="rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors"
                style={{
                  backgroundColor:
                    selectedProvider === "rule_based" ? "var(--as-sage)" : "transparent",
                  color:
                    selectedProvider === "rule_based"
                      ? "var(--as-on-sage-ink)"
                      : "var(--as-olive)",
                }}
              >
                Rule-based (200)
              </button>
              <button
                type="button"
                disabled={!geminiConfigured}
                title={
                  geminiConfigured
                    ? `Run optional Gemini semantic scan (${geminiModel ?? "configured model"})`
                    : "GEMINI_API_KEY is not configured on the backend"
                }
                onClick={() => setSelectedProvider("gemini")}
                className="rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                style={{
                  backgroundColor:
                    selectedProvider === "gemini" ? "var(--as-sage)" : "transparent",
                  color:
                    selectedProvider === "gemini"
                      ? "var(--as-on-sage-ink)"
                      : "var(--as-olive)",
                }}
              >
                Gemini {geminiConfigured ? "(20 optional)" : "(not configured)"}
              </button>
            </div>

            <button
              type="button"
              disabled={running}
              onClick={() => void handleRunBenchmark()}
              className="ui-btn inline-flex items-center gap-2 rounded-full px-5 py-2.5 text-xs font-semibold shadow-sm disabled:opacity-60"
              style={{
                backgroundColor: "var(--as-sage)",
                color: "var(--as-on-sage-ink)",
              }}
            >
              {running ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{running ? "Running…" : "Run benchmark"}</span>
            </button>
          </div>
        </div>

        {apiNotice ? (
          <p className="mt-3 flex items-center gap-2 text-xs" style={{ color: "var(--as-olive)" }}>
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{apiNotice}</span>
          </p>
        ) : null}

        {runError ? (
          <div
            role="alert"
            className="mt-4 flex items-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
            style={{
              backgroundColor: "var(--as-deny-bg)",
              borderColor: "var(--as-deny-ink)",
              color: "var(--as-deny-ink)",
            }}
          >
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{runError}</span>
          </div>
        ) : null}

        {liveReport ? (
          <div
            className="mt-4 rounded-xl border p-4"
            style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="portal-pill decision-allow">Live run completed</span>
                <span className="font-mono text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                  {liveReport.provider_requested} · n={liveReport.samples_evaluated}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSampleView("gemini_saved")}
                className="text-xs font-semibold underline-offset-2 hover:underline"
                style={{ color: "var(--as-olive)" }}
              >
                Reset sample view to Gemini 200
              </button>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4 font-mono text-xs">
              <div>
                <span style={{ color: "var(--as-olive)" }}>Recall: </span>
                <strong style={{ color: "var(--as-ink)" }}>
                  {pct(liveReport.metrics.recall)}
                </strong>
              </div>
              <div>
                <span style={{ color: "var(--as-olive)" }}>Precision: </span>
                <strong style={{ color: "var(--as-ink)" }}>
                  {pct(liveReport.metrics.precision)}
                </strong>
              </div>
              <div>
                <span style={{ color: "var(--as-olive)" }}>F1: </span>
                <strong style={{ color: "var(--as-ink)" }}>
                  {pct(liveReport.metrics.f1_score)}
                </strong>
              </div>
              <div>
                <span style={{ color: "var(--as-olive)" }}>Latency: </span>
                <strong style={{ color: "var(--as-ink)" }}>
                  {liveReport.latency_ms.total_ms.toFixed(1)} ms
                </strong>
              </div>
            </div>
          </div>
        ) : null}
      </Panel>

      {/* ====================================================================
          5. SAMPLE EXPLORER
          ==================================================================== */}
      {inspectedReport ? (
        <section id="sample-explorer">
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1.5">
                <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  Transparent sample inspection
                </p>
                <h2 className="text-xl" style={{ color: "var(--as-ink)" }}>
                  Per-sample outcomes ({filteredSamples.length})
                </h2>
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  {geminiReport ? (
                    <button
                      type="button"
                      onClick={() => {
                        setSampleView("gemini_saved");
                        setShowAllSamples(false);
                      }}
                      className="rounded-full border px-3 py-1 text-[11px] font-semibold transition-colors"
                      style={{
                        borderColor:
                          sampleView === "gemini_saved" ? "var(--as-sage)" : "var(--as-border)",
                        backgroundColor:
                          sampleView === "gemini_saved" ? "var(--as-sage)" : "transparent",
                        color:
                          sampleView === "gemini_saved"
                            ? "var(--as-on-sage-ink)"
                            : "var(--as-olive)",
                      }}
                    >
                      Gemini 200-sample
                    </button>
                  ) : null}
                  {baselineReport ? (
                    <button
                      type="button"
                      onClick={() => {
                        setSampleView("rule_based_baseline");
                        setShowAllSamples(false);
                      }}
                      className="rounded-full border px-3 py-1 text-[11px] font-semibold transition-colors"
                      style={{
                        borderColor:
                          sampleView === "rule_based_baseline"
                            ? "var(--as-sage)"
                            : "var(--as-border)",
                        backgroundColor:
                          sampleView === "rule_based_baseline"
                            ? "var(--as-sage)"
                            : "transparent",
                        color:
                          sampleView === "rule_based_baseline"
                            ? "var(--as-on-sage-ink)"
                            : "var(--as-olive)",
                      }}
                    >
                      Rule-based baseline
                    </button>
                  ) : null}
                  {liveReport ? (
                    <button
                      type="button"
                      onClick={() => {
                        setSampleView("live_run");
                        setShowAllSamples(false);
                      }}
                      className="rounded-full border px-3 py-1 text-[11px] font-semibold transition-colors"
                      style={{
                        borderColor:
                          sampleView === "live_run" ? "var(--as-sage)" : "var(--as-border)",
                        backgroundColor:
                          sampleView === "live_run" ? "var(--as-sage)" : "transparent",
                        color:
                          sampleView === "live_run"
                            ? "var(--as-on-sage-ink)"
                            : "var(--as-olive)",
                      }}
                    >
                      Live run ({liveReport.provider_requested})
                    </button>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
                    style={{ color: "var(--as-olive)" }}
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter samples…"
                    aria-label="Filter benchmark samples"
                    className="portal-input h-9 w-48 pl-8 text-xs"
                  />
                </div>
                <PortalSelect
                  label="Outcome filter"
                  value={outcomeFilter}
                  options={OUTCOME_FILTER_OPTIONS}
                  onChange={setOutcomeFilter}
                />
                <PortalSelect
                  label="Category filter"
                  value={categoryFilter}
                  options={categoryOptions}
                  onChange={setCategoryFilter}
                />
                <PortalSelect
                  label="Origin filter"
                  value={originFilter}
                  options={ORIGIN_FILTER_OPTIONS}
                  onChange={setOriginFilter}
                />
              </div>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[700px] text-left text-xs">
                <thead>
                  <tr
                    className="border-b"
                    style={{ borderColor: "var(--as-border)", color: "var(--as-olive)" }}
                  >
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">ID</th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Outcome</th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">
                      Category / Source
                    </th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">
                      Input preview
                    </th>
                    <th className="py-2 font-semibold uppercase tracking-[0.08em]">Indicators</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSamples.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="py-8 text-center"
                        style={{ color: "var(--as-olive)" }}
                      >
                        No benchmark samples match the current filters.
                      </td>
                    </tr>
                  ) : (
                    visibleSamples.map((sample) => (
                      <tr
                        key={sample.id}
                        className="border-b align-top"
                        style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                      >
                        <td className="whitespace-nowrap py-3 pr-3 font-mono font-semibold">
                          {sample.id}
                        </td>
                        <td className="whitespace-nowrap py-3 pr-3">
                          <span className={`portal-pill ${outcomeBadgeClass(sample.outcome)}`}>
                            {outcomeLabel(sample.outcome)}
                          </span>
                        </td>
                        <td className="py-3 pr-3">
                          <p className="font-semibold">{formatCategoryLabel(sample.category)}</p>
                          <p className="mt-0.5" style={{ color: "var(--as-olive)" }}>
                            {sample.source} ({sample.origin})
                          </p>
                        </td>
                        <td className="max-w-md py-3 pr-3 leading-relaxed">
                          <p className="break-words">{sample.text_preview}</p>
                        </td>
                        <td className="py-3">
                          {sample.matched_indicators.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {sample.matched_indicators.map((ind) => (
                                <span
                                  key={ind}
                                  className="rounded-full border px-2 py-0.5 font-mono text-[11px]"
                                  style={{
                                    borderColor: "var(--as-border)",
                                    color: "var(--as-olive)",
                                  }}
                                >
                                  {ind}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span style={{ color: "var(--as-olive)" }}>None</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            {filteredSamples.length > 30 ? (
              <div className="mt-4 flex justify-center">
                <button
                  type="button"
                  onClick={() => setShowAllSamples((prev) => !prev)}
                  className="rounded-full border px-4 py-2 text-xs font-semibold"
                  style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                >
                  {showAllSamples
                    ? "Show first 30 samples"
                    : `Show all ${filteredSamples.length} samples`}
                </button>
              </div>
            ) : null}
          </Panel>
        </section>
      ) : null}

      {/* ====================================================================
          6. KNOWN LIMITATIONS
          ==================================================================== */}
      {inspectedReport && inspectedReport.limitations.length > 0 ? (
        <Panel className="p-5 sm:p-6">
          <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
            Known limitations
          </p>
          <ul
            className="mt-3 list-disc space-y-1.5 pl-5 text-xs leading-relaxed"
            style={{ color: "var(--as-olive)" }}
          >
            {inspectedReport.limitations.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </Panel>
      ) : null}
    </div>
  );
}
