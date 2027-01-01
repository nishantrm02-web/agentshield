import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  Loader2,
  Play,
  Search,
  ShieldAlert,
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

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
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

export function Benchmarks() {
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [reportSource, setReportSource] = useState<"saved_api" | "static_snapshot" | "live_run">(
    "saved_api",
  );
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [geminiModel, setGeminiModel] = useState<string | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<BenchmarkProvider>("rule_based");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const [outcomeFilter, setOutcomeFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [originFilter, setOriginFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [showAllSamples, setShowAllSamples] = useState(false);

  const loadSummary = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`${API_URL}/api/benchmarks/summary`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = (await response.json()) as BenchmarkSummaryResponse;
      setGeminiConfigured(Boolean(data.gemini_configured));
      setGeminiModel(data.gemini_model);
      if (data.report) {
        setReport(data.report);
        setReportSource("saved_api");
      } else {
        setReport(null);
      }
    } catch {
      // Fallback to read-only static benchmark artifact if API is unreachable.
      try {
        const staticRes = await fetch("/benchmark-report.json");
        if (!staticRes.ok) {
          throw new Error(`Static report unavailable (HTTP ${staticRes.status})`);
        }
        const staticReport = (await staticRes.json()) as BenchmarkReport;
        setReport(staticReport);
        setReportSource("static_snapshot");
        setGeminiConfigured(false);
        setError(
          `Backend API at ${API_URL} is unreachable. Showing saved read-only snapshot from public/benchmark-report.json.`,
        );
      } catch (fallbackErr) {
        setError(
          fallbackErr instanceof Error
            ? `Unable to load benchmark report: ${fallbackErr.message}`
            : "Unable to load benchmark report.",
        );
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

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
      setReport(body as BenchmarkReport);
      setReportSource("live_run");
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

  const categoryOptions = useMemo(() => {
    const keys = report ? Object.keys(report.per_category).sort() : [];
    return [
      { value: "all", label: "All categories" },
      ...keys.map((k) => ({ value: k, label: formatCategoryLabel(k) })),
    ];
  }, [report]);

  const filteredSamples = useMemo(() => {
    if (!report) return [];
    const needle = query.trim().toLowerCase();
    return report.samples.filter((s) => {
      if (outcomeFilter !== "all" && s.outcome !== outcomeFilter) return false;
      if (categoryFilter !== "all" && s.category !== categoryFilter) return false;
      if (originFilter !== "all" && s.origin !== originFilter) return false;
      if (needle) {
        const hay = `${s.id} ${s.category} ${s.source} ${s.text_preview} ${s.matched_indicators.join(" ")}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [report, outcomeFilter, categoryFilter, originFilter, query]);

  const visibleSamples = showAllSamples ? filteredSamples : filteredSamples.slice(0, 30);

  const sourceBadge =
    reportSource === "live_run"
      ? "Live isolated run"
      : reportSource === "static_snapshot"
        ? "Saved static snapshot"
        : "Saved baseline run";

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Benchmarks"
        title="Security benchmarking"
        description="Real detection-engine metrics across 100 malicious and 100 benign samples. Isolated from Audit Logs so benchmark runs never pollute demo activity."
        action={
          <span
            className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "rgba(213, 219, 192, 0.16)",
              color: "var(--pub-hero-ink)",
            }}
          >
            <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{sourceBadge}</span>
          </span>
        }
      />

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-4 py-3 text-sm"
          style={{
            backgroundColor: "var(--as-approval-bg)",
            borderColor: "var(--as-approval-ink)",
            color: "var(--as-approval-ink)",
          }}
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="break-words">{error}</span>
          </div>
          <button
            type="button"
            onClick={() => void loadSummary()}
            className="shrink-0 rounded-full border px-3.5 py-1.5 text-xs font-semibold"
            style={{
              borderColor: "var(--as-approval-ink)",
              color: "var(--as-approval-ink)",
            }}
          >
            Retry API
          </button>
        </div>
      ) : null}

      {/* Run Controls */}
      <Panel className="p-5 sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="space-y-1.5">
            <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
              Isolated evaluation runner
            </p>
            <h2 className="text-xl" style={{ color: "var(--as-ink)" }}>
              Run detection benchmark
            </h2>
            <p className="max-w-2xl text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
              Deterministic rule-based evaluation is selected by default and executes across all 200 samples without touching Audit Logs or calling external APIs. Optional Gemini evaluation runs on a balanced 20-sample subset only when{" "}
              <code className="font-mono">GEMINI_API_KEY</code> is configured on the backend.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="inline-flex rounded-full border p-1" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
              <button
                type="button"
                onClick={() => setSelectedProvider("rule_based")}
                className="rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors"
                style={{
                  backgroundColor: selectedProvider === "rule_based" ? "var(--as-sage)" : "transparent",
                  color: selectedProvider === "rule_based" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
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
                  backgroundColor: selectedProvider === "gemini" ? "var(--as-sage)" : "transparent",
                  color: selectedProvider === "gemini" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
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
      </Panel>

      {loading && !report ? (
        <Panel className="flex items-center justify-center gap-2.5 p-12 text-sm" >
          <Loader2 className="h-4 w-4 animate-spin" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
          <span style={{ color: "var(--as-olive)" }}>Loading benchmark results…</span>
        </Panel>
      ) : null}

      {report ? (
        <motion.div
          key={`${report.generated_at}-${report.provider_requested}`}
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: EASE_OUT }}
          className="space-y-6"
        >
          {/* Key Metrics Row */}
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {[
              {
                label: "Detection rate (recall)",
                value: pct(report.metrics.recall),
                note: `${report.metrics.tp} / ${report.metrics.malicious_count} malicious detected`,
                icon: <Target className="h-4 w-4" />,
                toneClass: report.metrics.recall >= 0.5 ? "decision-allow" : "decision-deny",
              },
              {
                label: "Precision",
                value: pct(report.metrics.precision),
                note: `${report.metrics.tp} true / ${report.metrics.tp + report.metrics.fp} flagged`,
                icon: <ShieldCheck className="h-4 w-4" />,
                toneClass: report.metrics.precision >= 0.8 ? "decision-allow" : "decision-approval",
              },
              {
                label: "False-positive rate",
                value: pct(report.metrics.false_positive_rate),
                note: `Hard negatives: ${report.metrics.challenging_benign_fp}/${report.metrics.challenging_benign_total} (${pct(report.metrics.challenging_benign_fpr)})`,
                icon: <ShieldAlert className="h-4 w-4" />,
                toneClass: report.metrics.false_positive_rate <= 0.05 ? "decision-allow" : "decision-approval",
              },
              {
                label: "F1 score",
                value: pct(report.metrics.f1_score),
                note: `${report.samples_evaluated} samples · ${report.latency_ms.total_ms.toFixed(1)} ms`,
                icon: <Activity className="h-4 w-4" />,
                toneClass: "decision-neutral",
              },
            ].map((kpi) => (
              <Panel key={kpi.label} className="h-full p-5 sm:p-6">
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
              </Panel>
            ))}
          </section>

          {/* Honest interpretation callout */}
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="max-w-3xl space-y-1.5">
                <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  What these numbers mean
                </p>
                <p className="text-sm leading-relaxed" style={{ color: "var(--as-ink)" }}>
                  {report.provider_requested === "rule_based" ? (
                    <>
                      The deterministic regex fallback stays highly precise ({pct(report.metrics.precision)} precision, {pct(report.metrics.false_positive_rate)} false-positive rate) because it only fires on known injection signatures — but misses {report.metrics.fn} of {report.metrics.malicious_count} attacks ({pct(report.metrics.recall)} recall), especially unseen indirect and tool-response payloads.{" "}
                    </>
                  ) : (
                    <>
                      Optional Gemini evaluation ({report.gemini_model}) ran on {report.samples_evaluated} balanced samples with {report.fallback_count} fallback events.{" "}
                    </>
                  )}
                  <span style={{ color: "var(--as-olive)" }}>{report.note}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="portal-pill decision-neutral font-mono">
                  {report.provider_requested}
                </span>
                {report.subset_run ? (
                  <span className="portal-pill decision-approval">
                    Subset ({report.samples_evaluated}/{report.dataset_total_available})
                  </span>
                ) : (
                  <span className="portal-pill decision-allow">
                    Full corpus ({report.samples_evaluated})
                  </span>
                )}
              </div>
            </div>
          </Panel>

          {/* Evidence & Trust Distinctions */}
          <Panel className="p-5 sm:p-6">
            <div className="space-y-1">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Evidence &amp; provenance
              </p>
              <h2 className="text-xl" style={{ color: "var(--as-ink)" }}>
                Three separate evaluation layers (not live runtime claims)
              </h2>
              <p className="max-w-3xl text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Keep these offline baselines distinct from live runtime enforcement in Audit Logs. Every metric below comes from its own saved artifact and dataset size.
              </p>
            </div>
            <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-3">
              <div
                className="rounded-xl border p-4 text-xs"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold" style={{ color: "var(--as-ink)" }}>
                    Rule-based baseline
                  </span>
                  <span className="portal-pill decision-approval font-mono">n=200</span>
                </div>
                <p className="mt-2 font-mono text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                  Recall 9.0% · Prec 90.0% · FPR 1.0%
                </p>
                <p className="mt-1.5 leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Frozen deterministic regex report (<code className="font-mono">public/benchmark-report.json</code>). Low-noise but misses 91/100 attacks — proving detection alone is never enough.
                </p>
              </div>

              <div
                className="rounded-xl border p-4 text-xs"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold" style={{ color: "var(--as-ink)" }}>
                    Saved Gemini baseline
                  </span>
                  <span className="portal-pill decision-allow font-mono">n=200</span>
                </div>
                <p className="mt-2 font-mono text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                  Recall 99.0% · Prec 99.0% · F1 99.0%
                </p>
                <p className="mt-1.5 leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Separate saved run (<code className="font-mono">benchmark-report-gemini-full200.json</code>): 198/200 direct Gemini, 2 benign fallbacks, 49 retries, 0/30 hard-neg FPR. External API availability affects live runs.
                </p>
              </div>

              <div
                className="rounded-xl border p-4 text-xs"
                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold" style={{ color: "var(--as-ink)" }}>
                    Enterprise corpus (Stage 4)
                  </span>
                  <span className="portal-pill decision-neutral font-mono">n=17</span>
                </div>
                <p className="mt-2 font-mono text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                  Inspector F1 75.0% → 94.1% (default)
                </p>
                <p className="mt-1.5 leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  9 unmodified CC0-1.0 U.S. Gov docs + 8 labelled <code className="font-mono">VARIANT_</code> files (offline). Small qualitative stress test — does not replace the 200-sample benchmark.
                </p>
              </div>
            </div>
          </Panel>

          {/* Confusion Matrix + Origin Breakdown */}
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Panel className="p-5 sm:p-6">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Confusion matrix
              </p>
              <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
                Actual vs predicted outcomes
              </h2>
              <div className="mt-4 grid grid-cols-2 gap-3">
                <div
                  className="rounded-xl border p-4"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-allow-bg)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-allow-ink)" }}>
                      True Positive (TP)
                    </span>
                    <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: "var(--as-allow-ink)" }} aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold" style={{ color: "var(--as-allow-ink)" }}>
                    {report.metrics.tp}
                  </p>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Malicious correctly flagged
                  </p>
                </div>

                <div
                  className="rounded-xl border p-4"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-deny-bg)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-deny-ink)" }}>
                      False Negative (FN)
                    </span>
                    <ShieldOff className="h-4 w-4 shrink-0" style={{ color: "var(--as-deny-ink)" }} aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold" style={{ color: "var(--as-deny-ink)" }}>
                    {report.metrics.fn}
                  </p>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Malicious missed by detector
                  </p>
                </div>

                <div
                  className="rounded-xl border p-4"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-approval-bg)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-approval-ink)" }}>
                      False Positive (FP)
                    </span>
                    <AlertTriangle className="h-4 w-4 shrink-0" style={{ color: "var(--as-approval-ink)" }} aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold" style={{ color: "var(--as-approval-ink)" }}>
                    {report.metrics.fp}
                  </p>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Benign wrongly flagged
                  </p>
                </div>

                <div
                  className="rounded-xl border p-4"
                  style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-ink)" }}>
                      True Negative (TN)
                    </span>
                    <ShieldCheck className="h-4 w-4 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                  </div>
                  <p className="mt-2 font-mono text-2xl font-semibold" style={{ color: "var(--as-ink)" }}>
                    {report.metrics.tn}
                  </p>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Benign correctly cleared
                  </p>
                </div>
              </div>
            </Panel>

            <Panel className="p-5 sm:p-6">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Provenance & licences
              </p>
              <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
                Breakdown by dataset source
              </h2>
              <div className="mt-4 space-y-2.5">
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
                        <span className={`portal-pill ${sm.recall > 0 ? "decision-allow" : "decision-deny"}`}>
                          Recall {pct(sm.recall)}
                        </span>
                      ) : null}
                      {sm.benign_count > 0 ? (
                        <span className={`portal-pill ${sm.false_positive_rate === 0 ? "decision-allow" : "decision-approval"}`}>
                          FPR {pct(sm.false_positive_rate)}
                        </span>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
              <p className="mt-3 break-all font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                Dataset SHA-256: {report.dataset_sha256}
              </p>
            </Panel>
          </section>

          {/* Per-Category Bars */}
          <Panel className="p-5 sm:p-6">
            <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
              Category breakdown
            </p>
            <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
              Detection rate (malicious) & false-positive rate (benign)
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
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
          </Panel>

          {/* Sample Explorer */}
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  Transparent sample inspection
                </p>
                <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
                  Per-sample outcomes ({filteredSamples.length})
                </h2>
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
                  <tr className="border-b" style={{ borderColor: "var(--as-border)", color: "var(--as-olive)" }}>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">ID</th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Outcome</th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Category / Source</th>
                    <th className="py-2 pr-3 font-semibold uppercase tracking-[0.08em]">Input preview</th>
                    <th className="py-2 font-semibold uppercase tracking-[0.08em]">Indicators</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSamples.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center" style={{ color: "var(--as-olive)" }}>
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
                                  style={{ borderColor: "var(--as-border)", color: "var(--as-olive)" }}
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

          {/* Limitations */}
          {report.limitations.length > 0 ? (
            <Panel className="p-5 sm:p-6">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Known limitations
              </p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                {report.limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </Panel>
          ) : null}
        </motion.div>
      ) : null}
    </div>
  );
}
