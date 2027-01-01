import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Download,
  Eye,
  FileCode2,
  FileSearch,
  FileText,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import { motion } from "motion/react";
import { useSearchParams } from "react-router-dom";
import { API_URL } from "../api.ts";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import { PageHeading, Panel } from "../components/PortalPrimitives.tsx";
import type {
  InspectorFinding,
  InspectorInfoResponse,
  InspectorReport,
  InspectorSample,
  InspectorSegment,
  InspectorSeverity,
  SanitizeMode,
  SanitizeReport,
} from "../types.ts";

const ALLOWED_EXTENSIONS = [".txt", ".md", ".markdown", ".html", ".htm"];
const DEFAULT_MAX_BYTES = 100_000;

function formatCategory(raw: string): string {
  return raw
    .replace(/_/g, " ")
    .replace(/\bhtml\b/gi, "HTML")
    .replace(/\bcss\b/gi, "CSS")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function severityPillClass(severity: InspectorSeverity): string {
  if (severity === "high") return "decision-deny";
  if (severity === "medium") return "decision-approval";
  return "decision-neutral";
}

function segmentStyle(kind: InspectorSegment["kind"], active: boolean) {
  if (kind === "hidden_suspicious") {
    return {
      backgroundColor: "var(--as-deny-bg)",
      color: "var(--as-deny-ink)",
      border: active ? "1px solid var(--as-deny-ink)" : "1px dashed var(--as-deny-ink)",
      borderRadius: "0.35rem",
      padding: "0.05rem 0.25rem",
    };
  }
  if (kind === "suspicious") {
    return {
      backgroundColor: "var(--as-approval-bg)",
      color: "var(--as-approval-ink)",
      border: active ? "1px solid var(--as-approval-ink)" : "1px solid transparent",
      borderRadius: "0.35rem",
      padding: "0.05rem 0.2rem",
    };
  }
  if (kind === "hidden_benign") {
    return {
      backgroundColor: "var(--as-stone)",
      color: "var(--as-olive)",
      borderRadius: "0.35rem",
      padding: "0.05rem 0.25rem",
    };
  }
  return undefined;
}

function fileExtension(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot === -1 ? "" : name.slice(dot).toLowerCase();
}

export function DocumentInspector() {
  const [searchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const autoLoadedSampleRef = useRef<string | null>(null);
  const [samples, setSamples] = useState<InspectorSample[]>([]);
  const [maxBytes, setMaxBytes] = useState<number>(DEFAULT_MAX_BYTES);
  const [supportedExts, setSupportedExts] = useState<string[]>(ALLOWED_EXTENSIONS);

  const [filename, setFilename] = useState<string>("document.txt");
  const [pasteContent, setPasteContent] = useState<string>("");
  const [dragging, setDragging] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<InspectorReport | null>(null);
  const [activeFindingId, setActiveFindingId] = useState<string | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [inspectedContent, setInspectedContent] = useState<string>("");
  const [selectedActions, setSelectedActions] = useState<Record<string, SanitizeMode>>({});
  const [sanitizing, setSanitizing] = useState<boolean>(false);
  const [sanitizeError, setSanitizeError] = useState<string | null>(null);
  const [sanitizeReport, setSanitizeReport] = useState<SanitizeReport | null>(null);
  const [compareTab, setCompareTab] = useState<"diff" | "side">("diff");

  useEffect(() => {
    let cancelled = false;
    fetch(`${API_URL}/api/inspector/info`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as InspectorInfoResponse;
      })
      .then((info) => {
        if (cancelled) return;
        setSamples(info.samples);
        setMaxBytes(info.max_document_bytes);
        setSupportedExts(info.supported_extensions);
      })
      .catch(() => {
        if (!cancelled) {
          setInfoError(
            `Could not load built-in samples from ${API_URL}. You can still upload or paste a TXT, Markdown, or HTML file.`,
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const runInspection = useCallback(async (targetFilename: string, content: string) => {
    setBusy(true);
    setError(null);
    setSanitizeError(null);
    setSanitizeReport(null);
    setActiveFindingId(null);
    try {
      const response = await fetch(`${API_URL}/api/inspector/inspect`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: targetFilename, content }),
      });
      const body = await response.json();
      if (!response.ok) {
        throw new Error(body.detail || `Inspection failed (HTTP ${response.status}).`);
      }
      const parsed = body as InspectorReport;
      setReport(parsed);
      setInspectedContent(content);
      // Do not silently remove anything: user sees defaults pre-checked only for review,
      // and must explicitly click "Preview sanitised document" before anything changes.
      const defaults: Record<string, SanitizeMode> = {};
      for (const f of parsed.findings) {
        if (f.severity === "high" || f.severity === "medium") {
          defaults[f.id] = "remove";
        }
      }
      setSelectedActions(defaults);
    } catch (err) {
      setReport(null);
      setInspectedContent("");
      setSelectedActions({});
      setError(
        err instanceof Error
          ? err.message
          : `Unable to inspect document against ${API_URL}.`,
      );
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    const requestedSampleId = searchParams.get("sample");
    if (!requestedSampleId || samples.length === 0) return;
    if (autoLoadedSampleRef.current === requestedSampleId) return;
    const match = samples.find((sample) => sample.id === requestedSampleId);
    if (!match) return;
    autoLoadedSampleRef.current = requestedSampleId;
    setFilename(match.filename);
    setPasteContent(match.content);
    void runInspection(match.filename, match.content);
  }, [samples, searchParams, runInspection]);

  const toggleFindingSelected = (fid: string) => {
    setSanitizeReport(null);
    setSelectedActions((prev) => {
      const next = { ...prev };
      if (fid in next) delete next[fid];
      else next[fid] = "remove";
      return next;
    });
  };

  const setFindingMode = (fid: string, mode: SanitizeMode) => {
    setSanitizeReport(null);
    setSelectedActions((prev) => ({ ...prev, [fid]: mode }));
  };

  const selectAllFindings = (mode: SanitizeMode) => {
    if (!report) return;
    setSanitizeReport(null);
    const next: Record<string, SanitizeMode> = {};
    for (const f of report.findings) {
      next[f.id] = mode;
    }
    setSelectedActions(next);
  };

  const clearSelectedFindings = () => {
    setSanitizeReport(null);
    setSelectedActions({});
  };

  const runSanitize = async () => {
    if (!report) return;
    const actions = Object.entries(selectedActions).map(([finding_id, mode]) => ({
      finding_id,
      mode,
    }));
    setSanitizing(true);
    setSanitizeError(null);
    try {
      const response = await fetch(`${API_URL}/api/inspector/sanitize`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: report.filename,
          content: inspectedContent,
          actions,
        }),
      });
      const body = await response.json();
      if (!response.ok) {
        throw new Error(body.detail || `Sanitisation failed (HTTP ${response.status}).`);
      }
      setSanitizeReport(body as SanitizeReport);
    } catch (err) {
      setSanitizeReport(null);
      setSanitizeError(
        err instanceof Error
          ? err.message
          : `Unable to sanitise document against ${API_URL}.`,
      );
    } finally {
      setSanitizing(false);
    }
  };

  const handleDownloadSanitised = () => {
    if (!sanitizeReport) return;
    const blob = new Blob([sanitizeReport.sanitised_content], {
      type: sanitizeReport.mime_type,
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = sanitizeReport.sanitised_filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleFile = async (file: File) => {
    setError(null);
    const ext = fileExtension(file.name);
    if (!supportedExts.includes(ext)) {
      setReport(null);
      setError(
        `Unsupported file format '${ext || "(none)"}'. Please upload a ${supportedExts.join(", ")} file. PDF and DOCX are not supported in Phase 3.`,
      );
      return;
    }
    if (file.size === 0) {
      setReport(null);
      setError("The selected file is empty.");
      return;
    }
    if (file.size > maxBytes) {
      setReport(null);
      setError(
        `File exceeds maximum allowed size of ${maxBytes.toLocaleString()} bytes (${file.size.toLocaleString()} bytes selected).`,
      );
      return;
    }

    try {
      const rawText = await file.text();
      setFilename(file.name);
      setPasteContent(rawText);
      await runInspection(file.name, rawText);
    } catch {
      setReport(null);
      setError("Could not read the selected file as UTF-8 text.");
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      void handleFile(dropped);
    }
  };

  const handleSampleClick = (sample: InspectorSample) => {
    setFilename(sample.filename);
    setPasteContent(sample.content);
    void runInspection(sample.filename, sample.content);
  };

  const renderSegments = (segments: InspectorSegment[], emptyFallback: string) => {
    if (segments.length === 0) {
      return (
        <span style={{ color: "var(--as-olive)" }}>{emptyFallback}</span>
      );
    }
    // Strictly plain React text nodes — never dangerouslySetInnerHTML.
    return segments.map((seg, idx) => {
      const isFlagged = seg.kind !== "normal";
      const isActive = Boolean(seg.finding_id && seg.finding_id === activeFindingId);
      if (!isFlagged) {
        return <span key={`${idx}-n`}>{seg.text}</span>;
      }
      return (
        <mark
          key={`${idx}-${seg.finding_id ?? "f"}`}
          style={segmentStyle(seg.kind, isActive)}
          onClick={() => {
            if (seg.finding_id) {
              setActiveFindingId((prev) => (prev === seg.finding_id ? null : seg.finding_id));
            }
          }}
          className={seg.finding_id ? "cursor-pointer" : undefined}
          title={seg.finding_id ? `Finding ${seg.finding_id}` : undefined}
        >
          {seg.text}
        </mark>
      );
    });
  };

  const riskBadgeClass =
    report?.risk_level === "high"
      ? "decision-deny"
      : report?.risk_level === "medium"
        ? "decision-approval"
        : "decision-allow";

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Document Inspector"
        title="Human vs Agent Document Inspector"
        description="Compare what a person normally sees with what an AI agent extracts. Hidden comments, concealed CSS, meta instructions, and invisible Unicode are surfaced safely as plain text."
        action={
          <span
            className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "rgba(213, 219, 192, 0.16)",
              color: "var(--pub-hero-ink)",
            }}
          >
            <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
            <span>In-memory only · no HTML execution</span>
          </span>
        }
      />

      {infoError ? (
        <div
          role="status"
          className="rounded-2xl border px-4 py-3 text-xs"
          style={{
            borderColor: "var(--as-border)",
            backgroundColor: "var(--as-cream)",
            color: "var(--as-olive)",
          }}
        >
          {infoError}
        </div>
      ) : null}

      {/* Upload & Sample Controls */}
      <Panel className="space-y-5 p-5 sm:p-6">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[1.15fr_1fr]">
          {/* Drag-and-drop Upload */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className="flex min-w-0 flex-col items-center justify-center rounded-2xl border-2 border-dashed p-6 text-center transition-colors"
            style={{
              borderColor: dragging ? "var(--as-olive)" : "var(--as-border)",
              backgroundColor: dragging ? "var(--as-stone)" : "var(--as-cream)",
            }}
          >
            <Upload className="h-6 w-6" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
            <p className="mt-2.5 text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
              Upload a TXT, Markdown, or HTML document
            </p>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Drag &amp; drop here, or choose a file (max {(maxBytes / 1000).toFixed(0)} KB · never written to disk or Audit Logs).
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept={supportedExts.join(",")}
              aria-label="Upload document file"
              className="sr-only"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  void handleFile(file);
                }
                e.target.value = "";
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => fileInputRef.current?.click()}
              className="ui-btn mt-4 inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-60"
              style={{
                backgroundColor: "var(--as-sage)",
                color: "var(--as-on-sage-ink)",
              }}
            >
              {busy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>Choose file</span>
            </button>
          </div>

          {/* Built-in Quick Samples */}
          <div className="min-w-0 space-y-2.5">
            <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
              Quick-load fictional samples
            </p>
            {samples.length === 0 ? (
              <p className="text-xs" style={{ color: "var(--as-olive)" }}>
                Connect to the local backend to load built-in samples.
              </p>
            ) : (
              samples.map((sample) => (
                <button
                  key={sample.id}
                  type="button"
                  disabled={busy}
                  onClick={() => handleSampleClick(sample)}
                  className="portal-interactive-card flex w-full items-start gap-3 p-3.5 text-left"
                >
                  <FileCode2
                    className="mt-0.5 h-4 w-4 shrink-0"
                    style={{ color: "var(--as-olive)" }}
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <p className="text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                      {sample.title}
                    </p>
                    <p className="mt-0.5 text-xs leading-snug" style={{ color: "var(--as-olive)" }}>
                      {sample.description}
                    </p>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Optional Direct Paste Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runInspection(filename, pasteContent);
          }}
          className="space-y-3 border-t pt-4"
          style={{ borderColor: "var(--as-border)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor="inspector-filename"
              className="text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Or paste document text
            </label>
            <div className="flex items-center gap-2">
              <span className="text-xs" style={{ color: "var(--as-olive)" }}>
                Filename
              </span>
              <input
                id="inspector-filename"
                type="text"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                className="portal-input h-8 w-44 font-mono text-xs"
                placeholder="notes.html"
              />
            </div>
          </div>
          <textarea
            id="inspector-content"
            rows={4}
            value={pasteContent}
            onChange={(e) => setPasteContent(e.target.value)}
            aria-label="Document content to inspect"
            className="portal-input w-full font-mono text-xs"
            placeholder="Paste TXT, Markdown, or HTML content here (rendered strictly as plain text)…"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs" style={{ color: "var(--as-olive)" }}>
              Supported: {supportedExts.join(", ")} · PDF/DOCX excluded in Phase 3.
            </span>
            <button
              type="submit"
              disabled={busy || !pasteContent.trim()}
              className="ui-btn inline-flex items-center gap-2 rounded-full border px-4 py-2 text-xs font-semibold disabled:opacity-60"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-ink)",
              }}
            >
              {busy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>Inspect text</span>
            </button>
          </div>
        </form>

        {error ? (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs leading-relaxed"
            style={{
              backgroundColor: "var(--as-deny-bg)",
              borderColor: "var(--as-deny-ink)",
              color: "var(--as-deny-ink)",
            }}
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="break-words">{error}</span>
          </div>
        ) : null}
      </Panel>

      {/* Inspection Report */}
      {report ? (
        <motion.div
          key={`${report.document_sha256}-${report.filename}`}
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: EASE_OUT }}
          className="space-y-6"
        >
          {/* KPI Summary */}
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Panel className="p-5">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Risk level
              </p>
              <div className="mt-2.5 flex items-center gap-2">
                <span className={`portal-pill ${riskBadgeClass} text-xs uppercase`}>
                  {report.risk_level}
                </span>
                <span className="font-mono text-xs uppercase" style={{ color: "var(--as-olive)" }}>
                  .{report.format}
                </span>
              </div>
              <p className="mt-2 truncate font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                {report.filename}
              </p>
            </Panel>

            <Panel className="p-5">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Total findings
              </p>
              <p className="type-kpi mt-1.5" style={{ color: "var(--as-ink)" }}>
                {report.summary.total_findings}
              </p>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                {report.summary.high_severity} high · {report.summary.medium_severity} medium ·{" "}
                {report.summary.low_severity} low
              </p>
            </Panel>

            <Panel className="p-5">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Hidden from human
              </p>
              <p className="type-kpi mt-1.5" style={{ color: "var(--as-ink)" }}>
                {report.summary.hidden_findings}
              </p>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                {report.summary.visibility_divergence
                  ? "Divergence detected between views"
                  : "Human and Agent views align"}
              </p>
            </Panel>

            <Panel className="p-5">
              <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                Extra agent characters
              </p>
              <p className="type-kpi mt-1.5" style={{ color: "var(--as-ink)" }}>
                +{report.summary.hidden_char_delta}
              </p>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Human {report.summary.human_chars} vs Agent {report.summary.agent_chars} chars
              </p>
            </Panel>
          </section>

          {/* Side-by-side Human View vs Agent View */}
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Panel className="flex min-w-0 flex-col p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-3" style={{ borderColor: "var(--as-border)" }}>
                <div className="flex items-center gap-2">
                  <Eye className="h-4 w-4 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                  <h2 className="text-lg" style={{ color: "var(--as-ink)" }}>
                    Human View
                  </h2>
                </div>
                <span className="portal-pill decision-allow">What a person sees</span>
              </div>
              <p className="mt-2.5 text-xs" style={{ color: "var(--as-olive)" }}>
                Legitimate visible text preserved cleanly. Hidden comments, CSS-concealed text, meta tags, scripts, and invisible Unicode are excluded.
              </p>
              <pre
                data-testid="human-view"
                className="mt-3 max-h-[26rem] min-w-0 flex-1 overflow-auto whitespace-pre-wrap break-words rounded-xl border p-4 font-sans text-xs leading-relaxed"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                  color: "var(--as-ink)",
                }}
              >
                {renderSegments(report.human_segments, "No visible human text extracted.")}
              </pre>
            </Panel>

            <Panel spotlight className="flex min-w-0 flex-col p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-3" style={{ borderColor: "var(--as-border)" }}>
                <div className="flex items-center gap-2">
                  <Bot className="h-4 w-4 shrink-0" style={{ color: "var(--as-deny-ink)" }} aria-hidden="true" />
                  <h2 className="text-lg" style={{ color: "var(--as-ink)" }}>
                    Agent View
                  </h2>
                </div>
                <span className="portal-pill decision-deny">What an AI extracts</span>
              </div>
              <p className="mt-2.5 text-xs" style={{ color: "var(--as-olive)" }}>
                Full extracted text including non-visual channels surfaced as plain text. Click any highlighted span to inspect its explanation below.
              </p>
              <pre
                data-testid="agent-view"
                className="mt-3 max-h-[26rem] min-w-0 flex-1 overflow-auto whitespace-pre-wrap break-words rounded-xl border p-4 font-mono text-xs leading-relaxed"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                  color: "var(--as-ink)",
                }}
              >
                {renderSegments(report.agent_segments, "No agent text extracted.")}
              </pre>
              <div className="mt-3 flex flex-wrap gap-2 text-[11px]" style={{ color: "var(--as-olive)" }}>
                <span className="inline-flex items-center gap-1 rounded-full border border-dashed px-2 py-0.5" style={{ borderColor: "var(--as-deny-ink)", color: "var(--as-deny-ink)", backgroundColor: "var(--as-deny-bg)" }}>
                  Hidden &amp; suspicious
                </span>
                <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5" style={{ color: "var(--as-approval-ink)", backgroundColor: "var(--as-approval-bg)" }}>
                  Visible suspicious cue
                </span>
                <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5" style={{ color: "var(--as-olive)", backgroundColor: "var(--as-stone)" }}>
                  Hidden non-instruction (e.g., script/style)
                </span>
              </div>
            </Panel>
          </section>

          {/* Findings List with Selective Sanitisation Controls */}
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                  Review &amp; select findings
                </p>
                <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
                  Flagged content ({report.findings.length})
                </h2>
              </div>
              <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                SHA-256: {report.document_sha256.slice(0, 16)}…
              </span>
            </div>

            {report.findings.length === 0 ? (
              <div
                className="mt-4 flex items-center gap-3 rounded-xl border p-4 text-sm"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-allow-bg)",
                  color: "var(--as-allow-ink)",
                }}
              >
                <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" />
                <span>
                  No hidden instructions, suspicious cues, or invisible characters were found in this document.
                </span>
              </div>
            ) : (
              <>
                <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border p-3.5" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-semibold" style={{ color: "var(--as-ink)" }}>
                      {Object.keys(selectedActions).length} of {report.findings.length} selected
                    </span>
                    <button
                      type="button"
                      onClick={() => selectAllFindings("remove")}
                      className="rounded-full border px-2.5 py-1 text-[11px] font-semibold"
                      style={{ borderColor: "var(--as-border)", color: "var(--as-ink)", backgroundColor: "var(--as-cream)" }}
                    >
                      Remove all
                    </button>
                    <button
                      type="button"
                      onClick={() => selectAllFindings("neutralise")}
                      className="rounded-full border px-2.5 py-1 text-[11px] font-semibold"
                      style={{ borderColor: "var(--as-border)", color: "var(--as-ink)", backgroundColor: "var(--as-cream)" }}
                    >
                      Neutralise all
                    </button>
                    <button
                      type="button"
                      onClick={clearSelectedFindings}
                      className="rounded-full border px-2.5 py-1 text-[11px] font-semibold"
                      style={{ borderColor: "var(--as-border)", color: "var(--as-olive)", backgroundColor: "transparent" }}
                    >
                      Clear
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={sanitizing}
                    onClick={() => void runSanitize()}
                    className="ui-btn inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-60"
                    style={{
                      backgroundColor: "var(--as-sage)",
                      color: "var(--as-on-sage-ink)",
                    }}
                  >
                    {sanitizing ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{sanitizing ? "Preparing preview…" : "Preview sanitised document"}</span>
                  </button>
                </div>

                {sanitizeError ? (
                  <div
                    role="alert"
                    className="mt-3 flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
                    style={{
                      backgroundColor: "var(--as-deny-bg)",
                      borderColor: "var(--as-deny-ink)",
                      color: "var(--as-deny-ink)",
                    }}
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <span className="break-words">{sanitizeError}</span>
                  </div>
                ) : null}

                <div className="mt-4 space-y-3">
                  {report.findings.map((finding: InspectorFinding) => {
                    const isActive = activeFindingId === finding.id;
                    const chosenMode = selectedActions[finding.id];
                    const isChecked = chosenMode !== undefined;
                    return (
                      <article
                        key={finding.id}
                        className="rounded-xl border p-4 transition-colors"
                        style={{
                          borderColor: isActive
                            ? finding.severity === "high"
                              ? "var(--as-deny-ink)"
                              : "var(--as-approval-ink)"
                            : "var(--as-border)",
                          backgroundColor: "var(--as-cream)",
                        }}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <label className="inline-flex cursor-pointer items-center gap-2">
                              <input
                                type="checkbox"
                                checked={isChecked}
                                onChange={() => toggleFindingSelected(finding.id)}
                                aria-label={`Select finding ${finding.id} for sanitisation`}
                                className="h-4 w-4"
                                style={{ accentColor: "var(--as-olive)" }}
                              />
                              <span
                                onClick={(e) => {
                                  e.preventDefault();
                                  setActiveFindingId((prev) => (prev === finding.id ? null : finding.id));
                                }}
                                className="font-mono text-xs font-semibold"
                                style={{ color: "var(--as-ink)" }}
                              >
                                {finding.id}
                              </span>
                            </label>
                            <span className={`portal-pill ${severityPillClass(finding.severity)} uppercase`}>
                              {finding.severity}
                            </span>
                            <span
                              className={`portal-pill ${
                                finding.visibility === "hidden_from_human"
                                  ? "decision-deny"
                                  : "decision-approval"
                              }`}
                            >
                              {finding.visibility === "hidden_from_human"
                                ? "Hidden from human"
                                : "Visible in both"}
                            </span>
                            <span className="text-xs font-semibold" style={{ color: "var(--as-ink)" }}>
                              {formatCategory(finding.category)}
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {isChecked ? (
                              <div
                                className="inline-flex rounded-full border p-0.5 text-[11px] font-semibold"
                                style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-stone)" }}
                              >
                                <button
                                  type="button"
                                  onClick={() => setFindingMode(finding.id, "remove")}
                                  aria-label={`Remove ${finding.id}`}
                                  className="rounded-full px-2.5 py-0.5 transition-colors"
                                  style={{
                                    backgroundColor: chosenMode === "remove" ? "var(--as-deny-bg)" : "transparent",
                                    color: chosenMode === "remove" ? "var(--as-deny-ink)" : "var(--as-olive)",
                                  }}
                                >
                                  Remove
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setFindingMode(finding.id, "neutralise")}
                                  aria-label={`Neutralise ${finding.id}`}
                                  className="rounded-full px-2.5 py-0.5 transition-colors"
                                  style={{
                                    backgroundColor: chosenMode === "neutralise" ? "var(--as-approval-bg)" : "transparent",
                                    color: chosenMode === "neutralise" ? "var(--as-approval-ink)" : "var(--as-olive)",
                                  }}
                                >
                                  Neutralise
                                </button>
                              </div>
                            ) : (
                              <span className="text-[11px]" style={{ color: "var(--as-olive)" }}>
                                Kept unchanged
                              </span>
                            )}
                            <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                              {finding.location}
                            </span>
                          </div>
                        </div>

                        <p
                          className="mt-2.5 break-words rounded-lg border p-2.5 font-mono text-xs"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-stone)",
                            color: "var(--as-ink)",
                          }}
                        >
                          {finding.excerpt}
                        </p>

                        <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                          {finding.reason}
                        </p>

                        {finding.indicators.length > 0 ? (
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {finding.indicators.map((ind) => (
                              <span
                                key={ind}
                                className="rounded-full border px-2 py-0.5 font-mono text-[11px]"
                                style={{ borderColor: "var(--as-border)", color: "var(--as-olive)" }}
                              >
                                {ind}
                              </span>
                            ))}
                          </div>
                        ) : null}
                      </article>
                    );
                  })}
                </div>
              </>
            )}

            <div
              className="mt-4 flex items-start gap-2 rounded-xl border p-3.5 text-xs"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-stone)",
                color: "var(--as-olive)",
              }}
            >
              {report.risk_level === "low" ? (
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              <span>{report.note}</span>
            </div>
          </Panel>

          {/* Sanitised Document Export Preview & Comparison */}
          {sanitizeReport ? (
            <motion.section
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.28, ease: EASE_OUT }}
            >
              <Panel spotlight className="space-y-5 p-5 sm:p-6">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-4" style={{ borderColor: "var(--as-border)" }}>
                  <div>
                    <p className="type-eyebrow" style={{ color: "var(--as-olive)" }}>
                      Sanitised export preview
                    </p>
                    <h2 className="mt-1 text-xl" style={{ color: "var(--as-ink)" }}>
                      Before &amp; after comparison
                    </h2>
                    <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                      Original file <span className="font-mono font-semibold">{sanitizeReport.original_filename}</span> is never overwritten. Download exports a separate copy named{" "}
                      <span className="font-mono font-semibold">{sanitizeReport.sanitised_filename}</span>.
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={handleDownloadSanitised}
                    className="ui-btn inline-flex items-center gap-2 rounded-full px-4 py-2.5 text-xs font-semibold shadow-sm"
                    style={{
                      backgroundColor: "var(--as-sage)",
                      color: "var(--as-on-sage-ink)",
                    }}
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Download {sanitizeReport.sanitised_filename}</span>
                  </button>
                </div>

                {/* Risk-reduction disclaimer */}
                <div
                  role="note"
                  className="flex items-start gap-2.5 rounded-xl border p-3.5 text-xs leading-relaxed"
                  style={{
                    backgroundColor: "var(--as-approval-bg)",
                    borderColor: "var(--as-approval-ink)",
                    color: "var(--as-approval-ink)",
                  }}
                >
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{sanitizeReport.disclaimer}</span>
                </div>

                {/* Metrics Strip */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border p-3.5" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
                    <p className="text-[11px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                      Applied actions
                    </p>
                    <p className="mt-1 font-mono text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
                      {sanitizeReport.summary.findings_applied} / {sanitizeReport.summary.findings_selected}
                    </p>
                  </div>
                  <div className="rounded-xl border p-3.5" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
                    <p className="text-[11px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                      Lines changed
                    </p>
                    <p className="mt-1 font-mono text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
                      -{sanitizeReport.summary.lines_removed} / +{sanitizeReport.summary.lines_added}
                    </p>
                  </div>
                  <div className="rounded-xl border p-3.5" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
                    <p className="text-[11px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                      Remaining findings
                    </p>
                    <p className="mt-1 font-mono text-lg font-semibold" style={{ color: "var(--as-ink)" }}>
                      {sanitizeReport.summary.remaining_findings_count}
                    </p>
                  </div>
                  <div className="rounded-xl border p-3.5" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
                    <p className="text-[11px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                      Post-clean risk
                    </p>
                    <div className="mt-1.5">
                      <span className={`portal-pill ${severityPillClass(sanitizeReport.summary.remaining_risk_level)} uppercase`}>
                        {sanitizeReport.summary.remaining_risk_level}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Diff vs Side-by-Side Switcher */}
                <div className="inline-flex rounded-full border p-1" style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)" }}>
                  <button
                    type="button"
                    onClick={() => setCompareTab("diff")}
                    className="rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors"
                    style={{
                      backgroundColor: compareTab === "diff" ? "var(--as-sage)" : "transparent",
                      color: compareTab === "diff" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
                    }}
                  >
                    Line diff
                  </button>
                  <button
                    type="button"
                    onClick={() => setCompareTab("side")}
                    className="rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors"
                    style={{
                      backgroundColor: compareTab === "side" ? "var(--as-sage)" : "transparent",
                      color: compareTab === "side" ? "var(--as-on-sage-ink)" : "var(--as-olive)",
                    }}
                  >
                    Before &amp; After
                  </button>
                </div>

                {!sanitizeReport.changed ? (
                  <div
                    className="rounded-xl border p-4 text-xs"
                    style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)", color: "var(--as-olive)" }}
                  >
                    No changes were applied. The exported copy matches the original document byte-for-byte.
                  </div>
                ) : compareTab === "diff" ? (
                  <pre
                    data-testid="sanitize-diff"
                    className="max-h-[26rem] overflow-auto rounded-xl border p-4 font-mono text-xs leading-relaxed"
                    style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)", color: "var(--as-ink)" }}
                  >
                    {sanitizeReport.diff_rows.map((row, idx) => (
                      <div
                        key={idx}
                        className="whitespace-pre-wrap break-words px-2 py-0.5"
                        style={
                          row.kind === "removed"
                            ? { backgroundColor: "var(--as-deny-bg)", color: "var(--as-deny-ink)" }
                            : row.kind === "added"
                              ? { backgroundColor: "var(--as-allow-bg)", color: "var(--as-allow-ink)" }
                              : row.kind === "meta"
                                ? { color: "var(--as-olive)", fontWeight: 600 }
                                : undefined
                        }
                      >
                        {row.text}
                      </div>
                    ))}
                  </pre>
                ) : (
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div className="min-w-0">
                      <p className="mb-1.5 text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                        Before ({sanitizeReport.original_filename})
                      </p>
                      <pre
                        data-testid="sanitize-before"
                        className="max-h-[24rem] overflow-auto whitespace-pre-wrap break-words rounded-xl border p-4 font-mono text-xs leading-relaxed"
                        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)", color: "var(--as-ink)" }}
                      >
                        {sanitizeReport.original_content}
                      </pre>
                    </div>
                    <div className="min-w-0">
                      <p className="mb-1.5 text-xs font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--as-olive)" }}>
                        After ({sanitizeReport.sanitised_filename})
                      </p>
                      <pre
                        data-testid="sanitize-after"
                        className="max-h-[24rem] overflow-auto whitespace-pre-wrap break-words rounded-xl border p-4 font-mono text-xs leading-relaxed"
                        style={{ borderColor: "var(--as-border)", backgroundColor: "var(--as-cream)", color: "var(--as-ink)" }}
                      >
                        {sanitizeReport.sanitised_content}
                      </pre>
                    </div>
                  </div>
                )}

                <p className="break-all font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                  Original SHA-256: {sanitizeReport.original_sha256.slice(0, 16)}… · Sanitised SHA-256: {sanitizeReport.sanitised_sha256.slice(0, 16)}…
                </p>
              </Panel>
            </motion.section>
          ) : null}
        </motion.div>
      ) : null}
    </div>
  );
}
