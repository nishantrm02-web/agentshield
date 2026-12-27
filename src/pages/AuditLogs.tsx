import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  Clock3,
  FileText,
  Mail,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import { useSearchParams } from "react-router-dom";
import { CountUp } from "../components/CountUp.tsx";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import {
  DecisionBadge,
  PageHeading,
  Panel,
  decisionLabel,
  eventOutcome,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import {
  WINDOW_OPTIONS,
  eventsInRange,
  formatEventAgent,
  formatEventTarget,
  formatEventTime,
  isTimeRange,
  localDateKey,
} from "../portal/portalUtils.ts";
import type { EventRecord, TimeRange } from "../types.ts";

const TOOL_OPTIONS = [
  { value: "all", label: "All activity types" },
  { value: "read_file", label: "read_file (Tool)" },
  { value: "lookup_notes", label: "lookup_notes (Tool)" },
  { value: "send_email", label: "send_email (Tool)" },
  { value: "threat_scan", label: "threat_scan (Scan)" },
  { value: "permission_check", label: "permission_check (Policy)" },
  { value: "approval", label: "approval (Human review)" },
];

const DECISION_OPTIONS = [
  { value: "all", label: "All outcomes" },
  { value: "allowed", label: "Allow" },
  { value: "blocked", label: "Deny" },
  { value: "approval_required", label: "Require Approval" },
  { value: "simulated", label: "Simulated" },
];

const TOOL_EVENT_NAMES = new Set(["read_file", "lookup_notes", "send_email"]);

function eventCategoryLabel(tool: string): string {
  if (tool === "threat_scan") return "Threat scan";
  if (tool === "permission_check") return "Permission check";
  if (tool === "approval") return "Approval outcome";
  return "Tool attempt";
}

function eventIcon(tool: string) {
  if (tool === "send_email") return <Mail className="h-4 w-4" aria-hidden="true" />;
  if (tool === "lookup_notes") return <Search className="h-4 w-4" aria-hidden="true" />;
  if (tool === "approval") return <Clock3 className="h-4 w-4" aria-hidden="true" />;
  if (tool === "threat_scan") return <ShieldAlert className="h-4 w-4" aria-hidden="true" />;
  if (tool === "permission_check") return <ShieldCheck className="h-4 w-4" aria-hidden="true" />;
  return <FileText className="h-4 w-4" aria-hidden="true" />;
}

function executionMeta(event: EventRecord): { label: string; className: string } {
  const status = String(event.detail.execution_status ?? "").toLowerCase();
  const executed = event.detail.executed;

  if (status === "simulated") {
    return { label: "Simulated (not sent)", className: "decision-neutral" };
  }
  if (status === "pending_approval" || status === "awaiting_approval") {
    return { label: "Awaiting approval", className: "decision-approval" };
  }
  if (executed === true || status === "executed") {
    return { label: "Executed", className: "decision-allow" };
  }
  if (executed === false || status === "not_executed" || status === "blocked") {
    return { label: "Not executed", className: "decision-deny" };
  }
  if (event.decision === "simulated") {
    return { label: "Simulated (not sent)", className: "decision-neutral" };
  }
  if (event.decision === "approval_required") {
    return { label: "Awaiting approval", className: "decision-approval" };
  }
  if (event.decision === "allowed" || event.decision === "completed") {
    return { label: "Executed", className: "decision-allow" };
  }
  return { label: "Not recorded", className: "decision-neutral" };
}

function synthesizeOutcome(event: EventRecord): string {
  const reason =
    typeof event.detail.reason === "string" && event.detail.reason.trim()
      ? event.detail.reason.trim()
      : "";
  const exec = executionMeta(event).label;
  const label = decisionLabel(String(event.decision || event.detail.permission_decision || ""));
  if (reason) {
    return `${label} — ${exec}. ${reason}`;
  }
  return `${label} — ${exec}. Recorded as ${event.tool} · ${event.action} (${event.decision}).`;
}

function formatDetailKey(key: string): string {
  return key.replace(/_/g, " ");
}

function formatDetailValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return value;
  if (typeof value === "number") return String(value);
  return JSON.stringify(value);
}

function formatFullTimestamp(iso: string): string {
  const date = new Date(iso);
  if (!Number.isFinite(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function AuditLogs() {
  const { events, loading, refreshing, error, refreshEvents } = usePortalData();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialQuery = searchParams.get("q") ?? "";
  const initialTool = searchParams.get("tool") ?? "all";
  const initialDecision = searchParams.get("decision") ?? "all";
  const rawRange = searchParams.get("range") ?? "all";
  const initialRange: TimeRange = isTimeRange(rawRange) ? rawRange : "all";
  const initialDay = searchParams.get("day") ?? "";
  const initialSelected = Number(searchParams.get("selected"));

  const [query, setQuery] = useState(initialQuery);
  const [toolFilter, setToolFilter] = useState(initialTool);
  const [decisionFilter, setDecisionFilter] = useState(initialDecision);
  const [range, setRange] = useState<TimeRange>(initialRange);
  const [dayFilter, setDayFilter] = useState(initialDay);
  const [expandedId, setExpandedId] = useState<number | null>(
    Number.isFinite(initialSelected) && initialSelected > 0 ? initialSelected : null,
  );

  // Sync if user navigates to a new /demo/audit-logs?... URL while already mounted.
  useEffect(() => {
    setQuery(searchParams.get("q") ?? "");
    setToolFilter(searchParams.get("tool") ?? "all");
    setDecisionFilter(searchParams.get("decision") ?? "all");
    const nextRange = searchParams.get("range") ?? "all";
    setRange(isTimeRange(nextRange) ? nextRange : "all");
    setDayFilter(searchParams.get("day") ?? "");
    const nextSelected = Number(searchParams.get("selected"));
    if (Number.isFinite(nextSelected) && nextSelected > 0) {
      setExpandedId(nextSelected);
    }
  }, [searchParams]);

  const updateParams = (updates: Record<string, string | null>) => {
    const next = new URLSearchParams(searchParams);
    for (const [key, value] of Object.entries(updates)) {
      if (!value || value === "all") {
        next.delete(key);
      } else {
        next.set(key, value);
      }
    }
    setSearchParams(next, { replace: true });
  };

  const rangeEvents = useMemo(() => eventsInRange(events, range), [events, range]);

  const activityCounts = useMemo(() => {
    let toolAttempts = 0;
    let threatScans = 0;
    let permissionChecks = 0;
    let approvals = 0;
    for (const event of rangeEvents) {
      if (event.tool === "threat_scan") threatScans += 1;
      else if (event.tool === "permission_check") permissionChecks += 1;
      else if (event.tool === "approval") approvals += 1;
      else if (TOOL_EVENT_NAMES.has(event.tool)) toolAttempts += 1;
    }
    return {
      total: rangeEvents.length,
      toolAttempts,
      threatScans,
      permissionChecks,
      approvals,
    };
  }, [rangeEvents]);

  const filteredEvents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return rangeEvents.filter((event) => {
      if (toolFilter === "tools_group") {
        if (!TOOL_EVENT_NAMES.has(event.tool)) return false;
      } else if (toolFilter !== "all" && event.tool !== toolFilter) {
        return false;
      }
      if (decisionFilter !== "all") {
        const outcome = eventOutcome(event);
        if (outcome !== decisionFilter && event.decision.toLowerCase() !== decisionFilter) {
          return false;
        }
      }
      if (dayFilter) {
        const ts = new Date(event.created_at);
        if (!Number.isFinite(ts.getTime()) || localDateKey(ts) !== dayFilter) {
          return false;
        }
      }
      if (needle) {
        const haystack = [
          String(event.id),
          event.tool,
          event.action,
          event.decision,
          formatEventAgent(event),
          formatEventTarget(event),
          eventCategoryLabel(event.tool),
          JSON.stringify(event.detail),
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [rangeEvents, toolFilter, decisionFilter, dayFilter, query]);

  const hasActiveFilters =
    Boolean(query.trim()) ||
    toolFilter !== "all" ||
    decisionFilter !== "all" ||
    range !== "all" ||
    Boolean(dayFilter);

  const clearFilters = () => {
    setQuery("");
    setToolFilter("all");
    setDecisionFilter("all");
    setRange("all");
    setDayFilter("");
    setSearchParams({}, { replace: true });
  };

  const toggleExpanded = (id: number) => {
    const next = expandedId === id ? null : id;
    setExpandedId(next);
    updateParams({ selected: next ? String(next) : null });
  };

  const activityCards = [
    {
      label: "All events",
      count: activityCounts.total,
      filterValue: "all",
      note: "Latest SQLite window (max 100)",
      tone: "var(--as-ink)",
    },
    {
      label: "Tool attempts",
      count: activityCounts.toolAttempts,
      filterValue: "tools_group",
      note: "read_file · lookup_notes · send_email",
      tone: "var(--as-olive)",
    },
    {
      label: "Threat scans",
      count: activityCounts.threatScans,
      filterValue: "threat_scan",
      note: "Content analysis & fallbacks",
      tone: "var(--as-deny-ink)",
    },
    {
      label: "Permission decisions",
      count: activityCounts.permissionChecks,
      filterValue: "permission_check",
      note: "Independent policy checks",
      tone: "var(--as-allow-ink)",
    },
    {
      label: "Approval outcomes",
      count: activityCounts.approvals,
      filterValue: "approval",
      note: "Human approve / reject / execute",
      tone: "var(--as-approval-ink)",
    },
  ];

  const effectiveToolSelectValue = toolFilter === "tools_group" ? "all" : toolFilter;

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Audit Logs"
        title="Audit Logs"
        description="Inspect tool attempts, threat scans, permission decisions, and approval outcomes with timestamps, reasons, and execution status."
        action={
          <button
            type="button"
            onClick={() => void refreshEvents()}
            disabled={refreshing}
            className="inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold transition-opacity disabled:opacity-60"
            style={{
              backgroundColor: "var(--as-sage)",
              color: "var(--as-on-sage-ink)",
            }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{refreshing ? "Refreshing…" : "Refresh"}</span>
          </button>
        }
      />

      {error ? (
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
            <span className="break-words">{error}</span>
          </div>
          <button
            type="button"
            onClick={() => void refreshEvents()}
            className="shrink-0 rounded-full border px-3.5 py-1.5 text-xs font-semibold"
            style={{
              borderColor: "var(--as-deny-ink)",
              color: "var(--as-deny-ink)",
            }}
          >
            Try again
          </button>
        </div>
      ) : null}

      {/* Activity counts */}
      <section
        aria-label="Audit activity counts"
        className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5"
      >
        {activityCards.map((card) => {
          const isActive = toolFilter === card.filterValue;
          return (
            <button
              key={card.filterValue}
              type="button"
              onClick={() => {
                setToolFilter(card.filterValue);
                updateParams({ tool: card.filterValue === "all" ? null : card.filterValue });
              }}
              aria-pressed={isActive}
              className="portal-interactive-card rounded-[1.25rem] border p-4 text-left"
              style={{
                borderColor: isActive ? "var(--as-sage)" : "var(--as-border)",
                backgroundColor: isActive ? "var(--as-stone)" : "var(--as-offwhite)",
              }}
            >
              <p
                className="type-eyebrow"
                style={{ color: "var(--as-olive)" }}
              >
                {card.label}
              </p>
              <p
                className="type-kpi mt-2"
                style={{ color: card.tone }}
              >
                <CountUp value={card.count} />
              </p>
              <p className="mt-2 truncate text-xs" style={{ color: "var(--as-olive)" }}>
                {card.note}
              </p>
            </button>
          );
        })}
      </section>

      {/* Filter panel */}
      <Panel className="p-5 sm:p-6">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-[minmax(0,1.4fr)_repeat(3,minmax(0,1fr))]">
          <div>
            <label
              htmlFor="audit-logs-search"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Search logs
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: "var(--as-olive)" }}
                aria-hidden="true"
              />
              <input
                id="audit-logs-search"
                type="search"
                value={query}
                onChange={(e) => {
                  const val = e.target.value;
                  setQuery(val);
                  updateParams({ q: val.trim() ? val : null });
                }}
                placeholder="Tool, recipient, reason, event ID…"
                className="portal-input w-full py-2.5 pr-3 text-sm"
                style={{ paddingLeft: "2.35rem" }}
              />
            </div>
          </div>

          <div>
            <p
              className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Tool / Type
            </p>
            <PortalSelect
              label="Tool / Type"
              value={effectiveToolSelectValue}
              options={TOOL_OPTIONS}
              onChange={(value) => {
                setToolFilter(value);
                updateParams({ tool: value === "all" ? null : value });
              }}
            />
          </div>

          <div>
            <p
              className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Outcome
            </p>
            <PortalSelect
              label="Outcome"
              value={decisionFilter}
              options={DECISION_OPTIONS}
              onChange={(value) => {
                setDecisionFilter(value);
                updateParams({ decision: value === "all" ? null : value });
              }}
            />
          </div>

          <div>
            <p
              className="mb-1.5 text-xs font-semibold uppercase tracking-[0.12em]"
              style={{ color: "var(--as-olive)" }}
            >
              Time window
            </p>
            <PortalSelect
              label="Time window"
              value={range}
              options={WINDOW_OPTIONS}
              onChange={(value) => {
                if (isTimeRange(value)) {
                  setRange(value);
                  updateParams({ range: value === "all" ? null : value });
                }
              }}
            />
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t pt-4" style={{ borderColor: "var(--as-border)" }}>
          <div className="flex flex-wrap items-center gap-2 text-xs" style={{ color: "var(--as-olive)" }}>
            <span>
              Showing <strong style={{ color: "var(--as-ink)" }}>{filteredEvents.length}</strong> of{" "}
              <strong style={{ color: "var(--as-ink)" }}>{events.length}</strong> recorded events
            </span>
            {toolFilter === "tools_group" ? (
              <span className="portal-pill decision-neutral">
                Activity: Tool attempts
              </span>
            ) : null}
            {dayFilter ? (
              <span
                className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium"
                style={{
                  borderColor: "var(--as-sage)",
                  backgroundColor: "var(--as-stone)",
                  color: "var(--as-ink)",
                }}
              >
                <span>Chart filter: {dayFilter}</span>
                <button
                  type="button"
                  onClick={() => {
                    setDayFilter("");
                    updateParams({ day: null });
                  }}
                  aria-label="Clear day filter"
                  className="inline-flex items-center justify-center rounded-full p-0.5"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              </span>
            ) : null}
          </div>

          {hasActiveFilters ? (
            <button
              type="button"
              onClick={clearFilters}
              className="rounded-full border px-3.5 py-1.5 text-xs font-semibold transition-colors"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-ink)",
              }}
            >
              Clear filters
            </button>
          ) : null}
        </div>
      </Panel>

      {/* Expandable event accordion list */}
      <Panel className="p-5 sm:p-6">
        {loading && events.length === 0 ? (
          <div className="space-y-3" aria-live="polite">
            {[0, 1, 2, 3].map((idx) => (
              <div
                key={idx}
                className="h-16 animate-pulse rounded-xl border"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-stone)",
                }}
              />
            ))}
          </div>
        ) : filteredEvents.length === 0 ? (
          <div
            className="rounded-xl border border-dashed px-4 py-10 text-center"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-cream)",
            }}
          >
            <p className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
              No audit events match your current filters.
            </p>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Run a scenario in the Arena or test a rule in Permission Checker to generate new records.
            </p>
            {hasActiveFilters ? (
              <button
                type="button"
                onClick={clearFilters}
                className="mt-4 rounded-full px-4 py-2 text-xs font-semibold"
                style={{
                  backgroundColor: "var(--as-sage)",
                  color: "var(--as-on-sage-ink)",
                }}
              >
                Clear filters
              </button>
            ) : null}
          </div>
        ) : (
          <div className="space-y-2.5">
            {filteredEvents.map((event) => {
              const isExpanded = expandedId === event.id;
              const exec = executionMeta(event);
              const reason =
                typeof event.detail.reason === "string" && event.detail.reason.trim()
                  ? event.detail.reason.trim()
                  : "No additional reason recorded.";
              const detailEntries = Object.entries(event.detail).filter(([, value]) => {
                const formatted = formatDetailValue(value);
                return formatted !== "" && formatted !== "[]";
              });

              return (
                <div
                  key={event.id}
                  className="overflow-hidden rounded-xl border transition-colors"
                  style={{
                    borderColor: isExpanded ? "var(--as-sage)" : "var(--as-border)",
                    backgroundColor: isExpanded ? "var(--as-stone)" : "var(--as-offwhite)",
                  }}
                >
                  <button
                    type="button"
                    onClick={() => toggleExpanded(event.id)}
                    aria-expanded={isExpanded}
                    aria-controls={`audit-event-detail-${event.id}`}
                    className="flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left sm:flex-nowrap"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span
                        className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
                        style={{
                          backgroundColor: isExpanded ? "var(--as-offwhite)" : "var(--as-stone)",
                          color: "var(--as-olive)",
                        }}
                      >
                        {eventIcon(event.tool)}
                      </span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                            {event.tool}
                            <span className="font-normal" style={{ color: "var(--as-olive)" }}>
                              {" "}
                              · {event.action}
                            </span>
                          </span>
                          <span
                            className="rounded-md px-1.5 py-0.5 font-mono text-xs font-medium"
                            style={{
                              backgroundColor: "var(--as-cream)",
                              color: "var(--as-olive)",
                              border: "1px solid var(--as-border)",
                            }}
                          >
                            {eventCategoryLabel(event.tool)}
                          </span>
                        </div>
                        <p className="truncate text-xs" style={{ color: "var(--as-olive)" }}>
                          {formatEventAgent(event)} · {formatEventTarget(event)}
                        </p>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2 sm:gap-2.5">
                      <span className={`portal-pill ${exec.className}`}>{exec.label}</span>
                      <DecisionBadge event={event} />
                      <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                        {formatEventTime(event.created_at)}
                      </span>
                      <span
                        className="font-mono text-xs"
                        style={{ color: "var(--as-olive)" }}
                      >
                        Event #{event.id}
                      </span>
                      <ChevronDown
                        className={`h-4 w-4 shrink-0 transition-transform ${isExpanded ? "rotate-180" : ""}`}
                        style={{ color: "var(--as-olive)" }}
                        aria-hidden="true"
                      />
                    </div>
                  </button>

                  {isExpanded ? (
                    <motion.div
                      id={`audit-event-detail-${event.id}`}
                      initial={{ opacity: 0, y: -6 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.2, ease: EASE_OUT }}
                      className="space-y-4 border-t px-4 py-4"
                      style={{
                        borderColor: "var(--as-border)",
                        backgroundColor: "var(--as-offwhite)",
                      }}
                    >
                      {/* Key summary fields */}
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                        <div
                          className="rounded-lg border p-3"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-cream)",
                          }}
                        >
                          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Time
                          </p>
                          <p className="mt-1 font-mono text-xs" style={{ color: "var(--as-ink)" }}>
                            {formatFullTimestamp(event.created_at)}
                          </p>
                        </div>
                        <div
                          className="rounded-lg border p-3"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-cream)",
                          }}
                        >
                          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Decision
                          </p>
                          <div className="mt-1 flex flex-wrap items-center gap-2">
                            <DecisionBadge event={event} />
                            <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                              ({event.decision})
                            </span>
                          </div>
                        </div>
                        <div
                          className="rounded-lg border p-3"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-cream)",
                          }}
                        >
                          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Execution
                          </p>
                          <div className="mt-1">
                            <span className={`portal-pill ${exec.className}`}>{exec.label}</span>
                          </div>
                        </div>
                        <div
                          className="rounded-lg border p-3"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-cream)",
                          }}
                        >
                          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Reason
                          </p>
                          <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                            {reason}
                          </p>
                        </div>
                      </div>

                      {/* Synthesized outcome */}
                      <div
                        className="rounded-lg border p-3 text-xs leading-relaxed"
                        style={{
                          borderColor: "var(--as-border)",
                          backgroundColor: "var(--as-stone)",
                          color: "var(--as-ink)",
                        }}
                      >
                        <strong style={{ color: "var(--as-olive)" }}>Backend outcome: </strong>
                        {synthesizeOutcome(event)}
                      </div>

                      {/* Full detail dl grid */}
                      <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2">
                        {detailEntries.map(([key, value]) => (
                          <div
                            key={key}
                            className="border-b pb-2"
                            style={{ borderColor: "var(--as-border)" }}
                          >
                            <dt
                              className="text-xs font-semibold uppercase tracking-[0.12em]"
                              style={{ color: "var(--as-olive)" }}
                            >
                              {formatDetailKey(key)}
                            </dt>
                            <dd
                              className="mt-0.5 break-all font-mono text-xs"
                              style={{ color: "var(--as-ink)" }}
                            >
                              {formatDetailValue(value)}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </motion.div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </Panel>
    </div>
  );
}
