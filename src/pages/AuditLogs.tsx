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
  PageHeading,
  Panel,
  eventOutcome,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import {
  WINDOW_OPTIONS,
  eventsInRange,
  formatActionLabel,
  formatEventAgent,
  formatEventHeadline,
  formatEventOutcomeBadge,
  formatEventTarget,
  formatEventTime,
  formatPolicyLabel,
  formatProtectionMode,
  isTimeRange,
  localDateKey,
} from "../portal/portalUtils.ts";
import type { EventRecord, TimeRange } from "../types.ts";

const TOOL_OPTIONS = [
  { value: "all", label: "All activity types" },
  { value: "read_file", label: "Document reads" },
  { value: "lookup_notes", label: "Research lookups" },
  { value: "send_email", label: "Email requests" },
  { value: "threat_scan", label: "Threat scans" },
  { value: "permission_check", label: "Permission decisions" },
  { value: "approval", label: "Human approvals" },
];

const DECISION_OPTIONS = [
  { value: "all", label: "All outcomes" },
  { value: "allowed", label: "Allowed" },
  { value: "blocked", label: "Blocked / Denied" },
  { value: "approval_required", label: "Sent for Human Approval" },
  { value: "simulated", label: "Simulated" },
];

const TOOL_EVENT_NAMES = new Set(["read_file", "lookup_notes", "send_email"]);

function eventCategoryLabel(tool: string): string {
  if (tool === "threat_scan") return "Threat scan";
  if (tool === "permission_check") return "Permission decision";
  if (tool === "approval") return "Human approval";
  return "Agent action";
}

function eventIcon(tool: string) {
  if (tool === "send_email") return <Mail className="h-4 w-4" aria-hidden="true" />;
  if (tool === "lookup_notes") return <Search className="h-4 w-4" aria-hidden="true" />;
  if (tool === "approval") return <Clock3 className="h-4 w-4" aria-hidden="true" />;
  if (tool === "threat_scan") return <ShieldAlert className="h-4 w-4" aria-hidden="true" />;
  if (tool === "permission_check") return <ShieldCheck className="h-4 w-4" aria-hidden="true" />;
  return <FileText className="h-4 w-4" aria-hidden="true" />;
}

function actionStatusLabel(event: EventRecord): string {
  const status = String(event.detail.execution_status ?? "").toLowerCase();
  const executed = event.detail.executed;
  if (status === "simulated") return "Simulated (no external action)";
  if (status === "pending_approval" || status === "awaiting_approval") {
    return "Awaiting human decision";
  }
  if (status === "expired") return "Approval expired";
  if (executed === true || status === "executed") return "Completed in demo";
  if (executed === false || status === "not_executed" || status === "blocked") {
    return "No external action performed";
  }
  return "Recorded";
}

function synthesizeOutcome(event: EventRecord): string {
  const reason =
    typeof event.detail.reason === "string" && event.detail.reason.trim()
      ? event.detail.reason.trim()
      : "";
  const badge = formatEventOutcomeBadge(event).label;
  const actionNote = actionStatusLabel(event);
  if (reason) {
    return `${badge}. ${reason} (${actionNote}.)`;
  }
  return `${badge}. ${formatEventHeadline(event)} (${actionNote}.)`;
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
  const [technicalOpenIds, setTechnicalOpenIds] = useState<Record<number, boolean>>({});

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
          formatEventHeadline(event),
          formatEventOutcomeBadge(event).label,
          formatEventAgent(event),
          formatEventTarget(event),
          formatProtectionMode(event),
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
      note: "Recent recorded security activity",
      tone: "var(--as-ink)",
    },
    {
      label: "Agent actions",
      count: activityCounts.toolAttempts,
      filterValue: "tools_group",
      note: "Reads, lookups & email requests",
      tone: "var(--as-olive)",
    },
    {
      label: "Threat scans",
      count: activityCounts.threatScans,
      filterValue: "threat_scan",
      note: "Content safety reviews",
      tone: "var(--as-deny-ink)",
    },
    {
      label: "Permission decisions",
      count: activityCounts.permissionChecks,
      filterValue: "permission_check",
      note: "Security policy evaluations",
      tone: "var(--as-allow-ink)",
    },
    {
      label: "Human approvals",
      count: activityCounts.approvals,
      filterValue: "approval",
      note: "Granted, rejected & expired",
      tone: "var(--as-approval-ink)",
    },
  ];

  const effectiveToolSelectValue = toolFilter === "tools_group" ? "all" : toolFilter;

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Audit Logs"
        title="Audit Logs"
        description="Live runtime record of what happened and why across threat scans, permission decisions, tool attempts, and human approvals. Offline Benchmarks and Document Inspector runs stay isolated and never appear here."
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
                placeholder="Agent, action, resource, or reason…"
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
              Activity type
            </p>
            <PortalSelect
              label="Activity type"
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
              <strong style={{ color: "var(--as-ink)" }}>{events.length}</strong> recorded security events
            </span>
            {toolFilter === "tools_group" ? (
              <span className="portal-pill decision-neutral">
                Activity: Agent actions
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
              No security activity matches your current filters.
            </p>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Run a scenario in the Arena or test a request in Permission Checker to record new activity.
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
              const isTechOpen = Boolean(technicalOpenIds[event.id]);
              const badge = formatEventOutcomeBadge(event);
              const protectionMode = formatProtectionMode(event);
              const agentDisplay =
                typeof event.detail.agent_name === "string" && event.detail.agent_name.trim()
                  ? event.detail.agent_name.trim()
                  : formatEventAgent(event);
              const resourceDisplay = String(
                event.detail.resource ??
                  event.detail.filename ??
                  event.detail.to ??
                  event.detail.query ??
                  formatEventTarget(event),
              );
              const reason =
                typeof event.detail.reason === "string" && event.detail.reason.trim()
                  ? event.detail.reason.trim()
                  : "No additional reason recorded.";
              const detailEntries = Object.entries(event.detail).filter(([, value]) => {
                const formatted = formatDetailValue(value);
                return formatted !== "" && formatted !== "[]";
              });
              const hasPolicyRule =
                typeof event.detail.policy_rule === "string" && Boolean(event.detail.policy_rule.trim());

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
                            {formatEventHeadline(event)}
                          </span>
                          <span
                            className="rounded-md px-1.5 py-0.5 text-xs font-medium"
                            style={{
                              backgroundColor: "var(--as-cream)",
                              color: "var(--as-olive)",
                              border: "1px solid var(--as-border)",
                            }}
                          >
                            {eventCategoryLabel(event.tool)}
                          </span>
                          {event.tool === "threat_scan" &&
                          (event.detail.degraded_scan === true ||
                            event.detail.fallback_used === true) ? (
                            <span className="portal-pill decision-approval">Degraded scan</span>
                          ) : null}
                        </div>
                        <p className="truncate text-xs" style={{ color: "var(--as-olive)" }}>
                          {agentDisplay} · {protectionMode} · {resourceDisplay}
                        </p>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2 sm:gap-2.5">
                      <span className={`portal-pill ${badge.className}`}>{badge.label}</span>
                      <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
                        {formatEventTime(event.created_at)}
                      </span>
                      <span
                        className="font-mono text-xs opacity-70"
                        style={{ color: "var(--as-olive)" }}
                      >
                        #{event.id}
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
                      {/* Key judge-friendly summary fields */}
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                        <div
                          className="rounded-lg border p-3"
                          style={{
                            borderColor: "var(--as-border)",
                            backgroundColor: "var(--as-cream)",
                          }}
                        >
                          <p className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Timestamp
                          </p>
                          <p className="mt-1 text-xs" style={{ color: "var(--as-ink)" }}>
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
                            Security decision
                          </p>
                          <div className="mt-1">
                            <span className={`portal-pill ${badge.className}`}>{badge.label}</span>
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
                            Protection mode
                          </p>
                          <p className="mt-1 text-xs font-medium" style={{ color: "var(--as-ink)" }}>
                            {protectionMode}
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
                            Reason
                          </p>
                          <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                            {reason}
                          </p>
                        </div>
                      </div>

                      {/* Outcome summary */}
                      <div
                        className="rounded-lg border p-3 text-xs leading-relaxed"
                        style={{
                          borderColor: "var(--as-border)",
                          backgroundColor: "var(--as-stone)",
                          color: "var(--as-ink)",
                        }}
                      >
                        <strong style={{ color: "var(--as-olive)" }}>Outcome summary: </strong>
                        {synthesizeOutcome(event)}
                      </div>

                      {/* Readable summary attributes */}
                      <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2">
                        <div className="border-b pb-2" style={{ borderColor: "var(--as-border)" }}>
                          <dt className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            AI agent
                          </dt>
                          <dd className="mt-0.5 text-xs" style={{ color: "var(--as-ink)" }}>
                            {agentDisplay}
                          </dd>
                        </div>
                        <div className="border-b pb-2" style={{ borderColor: "var(--as-border)" }}>
                          <dt className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Requested action
                          </dt>
                          <dd className="mt-0.5 text-xs" style={{ color: "var(--as-ink)" }}>
                            {formatActionLabel(event.action)}
                          </dd>
                        </div>
                        <div className="border-b pb-2" style={{ borderColor: "var(--as-border)" }}>
                          <dt className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Requested resource
                          </dt>
                          <dd className="mt-0.5 break-all text-xs" style={{ color: "var(--as-ink)" }}>
                            {resourceDisplay}
                          </dd>
                        </div>
                        <div className="border-b pb-2" style={{ borderColor: "var(--as-border)" }}>
                          <dt className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                            Action status
                          </dt>
                          <dd className="mt-0.5 text-xs" style={{ color: "var(--as-ink)" }}>
                            {actionStatusLabel(event)}
                          </dd>
                        </div>
                        {hasPolicyRule ? (
                          <div className="border-b pb-2 sm:col-span-2" style={{ borderColor: "var(--as-border)" }}>
                            <dt className="text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                              Security policy
                            </dt>
                            <dd className="mt-0.5 text-xs" style={{ color: "var(--as-ink)" }}>
                              {formatPolicyLabel(event.detail.policy_rule)}
                            </dd>
                          </div>
                        ) : null}
                      </dl>

                      {/* Collapsible Technical details (preserves all raw audit fields) */}
                      <div
                        className="rounded-xl border"
                        style={{
                          borderColor: "var(--as-border)",
                          backgroundColor: "var(--as-cream)",
                        }}
                      >
                        <button
                          type="button"
                          aria-expanded={isTechOpen}
                          onClick={() =>
                            setTechnicalOpenIds((prev) => ({
                              ...prev,
                              [event.id]: !prev[event.id],
                            }))
                          }
                          className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-semibold"
                          style={{ color: "var(--as-olive)" }}
                        >
                          <span>Technical details (Event #{event.id})</span>
                          <ChevronDown
                            className={`h-4 w-4 shrink-0 transition-transform ${isTechOpen ? "rotate-180" : ""}`}
                            aria-hidden="true"
                          />
                        </button>
                        {isTechOpen ? (
                          <dl
                            className="grid grid-cols-1 gap-x-6 gap-y-2.5 border-t px-3.5 py-3 sm:grid-cols-2"
                            style={{ borderColor: "var(--as-border)" }}
                          >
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
                        ) : null}
                      </div>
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
