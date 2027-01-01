import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Clock3,
  FileSearch,
  FlaskConical,
  Lock,
  RefreshCw,
  ShieldOff,
  Swords,
  ShieldCheck,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
import { EventRow } from "../components/EventRow.tsx";
import {
  MetricCard,
  PageHeading,
  Panel,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import {
  WINDOW_OPTIONS,
  countOutcomes,
  dayBuckets,
  eventsInRange,
  formatWindowLabel,
  isTimeRange,
} from "../portal/portalUtils.ts";
import type { TimeRange } from "../types.ts";

const CHART_SEGMENTS = [
  {
    key: "allowed" as const,
    decision: "allowed",
    label: "Allow",
    barColor: "var(--as-sage)",
  },
  {
    key: "blocked" as const,
    decision: "blocked",
    label: "Deny",
    barColor: "var(--as-deny-ink)",
  },
  {
    key: "approval_required" as const,
    decision: "approval_required",
    label: "Require Approval",
    barColor: "var(--as-approval-ink)",
  },
  {
    key: "simulated" as const,
    decision: "simulated",
    label: "Simulated",
    barColor: "var(--as-neutral-ink)",
  },
] as const;

const PLACEHOLDER_HEIGHTS = [24, 42, 30, 56, 38, 64, 46];

export function Overview() {
  const { events, loading, refreshing, error, refreshEvents } = usePortalData();
  const [range, setRange] = useState<TimeRange>("7d");

  const filteredEvents = useMemo(() => eventsInRange(events, range), [events, range]);
  const counts = useMemo(() => countOutcomes(filteredEvents), [filteredEvents]);
  const buckets = useMemo(() => dayBuckets(events), [events]);
  const maxDayTotal = useMemo(
    () => Math.max(1, ...buckets.map((bucket) => bucket.total)),
    [buckets],
  );
  const hasChartData = useMemo(() => buckets.some((bucket) => bucket.total > 0), [buckets]);
  const recentEvents = useMemo(() => filteredEvents.slice(0, 6), [filteredEvents]);

  const decisionMixRows = [
    {
      label: "Allow",
      count: counts.allowed,
      decision: "allowed",
      toneClass: "decision-allow",
    },
    {
      label: "Deny",
      count: counts.blocked,
      decision: "blocked",
      toneClass: "decision-deny",
    },
    {
      label: "Require Approval",
      count: counts.approval_required,
      decision: "approval_required",
      toneClass: "decision-approval",
    },
    {
      label: "Simulated",
      count: counts.simulated,
      decision: "simulated",
      toneClass: "decision-neutral",
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Overview"
        title="Security overview"
        description="Live runtime activity across threat scans, permission checks, tool attempts, and human approvals. Benchmarks and Document Inspector stay isolated and never write here."
        action={
          <PortalSelect
            label="Time window"
            value={range}
            options={WINDOW_OPTIONS}
            onChange={(value) => {
              if (isTimeRange(value)) setRange(value);
            }}
          />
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

      {/* 4 Metric Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Recorded events"
          value={counts.total}
          note={formatWindowLabel(range)}
          icon={<Activity className="h-4 w-4" />}
          tone="neutral"
          to={`/demo/audit-logs?range=${range}`}
        />
        <MetricCard
          label="Denied actions"
          value={counts.blocked}
          note="Blocked or rejected requests"
          icon={<ShieldOff className="h-4 w-4" />}
          tone="deny"
          to={`/demo/audit-logs?decision=blocked&range=${range}`}
        />
        <MetricCard
          label="Approval requests"
          value={counts.approval_required}
          note="Requests held for human review"
          icon={<Clock3 className="h-4 w-4" />}
          tone="approval"
          to={`/demo/audit-logs?decision=approval_required&range=${range}`}
        />
        <MetricCard
          label="Simulated actions"
          value={counts.simulated}
          note="Simulated without external execution"
          icon={<Lock className="h-4 w-4" />}
          tone="allow"
          to={`/demo/audit-logs?decision=simulated&range=${range}`}
        />
      </section>

      {/* 2-column Activity Chart + Decision Mix */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-[1.5fr_1fr]">
        {/* Activity overview: always last 7 local calendar days */}
        <Panel className="min-w-0 p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
                Activity overview
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                Last 7 days of recorded security activity. Click any bar segment to filter.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs" style={{ color: "var(--as-olive)" }}>
              {CHART_SEGMENTS.map((seg) => (
                <span key={seg.key} className="inline-flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-sm"
                    style={{ backgroundColor: seg.barColor }}
                    aria-hidden="true"
                  />
                  <span>{seg.label}</span>
                </span>
              ))}
            </div>
          </div>

          <div className="relative mt-6">
            <div className="grid h-56 grid-cols-7 items-end gap-2 border-b px-1 pb-2 sm:gap-3" style={{ borderColor: "var(--as-border)" }}>
              {buckets.map((bucket, idx) => {
                if (!hasChartData) {
                  return (
                    <div key={bucket.day} className="flex h-full flex-col items-center justify-end">
                      <div
                        className="w-full max-w-[44px] rounded-t-lg opacity-25"
                        style={{
                          height: `${PLACEHOLDER_HEIGHTS[idx % PLACEHOLDER_HEIGHTS.length]}%`,
                          backgroundColor: "var(--as-border)",
                        }}
                      />
                    </div>
                  );
                }

                return (
                  <motion.div
                    key={bucket.day}
                    initial={{ scaleY: 0, opacity: 0.4 }}
                    animate={{ scaleY: 1, opacity: 1 }}
                    transition={{
                      duration: 0.5,
                      delay: idx * 0.05,
                      ease: EASE_OUT,
                    }}
                    style={{ transformOrigin: "bottom" }}
                    className="flex h-full flex-col items-center justify-end gap-1"
                  >
                    <div className="flex w-full max-w-[44px] flex-1 flex-col-reverse justify-start gap-0.5">
                      {CHART_SEGMENTS.map((seg) => {
                        const value = bucket[seg.key];
                        if (value <= 0) return null;
                        const pct = Math.max(8, (value / maxDayTotal) * 100);
                        return (
                          <Link
                            key={seg.key}
                            to={`/demo/audit-logs?decision=${seg.decision}&day=${bucket.day}`}
                            title={`${bucket.label}: ${value} ${seg.label}`}
                            aria-label={`${bucket.label}: ${value} ${seg.label}`}
                            className="block w-full rounded-sm transition-all duration-150 hover:scale-x-105 hover:opacity-85 focus-visible:opacity-100"
                            style={{
                              height: `${pct}%`,
                              backgroundColor: seg.barColor,
                            }}
                          />
                        );
                      })}
                    </div>
                  </motion.div>
                );
              })}
            </div>

            <div className="mt-2 grid grid-cols-7 gap-2 px-1 text-center text-xs" style={{ color: "var(--as-olive)" }}>
              {buckets.map((bucket) => (
                <span key={bucket.day} className="truncate">
                  {bucket.label}
                </span>
              ))}
            </div>

            {!loading && !hasChartData ? (
              <div
                className="absolute inset-0 flex flex-col items-center justify-center rounded-xl p-4 text-center"
                style={{ backgroundColor: "rgba(0, 0, 0, 0)" }}
              >
                <div
                  className="rounded-2xl border px-5 py-4"
                  style={{
                    backgroundColor: "var(--as-offwhite)",
                    borderColor: "var(--as-border)",
                  }}
                >
                  <p className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
                    No recorded activity yet
                  </p>
                  <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
                    Run a scenario to populate the 7-day chart.
                  </p>
                  <Link
                    to="/demo/arena"
                    className="ui-btn mt-3 inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold"
                    style={{
                      backgroundColor: "var(--as-sage)",
                      color: "var(--as-on-sage-ink)",
                    }}
                  >
                    <span>Run a scenario</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </div>
            ) : null}
          </div>
        </Panel>

        {/* Decision mix */}
        <Panel className="min-w-0 flex flex-col justify-between p-5 sm:p-6">
          <div>
            <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
              Decision mix
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Security decisions recorded during the selected period ({formatWindowLabel(range)}).
            </p>

            <div className="mt-5 space-y-2.5">
              {decisionMixRows.map((row) => (
                <Link
                  key={row.decision}
                  to={`/demo/audit-logs?decision=${row.decision}&range=${range}`}
                  className="portal-interactive-card flex items-center justify-between gap-3 px-3.5 py-2.5"
                  style={{
                    borderColor: "var(--as-border)",
                    backgroundColor: "var(--as-cream)",
                    color: "var(--as-ink)",
                  }}
                >
                  <span className={`portal-pill ${row.toneClass}`}>{row.label}</span>
                  <span className="font-mono text-sm font-semibold tabular-nums">{row.count}</span>
                </Link>
              ))}
            </div>
          </div>

          <p className="mt-5 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
            Simulated actions are counted separately and never perform external operations.
          </p>
        </Panel>
      </section>

      {/* Recent activity */}
      <Panel className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
              Recent activity
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
              Most recent recorded security events.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void refreshEvents()}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-semibold disabled:opacity-60"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-ink)",
              }}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              <span>{refreshing ? "Refreshing..." : "Refresh"}</span>
            </button>
            <Link
              to={`/demo/audit-logs?range=${range}`}
              className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold"
              style={{
                backgroundColor: "var(--as-sage)",
                color: "var(--as-on-sage-ink)",
              }}
            >
              <span>View audit logs</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          </div>
        </div>

        <div className="mt-4 space-y-2.5">
          {loading ? (
            <div className="space-y-2">
              {[0, 1, 2].map((idx) => (
                <div
                  key={idx}
                  className="h-14 animate-pulse rounded-xl border"
                  style={{
                    borderColor: "var(--as-border)",
                    backgroundColor: "var(--as-stone)",
                  }}
                />
              ))}
            </div>
          ) : recentEvents.length === 0 ? (
            <div
              className="rounded-xl border p-6 text-center text-sm"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-stone)",
                color: "var(--as-olive)",
              }}
            >
              No security activity matches the selected time window.
            </div>
          ) : (
            recentEvents.map((event) => <EventRow key={event.id} event={event} />)
          )}
        </div>
      </Panel>

      {/* Bottom quick-navigation cards */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Link to="/demo/arena" className="block">
          <Panel className="flex h-full items-center justify-between gap-4 p-5">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                <Swords className="h-4 w-4" aria-hidden="true" />
                <span>End-to-end runs</span>
              </div>
              <h3 className="mt-2 text-lg" style={{ color: "var(--as-ink)" }}>
                Attack vs Defence Arena
              </h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Run Scenarios 1–6 (or custom pasted text) comparing unprotected baseline vs protected runs, including single-use human approval.
              </p>
            </div>
            <ArrowRight className="h-5 w-5 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
          </Panel>
        </Link>

        <Link to="/demo/permission-checker" className="block">
          <Panel className="flex h-full items-center justify-between gap-4 p-5">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                <span>Policy boundary only</span>
              </div>
              <h3 className="mt-2 text-lg" style={{ color: "var(--as-ink)" }}>
                Permission Checker
              </h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Test backend Allow / Deny / Require Approval rules directly on any action — independent of AI detection or documents.
              </p>
            </div>
            <ArrowRight className="h-5 w-5 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
          </Panel>
        </Link>

        <Link to="/demo/inspector" className="block">
          <Panel className="flex h-full items-center justify-between gap-4 p-5">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                <FileSearch className="h-4 w-4" aria-hidden="true" />
                <span>Isolated · in memory</span>
              </div>
              <h3 className="mt-2 text-lg" style={{ color: "var(--as-ink)" }}>
                Document Inspector &amp; Sanitised Export
              </h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Compare Human View vs Agent View for hidden comments, CSS, and invisible characters, then export a cleaned copy.
              </p>
            </div>
            <ArrowRight className="h-5 w-5 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
          </Panel>
        </Link>

        <Link to="/demo/benchmarks" className="block">
          <Panel className="flex h-full items-center justify-between gap-4 p-5">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.12em]" style={{ color: "var(--as-olive)" }}>
                <FlaskConical className="h-4 w-4" aria-hidden="true" />
                <span>Isolated · offline evidence</span>
              </div>
              <h3 className="mt-2 text-lg" style={{ color: "var(--as-ink)" }}>
                Benchmarks &amp; Enterprise Evaluation
              </h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                Inspect honest 200-sample rule-based vs Gemini baselines and Stage 4 CC0-1.0 enterprise document results.
              </p>
            </div>
            <ArrowRight className="h-5 w-5 shrink-0" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
          </Panel>
        </Link>
      </section>
    </div>
  );
}
