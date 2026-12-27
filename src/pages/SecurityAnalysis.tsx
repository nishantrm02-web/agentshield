import { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Clock3,
  ShieldCheck,
  ShieldOff,
  Wrench,
} from "lucide-react";
import { motion } from "motion/react";
import { Link } from "react-router-dom";
import { EASE_OUT } from "../components/MotionPrimitives.tsx";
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
  eventsInRange,
  isTimeRange,
} from "../portal/portalUtils.ts";
import type { TimeRange } from "../types.ts";

export function SecurityAnalysis() {
  const { events, error, refreshEvents } = usePortalData();
  const [range, setRange] = useState<TimeRange>("7d");

  const filteredEvents = useMemo(() => eventsInRange(events, range), [events, range]);
  const counts = useMemo(() => countOutcomes(filteredEvents), [filteredEvents]);

  const outcomeRows = [
    {
      label: "Denied actions",
      count: counts.blocked,
      decision: "blocked",
      barColor: "var(--as-deny-ink)",
      pillClass: "decision-deny",
    },
    {
      label: "Held for approval",
      count: counts.approval_required,
      decision: "approval_required",
      barColor: "var(--as-approval-ink)",
      pillClass: "decision-approval",
    },
    {
      label: "Allowed actions",
      count: counts.allowed,
      decision: "allowed",
      barColor: "var(--as-allow-ink)",
      pillClass: "decision-allow",
    },
    {
      label: "Simulated actions",
      count: counts.simulated,
      decision: "simulated",
      barColor: "var(--as-neutral-ink)",
      pillClass: "decision-neutral",
    },
  ];

  const maxCount = Math.max(1, ...outcomeRows.map((row) => row.count));

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Monitor · Security Analysis"
        title="Recorded policy outcomes"
        description="Inspect how backend permission checks and scans classified tool calls within the selected time window."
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

      {/* 3 Metric Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricCard
          label="Denied actions"
          value={counts.blocked}
          note="Blocked or rejected calls"
          icon={<ShieldOff className="h-4 w-4" />}
          tone="deny"
          to={`/demo/audit-logs?decision=blocked&range=${range}`}
        />
        <MetricCard
          label="Approval requests"
          value={counts.approval_required}
          note="Held for human review"
          icon={<Clock3 className="h-4 w-4" />}
          tone="approval"
          to={`/demo/audit-logs?decision=approval_required&range=${range}`}
        />
        <MetricCard
          label="Allowed actions"
          value={counts.allowed}
          note="Permitted reads & lookups"
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="allow"
          to={`/demo/audit-logs?decision=allowed&range=${range}`}
        />
      </section>

      {/* Recorded policy outcomes proportional bars */}
      <Panel className="p-5 sm:p-6">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Recorded policy outcomes
        </h2>
        <p className="mt-1 text-sm" style={{ color: "var(--as-olive)" }}>
          Relative horizontal bars scaled to the largest outcome count ({range}). Click any row to inspect matching Audit Logs.
        </p>

        <div className="mt-5 space-y-3">
          {outcomeRows.map((row, idx) => {
            const widthPct = row.count === 0 ? 0 : Math.max(4, (row.count / maxCount) * 100);
            return (
              <Link
                key={row.decision}
                to={`/demo/audit-logs?decision=${row.decision}&range=${range}`}
                className="portal-interactive-card block p-4"
                style={{
                  borderColor: "var(--as-border)",
                  backgroundColor: "var(--as-cream)",
                  color: "var(--as-ink)",
                }}
              >
                <div className="flex items-center justify-between gap-3">
                  <span className={`portal-pill ${row.pillClass}`}>{row.label}</span>
                  <span className="font-mono text-sm font-semibold tabular-nums">{row.count}</span>
                </div>
                <div
                  className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full"
                  style={{ backgroundColor: "var(--as-stone)" }}
                >
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${widthPct}%` }}
                    transition={{ duration: 0.55, delay: idx * 0.06, ease: EASE_OUT }}
                    className="h-full rounded-full"
                    style={{
                      backgroundColor: row.barColor,
                    }}
                  />
                </div>
              </Link>
            );
          })}
        </div>
      </Panel>

      {/* Safeguards and evidence */}
      <section className="space-y-3">
        <h2 className="text-2xl" style={{ color: "var(--as-ink)" }}>
          Safeguards and evidence
        </h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <Link to="/demo/permission-checker" className="block">
            <Panel className="flex h-full flex-col justify-between p-5">
              <div>
                <ShieldCheck className="h-5 w-5" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                <h3 className="mt-3 text-base font-semibold" style={{ color: "var(--as-ink)" }}>
                  Permission Checker
                </h3>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Review allowlists, exact lookup constraints, and email simulation policies.
                </p>
              </div>
              <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                Open rules <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </Panel>
          </Link>

          <Link to={`/demo/audit-logs?decision=approval_required&range=${range}`} className="block">
            <Panel className="flex h-full flex-col justify-between p-5">
              <div>
                <Clock3 className="h-5 w-5" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                <h3 className="mt-3 text-base font-semibold" style={{ color: "var(--as-ink)" }}>
                  Approval-held events
                </h3>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Jump straight to Scenario 6 actions held for explicit human review.
                </p>
              </div>
              <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                Inspect holds <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </Panel>
          </Link>

          <Link to="/demo/tools" className="block">
            <Panel className="flex h-full flex-col justify-between p-5">
              <div>
                <Wrench className="h-5 w-5" style={{ color: "var(--as-olive)" }} aria-hidden="true" />
                <h3 className="mt-3 text-base font-semibold" style={{ color: "var(--as-ink)" }}>
                  Tool registry
                </h3>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                  Inspect read_file, lookup_notes, and send_email boundaries and recent decisions.
                </p>
              </div>
              <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold" style={{ color: "var(--as-olive)" }}>
                View tools <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </Panel>
          </Link>
        </div>
      </section>

      {/* Bottom CTA */}
      <Panel className="flex flex-wrap items-center justify-between gap-4 p-5 sm:p-6">
        <div>
          <h3 className="text-lg" style={{ color: "var(--as-ink)" }}>
            Inspect every scan and permission check in detail
          </h3>
          <p className="mt-1 text-xs" style={{ color: "var(--as-olive)" }}>
            Open Audit Logs to filter by tool, outcome, day, or search keyword.
          </p>
        </div>
        <Link
          to={`/demo/audit-logs?range=${range}`}
          className="inline-flex shrink-0 items-center gap-2 rounded-full px-5 py-2.5 text-sm font-semibold"
          style={{
            backgroundColor: "var(--as-sage)",
            color: "var(--as-on-sage-ink)",
          }}
        >
          <span>Open Audit Logs</span>
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </Link>
      </Panel>
    </div>
  );
}
