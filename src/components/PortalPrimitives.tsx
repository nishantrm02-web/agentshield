import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { DecisionKind, EventRecord, ScenarioAction } from "../types.ts";
import { CountUp } from "./CountUp.tsx";

export type DecisionTone = "allow" | "deny" | "approval" | "neutral";

export function eventOutcome(event: Pick<EventRecord, "decision" | "detail">): DecisionKind {
  const raw = String(event.decision || event.detail.permission_decision || "").toLowerCase();
  if (raw === "simulated") return "simulated";
  if (raw === "approval_required") return "approval_required";
  if (
    raw === "blocked" ||
    raw === "denied" ||
    raw === "rejected" ||
    raw === "expired" ||
    raw === "failed" ||
    raw === "invalidated"
  ) {
    return "blocked";
  }
  if (raw === "allowed" || raw === "approved" || raw === "completed") {
    return "allowed";
  }
  return "other";
}

export function decisionLabel(raw: string): string {
  const value = raw.toLowerCase();
  if (value === "allowed" || value === "approved" || value === "completed") return "Allow";
  if (
    value === "blocked" ||
    value === "denied" ||
    value === "rejected" ||
    value === "expired" ||
    value === "failed" ||
    value === "invalidated"
  ) {
    return "Deny";
  }
  if (value === "approval_required") return "Require Approval";
  if (value === "simulated") return "Simulated";
  return raw.replace(/_/g, " ") || "Unknown";
}

function decisionClass(raw: string): string {
  const label = decisionLabel(raw);
  if (label === "Allow") return "decision-allow";
  if (label === "Deny") return "decision-deny";
  if (label === "Require Approval") return "decision-approval";
  return "decision-neutral";
}

export function DecisionBadge({ event }: { event: Pick<EventRecord, "decision" | "detail"> }) {
  const raw = String(event.decision || event.detail.permission_decision || "unknown");
  return (
    <span className={`portal-pill ${decisionClass(raw)}`}>
      {decisionLabel(raw)}
    </span>
  );
}

export function DecisionChip({
  decision,
  prefix,
}: {
  decision: string;
  prefix?: string;
}) {
  return (
    <span className={`portal-pill ${decisionClass(decision)}`}>
      {prefix ? `${prefix}: ` : ""}
      {decisionLabel(decision)}
    </span>
  );
}

export function ExecutionChip({ action }: { action: Pick<ScenarioAction, "executed" | "execution_status"> }) {
  if (action.execution_status === "simulated") {
    return <span className="portal-pill decision-neutral">Simulated execution</span>;
  }
  if (action.execution_status === "pending_approval") {
    return <span className="portal-pill decision-approval">Not executed · pending approval</span>;
  }
  if (action.executed) {
    return <span className="portal-pill decision-allow">Executed</span>;
  }
  return <span className="portal-pill decision-deny">Not executed</span>;
}

export interface PageHeadingProps {
  eyebrow: string;
  title: string;
  description: string;
  action?: ReactNode;
}

export function PageHeading({ eyebrow, title, description, action }: PageHeadingProps) {
  return (
    <header className="portal-page-banner">
      <video
        className="portal-page-banner-video"
        src="/media/agentshield-hero.mp4"
        poster="/media/agentshield-hero-poster.jpg"
        autoPlay
        muted
        loop
        playsInline
        aria-hidden="true"
      />
      <div className="portal-page-banner-shade" aria-hidden="true" />
      <div className="relative z-10 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div className="max-w-2xl">
          <p
            className="type-eyebrow"
            style={{ color: "var(--pub-hero-eyebrow)" }}
          >
            {eyebrow}
          </p>
          <h1
            className="type-page-title mt-2"
            style={{ color: "var(--as-on-charcoal-ink)" }}
          >
            {title}
          </h1>
          <p
            className="mt-2.5 text-[0.9375rem] leading-relaxed sm:text-base"
            style={{ color: "var(--as-on-charcoal-muted)" }}
          >
            {description}
          </p>
        </div>
        {action ? <div className="shrink-0">{action}</div> : null}
      </div>
    </header>
  );
}

export interface PanelProps {
  children: ReactNode;
  className?: string;
  spotlight?: boolean;
  clickable?: boolean;
}

export function Panel({
  children,
  className = "",
  spotlight = false,
  clickable = false,
}: PanelProps) {
  return (
    <div
      className={`portal-panel portal-enter ${clickable ? "portal-panel-clickable" : ""} ${
        spotlight ? "portal-protected" : ""
      } ${className}`.trim()}
    >
      {children}
    </div>
  );
}

const TONE_CLASSES: Record<DecisionTone, string> = {
  allow: "decision-allow",
  deny: "decision-deny",
  approval: "decision-approval",
  neutral: "decision-neutral",
};

export interface MetricCardProps {
  label: string;
  value: number;
  note: string;
  icon: ReactNode;
  tone?: DecisionTone;
  to: string;
}

export function MetricCard({
  label,
  value,
  note,
  icon,
  tone = "neutral",
  to,
}: MetricCardProps) {
  return (
    <Link to={to} className="group block focus-visible:rounded-[1.25rem]">
      <Panel clickable className="h-full p-5 sm:p-6">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p
              className="type-eyebrow"
              style={{ color: "var(--as-olive)" }}
            >
              {label}
            </p>
            <p
              className="type-kpi mt-2"
              style={{ color: "var(--as-ink)" }}
            >
              <CountUp value={value} />
            </p>
          </div>
          <span
            className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full ${TONE_CLASSES[tone]}`}
            aria-hidden="true"
          >
            {icon}
          </span>
        </div>
        <p className="mt-3 text-xs" style={{ color: "var(--as-olive)" }}>
          {note}
        </p>
      </Panel>
    </Link>
  );
}
