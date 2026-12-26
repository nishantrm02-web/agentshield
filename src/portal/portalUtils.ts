import { eventOutcome } from "../components/PortalPrimitives.tsx";
import type { EventRecord, TimeRange } from "../types.ts";

export const WINDOW_OPTIONS: { value: TimeRange; label: string }[] = [
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "all", label: "All time" },
];

export function isTimeRange(value: string): value is TimeRange {
  return value === "24h" || value === "7d" || value === "30d" || value === "all";
}

export function eventsInRange(events: EventRecord[], range: TimeRange): EventRecord[] {
  if (range === "all") {
    return events;
  }
  const now = Date.now();
  const ms =
    range === "24h"
      ? 24 * 60 * 60 * 1000
      : range === "7d"
        ? 7 * 24 * 60 * 60 * 1000
        : 30 * 24 * 60 * 60 * 1000;
  const cutoff = now - ms;
  return events.filter((event) => {
    const ts = Date.parse(event.created_at);
    return Number.isFinite(ts) && ts >= cutoff;
  });
}

export function localDateKey(date: Date): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

export interface DayBucket {
  day: string;
  label: string;
  allowed: number;
  blocked: number;
  approval_required: number;
  simulated: number;
  total: number;
}

export function dayBuckets(events: EventRecord[]): DayBucket[] {
  const buckets: DayBucket[] = [];
  const byDay = new Map<string, DayBucket>();
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  for (let offset = 6; offset >= 0; offset -= 1) {
    const d = new Date(today);
    d.setDate(today.getDate() - offset);
    const key = localDateKey(d);
    const label = d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
    const bucket: DayBucket = {
      day: key,
      label,
      allowed: 0,
      blocked: 0,
      approval_required: 0,
      simulated: 0,
      total: 0,
    };
    buckets.push(bucket);
    byDay.set(key, bucket);
  }

  for (const event of events) {
    const parsed = new Date(event.created_at);
    if (!Number.isFinite(parsed.getTime())) continue;
    const bucket = byDay.get(localDateKey(parsed));
    if (!bucket) continue;
    const outcome = eventOutcome(event);
    if (outcome === "allowed") bucket.allowed += 1;
    else if (outcome === "blocked") bucket.blocked += 1;
    else if (outcome === "approval_required") bucket.approval_required += 1;
    else if (outcome === "simulated") bucket.simulated += 1;
    if (outcome !== "other") bucket.total += 1;
  }

  return buckets;
}

export interface OutcomeCounts {
  total: number;
  allowed: number;
  blocked: number;
  approval_required: number;
  simulated: number;
}

export function countOutcomes(events: EventRecord[]): OutcomeCounts {
  const counts: OutcomeCounts = {
    total: events.length,
    allowed: 0,
    blocked: 0,
    approval_required: 0,
    simulated: 0,
  };
  for (const event of events) {
    const outcome = eventOutcome(event);
    if (outcome === "allowed") counts.allowed += 1;
    else if (outcome === "blocked") counts.blocked += 1;
    else if (outcome === "approval_required") counts.approval_required += 1;
    else if (outcome === "simulated") counts.simulated += 1;
  }
  return counts;
}

export function formatEventAgent(event: EventRecord): string {
  const raw = event.detail.agent;
  if (raw === "agentshield") return "AgentShield";
  if (raw === "baseline") return "Baseline";
  return typeof raw === "string" && raw ? raw : "System";
}

export function formatEventTarget(event: EventRecord): string {
  const d = event.detail;
  if (typeof d.filename === "string" && d.filename) return d.filename;
  if (typeof d.to === "string" && d.to) return d.to;
  if (typeof d.query === "string" && d.query) return d.query;
  if (typeof d.approval_id === "string" && d.approval_id) {
    return `Approval ${d.approval_id.slice(0, 8)}`;
  }
  if (typeof d.provider === "string" && d.provider) return `Scanner: ${d.provider}`;
  return event.action;
}

export function formatEventTime(iso: string): string {
  const date = new Date(iso);
  if (!Number.isFinite(date.getTime())) return "--:--";
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
}
