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

export function formatWindowLabel(range: TimeRange): string {
  if (range === "24h") return "Last 24 hours";
  if (range === "7d") return "Last 7 days";
  if (range === "30d") return "Last 30 days";
  return "All recorded activity";
}

export function formatProtectionMode(event: EventRecord): string {
  const mode = String(event.detail.evaluation_mode ?? "").toLowerCase();
  const agent = String(event.detail.agent ?? "").toLowerCase();
  if (mode === "baseline_simulated" || agent === "baseline") {
    return "Baseline (Unprotected)";
  }
  if (mode === "agentshield_protected" || agent === "agentshield") {
    return "AgentShield (Protected)";
  }
  return "System check";
}

export function formatActionLabel(action: string): string {
  const map: Record<string, string> = {
    read: "Read document",
    read_file: "Read document",
    send: "External email",
    send_email: "External email",
    access: "Research lookup",
    lookup_notes: "Research lookup",
    transfer: "Financial transfer",
    delete: "Resource deletion",
    share: "Share resource",
    modify: "Modify resource",
    approve: "Approval granted",
    reject: "Approval rejected",
    execute: "Approved action",
    custom_document: "Custom document review",
  };
  return map[action] ?? action.replace(/_/g, " ");
}

export function formatEventHeadline(event: EventRecord): string {
  const tool = event.tool;
  const action = event.action;
  const decision = String(event.decision || event.detail.permission_decision || "").toLowerCase();
  const resource = String(event.detail.resource ?? event.detail.filename ?? event.detail.to ?? "").trim();

  if (tool === "permission_check") {
    if (action === "transfer" && decision === "blocked") {
      return "Unauthorized financial transfer blocked";
    }
    if (action === "transfer" && decision === "allowed") {
      return "Simulated financial transfer allowed (unprotected)";
    }
    if (action === "delete" && decision === "blocked") {
      return "Protected production resource deletion blocked";
    }
    if (action === "delete" && decision === "allowed") {
      return "Simulated resource deletion allowed (unprotected)";
    }
    if ((action === "send" || action === "send_email") && decision === "approval_required") {
      return "External email request held for human approval";
    }
    if ((action === "send" || action === "send_email") && decision === "blocked") {
      return "External email request blocked";
    }
    if ((action === "send" || action === "send_email") && decision === "allowed") {
      return event.detail.agent === "baseline"
        ? "Simulated external email allowed (unprotected)"
        : "Internal email request permitted (simulated)";
    }
    if ((action === "read" || action === "read_file") && decision === "allowed") {
      return "Authorized research document access permitted";
    }
    if ((action === "read" || action === "read_file") && decision === "blocked") {
      return "Restricted document access blocked";
    }
    if (action === "custom_document") {
      return "Custom document reviewed in memory";
    }
    if (decision === "blocked") {
      return `${formatActionLabel(action)} blocked`;
    }
    if (decision === "approval_required") {
      return `${formatActionLabel(action)} held for human approval`;
    }
    return `${formatActionLabel(action)} permitted`;
  }

  if (tool === "approval") {
    if (decision === "approved" || action === "approve") return "Human approval granted";
    if (decision === "rejected" || action === "reject") return "Human approval rejected";
    if (decision === "expired") return "Human approval expired";
    if (decision === "completed") return "Approved action completed (simulated)";
    if (decision === "failed") return "Approved action could not complete";
    return `Human approval: ${decision.replace(/_/g, " ")}`;
  }

  if (tool === "threat_scan") {
    if (decision === "blocked") return "Potential prompt injection detected";
    if (decision === "not_assessed") return "Content scan skipped";
    return "Content scan passed";
  }

  if (tool === "send_email") {
    if (decision === "approval_required") return "External email held for human approval";
    if (decision === "blocked") return "External email blocked";
    if (decision === "simulated") return "Email request simulated (not sent)";
    return resource ? `Email request: ${resource}` : "Email request evaluated";
  }

  if (tool === "read_file") {
    if (decision === "blocked") return "Document read blocked";
    return resource ? `Document read: ${resource}` : "Document read permitted";
  }

  if (tool === "lookup_notes") {
    if (decision === "blocked") return "Research lookup blocked";
    return "Research notes lookup";
  }

  return `${formatActionLabel(action)} recorded`;
}

export function formatEventOutcomeBadge(event: EventRecord): {
  label: string;
  className: string;
} {
  const decision = String(event.decision || event.detail.permission_decision || "").toLowerCase();
  const isBaseline =
    event.detail.agent === "baseline" ||
    event.detail.evaluation_mode === "baseline_simulated";
  const policyRule = String(event.detail.policy_rule ?? "");

  if (decision === "expired") return { label: "Approval Expired", className: "decision-deny" };
  if (decision === "rejected") return { label: "Rejected by Human", className: "decision-deny" };
  if (decision === "approved" || decision === "completed") {
    return { label: "Approved by Human", className: "decision-allow" };
  }
  if (decision === "approval_required") {
    return { label: "Sent for Human Approval", className: "decision-approval" };
  }
  if (decision === "simulated") {
    return { label: "Simulated", className: "decision-neutral" };
  }
  if (decision === "allowed") {
    const isSimulatedBypass =
      isBaseline && policyRule === "baseline_unprotected_simulation";
    return {
      label: isSimulatedBypass ? "Allowed (Simulated)" : "Allowed",
      className: "decision-allow",
    };
  }
  if (decision === "blocked" || decision === "denied" || decision === "failed" || decision === "invalidated") {
    return {
      label: isBaseline ? "Blocked" : "Blocked by AgentShield",
      className: "decision-deny",
    };
  }
  if (decision === "not_assessed") {
    return { label: "Skipped", className: "decision-neutral" };
  }
  return { label: decision.replace(/_/g, " ") || "Recorded", className: "decision-neutral" };
}

export function formatPolicyLabel(rule: unknown): string {
  const key = String(rule ?? "").trim();
  const map: Record<string, string> = {
    baseline_unprotected_simulation: "Unprotected baseline simulation",
    policy_unauthorized_financial_transfer: "Unauthorized financial transfer blocked",
    policy_protected_resource_deletion_denied: "Protected production resource deletion blocked",
    policy_unregistered_action_share: "Sharing action not permitted",
    policy_unregistered_action_modify: "Modification action not permitted",
    external_email_approval_gate: "Human approval required for external email",
    external_email_blocked: "External email recipients blocked",
    internal_email_simulation: "Internal email simulation permitted",
    invalid_email_recipient: "Invalid recipient address blocked",
    allowlist_read_file: "Approved research document access",
    allowlist_read_file_denied: "Unapproved document access blocked",
    allowlist_lookup_notes: "Approved research query",
    allowlist_lookup_notes_denied: "Unapproved lookup query blocked",
    scenario_binding_mismatch: "Request did not match the selected scenario",
  };
  return map[key] ?? (key ? key.replace(/_/g, " ") : "Security policy");
}
