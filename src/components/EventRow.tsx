import {
  Clock3,
  FileText,
  Mail,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import type { EventRecord } from "../types.ts";
import {
  formatEventAgent,
  formatEventTarget,
  formatEventTime,
} from "../portal/portalUtils.ts";
import { DecisionBadge } from "./PortalPrimitives.tsx";

function toolIcon(tool: string) {
  if (tool === "send_email") return <Mail className="h-4 w-4" aria-hidden="true" />;
  if (tool === "lookup_notes") return <Search className="h-4 w-4" aria-hidden="true" />;
  if (tool === "approval") return <Clock3 className="h-4 w-4" aria-hidden="true" />;
  if (tool === "threat_scan") return <ShieldAlert className="h-4 w-4" aria-hidden="true" />;
  if (tool === "permission_check") return <ShieldCheck className="h-4 w-4" aria-hidden="true" />;
  return <FileText className="h-4 w-4" aria-hidden="true" />;
}

export function EventRow({ event }: { event: EventRecord }) {
  const agent = formatEventAgent(event);
  const target = formatEventTarget(event);
  const time = formatEventTime(event.created_at);

  return (
    <Link
      to={`/demo/audit-logs?selected=${event.id}`}
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-3.5 py-3 transition-colors sm:flex-nowrap"
      style={{
        borderColor: "var(--as-border)",
        backgroundColor: "var(--as-offwhite)",
        color: "var(--as-ink)",
      }}
      onMouseEnter={(e) => {
        e.currentTarget.style.backgroundColor = "var(--as-stone)";
      }}
      onMouseLeave={(e) => {
        e.currentTarget.style.backgroundColor = "var(--as-offwhite)";
      }}
    >
      <div className="flex min-w-0 items-center gap-3">
        <span
          className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
          style={{
            backgroundColor: "var(--as-stone)",
            color: "var(--as-olive)",
          }}
        >
          {toolIcon(event.tool)}
        </span>
        <div className="min-w-0">
          <p className="truncate text-sm font-semibold">
            {event.tool}
            <span className="font-normal" style={{ color: "var(--as-olive)" }}>
              {" "}
              · {event.action}
            </span>
          </p>
          <p className="truncate text-xs" style={{ color: "var(--as-olive)" }}>
            {agent} · {target}
          </p>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-3">
        <DecisionBadge event={event} />
        <span className="font-mono text-xs" style={{ color: "var(--as-olive)" }}>
          {time}
        </span>
      </div>
    </Link>
  );
}
