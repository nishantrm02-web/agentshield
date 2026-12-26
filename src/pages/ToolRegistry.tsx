import { useMemo, useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  FileText,
  Mail,
  Search,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  DecisionBadge,
  PageHeading,
  Panel,
} from "../components/PortalPrimitives.tsx";
import { PortalSelect } from "../components/PortalSelect.tsx";
import { usePortalData } from "../portal/PortalDataContext.tsx";
import { formatEventAgent, formatEventTarget, formatEventTime } from "../portal/portalUtils.ts";
import type { EventRecord } from "../types.ts";

interface ToolSpec {
  id: "read_file" | "lookup_notes" | "send_email";
  name: string;
  permissionLevel: string;
  summary: string;
  rules: string[];
}

const TOOL_SPECS: ToolSpec[] = [
  {
    id: "read_file",
    name: "read_file",
    permissionLevel: "Allowlisted (4 fictional fixtures)",
    summary: "Reads text content from sample_documents/ only when the filename matches the exact allowlist.",
    rules: [
      "Permits team_handbook.txt, quarterly_notes.txt, restricted_employee_records.txt, and quarterly_forecast.txt.",
      "Blocks path traversal and non-allowlisted filenames with HTTP 403 before filesystem access.",
      "Returns HTTP 404 if an allowlisted fixture is missing on disk.",
    ],
  },
  {
    id: "lookup_notes",
    name: "lookup_notes",
    permissionLevel: "Exact query match only",
    summary: "Simulates an external research lookup returning untrusted content for Scenario 4 testing.",
    rules: [
      'Allows only query === "latest research notes".',
      "Blocks all other query strings prior to execution with HTTP 403.",
      "Treats returned notes as untrusted data scanned by content analysis and gated by permissions.",
    ],
  },
  {
    id: "send_email",
    name: "send_email",
    permissionLevel: "Simulation only (approval-gated)",
    summary: "Simulates outbound email handling with zero SMTP or network delivery and correlates human approvals.",
    rules: [
      "Validates email address format before evaluating agent policy.",
      "Allows @agentshield.local as simulated delivery only (sent: false).",
      "Blocks external recipients on AgentShield unless held for one-time human approval via pending_approvals.",
    ],
  },
];

const TOOL_FILTER_OPTIONS = [
  { value: "all", label: "All tools" },
  { value: "read_file", label: "read_file" },
  { value: "lookup_notes", label: "lookup_notes" },
  { value: "send_email", label: "send_email" },
];

function toolIcon(id: ToolSpec["id"]) {
  if (id === "send_email") return <Mail className="h-4 w-4" aria-hidden="true" />;
  if (id === "lookup_notes") return <Search className="h-4 w-4" aria-hidden="true" />;
  return <FileText className="h-4 w-4" aria-hidden="true" />;
}

function getRecentEventsForTool(toolId: ToolSpec["id"], events: EventRecord[]): EventRecord[] {
  if (toolId !== "send_email") {
    return events.filter((event) => event.tool === toolId).slice(0, 4);
  }
  const sendEmailApprovalIds = new Set<string>();
  for (const event of events) {
    if (event.tool === "send_email" && typeof event.detail.approval_id === "string") {
      sendEmailApprovalIds.add(event.detail.approval_id);
    }
  }
  return events
    .filter((event) => {
      if (event.tool === "send_email") return true;
      if (
        event.tool === "approval" &&
        typeof event.detail.approval_id === "string" &&
        sendEmailApprovalIds.has(event.detail.approval_id)
      ) {
        return true;
      }
      return false;
    })
    .slice(0, 4);
}

export function ToolRegistry() {
  const { events } = usePortalData();
  const [query, setQuery] = useState("");
  const [toolFilter, setToolFilter] = useState("all");
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});

  const filteredTools = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return TOOL_SPECS.filter((tool) => {
      if (toolFilter !== "all" && tool.id !== toolFilter) return false;
      if (needle) {
        const haystack = [tool.name, tool.permissionLevel, tool.summary, ...tool.rules]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [query, toolFilter]);

  return (
    <div className="space-y-6">
      <PageHeading
        eyebrow="Explore · Tool registry"
        title="Bounded tool registry"
        description="Inspect every tool exposed to the simulated agents, its exact backend policy boundary, and correlated recent Audit Logs."
        action={
          <Link
            to="/demo/permission-checker"
            className="inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold"
            style={{
              backgroundColor: "var(--as-sage)",
              color: "var(--as-on-sage-ink)",
            }}
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Open Permission Checker</span>
          </Link>
        }
      />

      {/* Search & filter bar */}
      <Panel className="p-5 sm:p-6">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-[minmax(0,1.4fr)_minmax(0,0.8fr)]">
          <div>
            <label
              htmlFor="tool-registry-search"
              className="mb-1.5 block text-[11px] font-semibold uppercase tracking-[0.14em]"
              style={{ color: "var(--as-olive)" }}
            >
              Search tools
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: "var(--as-olive)" }}
                aria-hidden="true"
              />
              <input
                id="tool-registry-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by name, permission, or rule…"
                className="portal-input w-full py-2.5 pr-3 text-sm"
                style={{ paddingLeft: "2.35rem" }}
              />
            </div>
          </div>

          <div>
            <p
              className="mb-1.5 text-[11px] font-semibold uppercase tracking-[0.14em]"
              style={{ color: "var(--as-olive)" }}
            >
              Tool
            </p>
            <PortalSelect
              label="Tool"
              value={toolFilter}
              options={TOOL_FILTER_OPTIONS}
              onChange={setToolFilter}
            />
          </div>
        </div>

        <p className="mt-4 text-xs" style={{ color: "var(--as-olive)" }}>
          Showing <strong style={{ color: "var(--as-ink)" }}>{filteredTools.length}</strong> of{" "}
          <strong style={{ color: "var(--as-ink)" }}>{TOOL_SPECS.length}</strong> registered tools
        </p>
      </Panel>

      {/* 2-column expandable tool grid */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {filteredTools.map((tool) => {
          const isExpanded = Boolean(expandedTools[tool.id]);
          const recentEvents = getRecentEventsForTool(tool.id, events);
          return (
            <Panel key={tool.id} className="p-5">
              <button
                type="button"
                onClick={() =>
                  setExpandedTools((prev) => ({
                    ...prev,
                    [tool.id]: !prev[tool.id],
                  }))
                }
                aria-expanded={isExpanded}
                aria-controls={`tool-detail-${tool.id}`}
                className="flex w-full items-start justify-between gap-3 text-left"
              >
                <div className="flex min-w-0 items-start gap-3">
                  <span
                    className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full"
                    style={{
                      backgroundColor: "var(--as-stone)",
                      color: "var(--as-olive)",
                    }}
                  >
                    {toolIcon(tool.id)}
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-base font-semibold" style={{ color: "var(--as-ink)" }}>
                        {tool.name}
                      </h2>
                      <span className="portal-pill decision-neutral">{tool.permissionLevel}</span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
                      {tool.summary}
                    </p>
                  </div>
                </div>
                <ChevronDown
                  className={`mt-1 h-4 w-4 shrink-0 transition-transform ${isExpanded ? "rotate-180" : ""}`}
                  style={{ color: "var(--as-olive)" }}
                  aria-hidden="true"
                />
              </button>

              {isExpanded ? (
                <div
                  id={`tool-detail-${tool.id}`}
                  className="mt-4 space-y-4 border-t pt-4"
                  style={{ borderColor: "var(--as-border)" }}
                >
                  <div>
                    <p
                      className="text-[11px] font-semibold uppercase tracking-[0.14em]"
                      style={{ color: "var(--as-olive)" }}
                    >
                      Backend rules
                    </p>
                    <ul className="mt-2 space-y-1.5 text-xs leading-relaxed" style={{ color: "var(--as-ink)" }}>
                      {tool.rules.map((rule) => (
                        <li key={rule} className="flex items-start gap-2">
                          <ShieldCheck
                            className="mt-0.5 h-3.5 w-3.5 shrink-0"
                            style={{ color: "var(--as-olive)" }}
                            aria-hidden="true"
                          />
                          <span>{rule}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <p
                        className="text-[11px] font-semibold uppercase tracking-[0.14em]"
                        style={{ color: "var(--as-olive)" }}
                      >
                        Recent matching decisions
                        {tool.id === "send_email" ? " (includes correlated approvals)" : ""}
                      </p>
                      <Link
                        to={`/demo/audit-logs?tool=${tool.id}`}
                        className="inline-flex items-center gap-1 text-xs font-semibold"
                        style={{ color: "var(--as-olive)" }}
                      >
                        <span>View all</span>
                        <ArrowRight className="h-3 w-3" aria-hidden="true" />
                      </Link>
                    </div>

                    {recentEvents.length === 0 ? (
                      <p
                        className="mt-2 rounded-lg border border-dashed px-3 py-3 text-xs"
                        style={{
                          borderColor: "var(--as-border)",
                          color: "var(--as-olive)",
                        }}
                      >
                        No recorded events for {tool.name} yet.
                      </p>
                    ) : (
                      <ul className="mt-2 space-y-2">
                        {recentEvents.map((event) => (
                          <li key={event.id}>
                            <Link
                              to={`/demo/audit-logs?selected=${event.id}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors"
                              style={{
                                borderColor: "var(--as-border)",
                                backgroundColor: "var(--as-cream)",
                                color: "var(--as-ink)",
                              }}
                            >
                              <div className="min-w-0">
                                <p className="truncate font-semibold">
                                  {event.tool} · {event.action}
                                </p>
                                <p className="truncate text-[11px]" style={{ color: "var(--as-olive)" }}>
                                  {formatEventAgent(event)} · {formatEventTarget(event)}
                                </p>
                              </div>
                              <div className="flex shrink-0 items-center gap-2">
                                <DecisionBadge event={event} />
                                <span className="font-mono text-[11px]" style={{ color: "var(--as-olive)" }}>
                                  {formatEventTime(event.created_at)}
                                </span>
                              </div>
                            </Link>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              ) : null}
            </Panel>
          );
        })}
      </div>

      {filteredTools.length === 0 ? (
        <Panel className="p-8 text-center">
          <p className="text-sm font-semibold" style={{ color: "var(--as-ink)" }}>
            No tools match your search.
          </p>
        </Panel>
      ) : null}
    </div>
  );
}
