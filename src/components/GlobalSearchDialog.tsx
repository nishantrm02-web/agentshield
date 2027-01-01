import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, Search, X } from "lucide-react";
import { useNavigate } from "react-router-dom";

export interface SearchLinkItem {
  label: string;
  description: string;
  to: string;
  group: string;
}

export const PORTAL_SEARCH_LINKS: SearchLinkItem[] = [
  {
    label: "Overview",
    description: "Activity chart, decision mix, and recent events",
    to: "/demo",
    group: "Monitor",
  },
  {
    label: "Attack vs Defence Arena",
    description: "Run baseline and protected agents side by side",
    to: "/demo/arena",
    group: "Monitor",
  },
  {
    label: "Security Analysis",
    description: "Breakdown of blocked, approval, and allowed outcomes",
    to: "/demo/analysis",
    group: "Monitor",
  },
  {
    label: "Audit Logs",
    description: "Filterable audit log of scans, checks, and tool events",
    to: "/demo/audit-logs",
    group: "Monitor",
  },
  {
    label: "Permission Checker",
    description: "Guided security scenarios, custom tests, and approval gates",
    to: "/demo/permission-checker",
    group: "Monitor",
  },
  {
    label: "Benchmarks",
    description: "Isolated 200-sample evaluation metrics, confusion matrix, and sample explorer",
    to: "/demo/benchmarks",
    group: "Monitor",
  },
  {
    label: "Document Inspector",
    description: "Human vs Agent view comparison, hidden instructions, and sanitised export",
    to: "/demo/inspector",
    group: "Monitor",
  },
  {
    label: "Tool registry",
    description: "Supported agent actions and security boundaries",
    to: "/demo/tools",
    group: "Explore",
  },
  {
    label: "Documentation",
    description: "How AgentShield works, scenarios, setup, and limitations",
    to: "/demo/docs",
    group: "Explore",
  },
];

export interface GlobalSearchDialogProps {
  onClose: () => void;
  links?: SearchLinkItem[];
}

export function GlobalSearchDialog({
  onClose,
  links = PORTAL_SEARCH_LINKS,
}: GlobalSearchDialogProps) {
  const [query, setQuery] = useState("");
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) {
      return;
    }
    if (!dialog.open) {
      dialog.showModal();
    }
    inputRef.current?.focus();

    const handleCancel = (event: Event) => {
      event.preventDefault();
      onClose();
    };
    dialog.addEventListener("cancel", handleCancel);
    return () => {
      dialog.removeEventListener("cancel", handleCancel);
      if (dialog.open) {
        dialog.close();
      }
    };
  }, [onClose]);

  const filteredLinks = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) {
      return links;
    }
    return links.filter(
      (item) =>
        item.label.toLowerCase().includes(needle) ||
        item.description.toLowerCase().includes(needle) ||
        item.group.toLowerCase().includes(needle),
    );
  }, [links, query]);

  const handleSelect = (to: string) => {
    onClose();
    navigate(to);
  };

  return (
    <dialog
      ref={dialogRef}
      aria-label="Search portal pages"
      className="portal-search-dialog"
      onClick={(event) => {
        if (event.target === dialogRef.current) {
          onClose();
        }
      }}
    >
      <div className="p-4">
        <div
          className="flex items-center gap-3 border-b pb-3"
          style={{ borderColor: "var(--as-border)" }}
        >
          <Search
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--as-olive)" }}
            aria-hidden="true"
          />
          <input
            ref={inputRef}
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search pages and views..."
            aria-label="Search pages and views"
            className="w-full bg-transparent text-sm outline-none"
            style={{ color: "var(--as-ink)" }}
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="inline-flex h-7 w-7 items-center justify-center rounded-full border transition-colors"
            style={{
              borderColor: "var(--as-border)",
              color: "var(--as-olive)",
            }}
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-3 max-h-80 space-y-1 overflow-y-auto">
          {filteredLinks.length === 0 ? (
            <p className="px-3 py-6 text-center text-sm" style={{ color: "var(--as-olive)" }}>
              No matching pages found.
            </p>
          ) : (
            filteredLinks.map((item) => (
              <button
                key={item.to}
                type="button"
                onClick={() => handleSelect(item.to)}
                className="flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition-colors"
                style={{ color: "var(--as-ink)" }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.backgroundColor = "var(--as-stone)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.backgroundColor = "transparent";
                }}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold">{item.label}</span>
                    <span
                      className="text-xs uppercase tracking-[0.12em]"
                      style={{ color: "var(--as-olive)" }}
                    >
                      {item.group}
                    </span>
                  </div>
                  <p className="truncate text-xs" style={{ color: "var(--as-olive)" }}>
                    {item.description}
                  </p>
                </div>
                <ArrowRight
                  className="h-4 w-4 shrink-0"
                  style={{ color: "var(--as-olive)" }}
                  aria-hidden="true"
                />
              </button>
            ))
          )}
        </div>
      </div>
    </dialog>
  );
}
