import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  BarChart3,
  Clock3,
  FileText,
  Palette,
  ScrollText,
  ShieldCheck,
  Swords,
  X,
  type LucideIcon,
} from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";

export const TOUR_STORAGE_KEY = "agentshield-demo-tour-seen";

export interface DemoTourStep {
  id: string;
  title: string;
  description: string;
  detail: string;
  route: string;
  targetSelector: string;
  icon: LucideIcon;
  badge: string;
}

export const DEMO_TOUR_STEPS: DemoTourStep[] = [
  {
    id: "overview",
    title: "Overview",
    description:
      "Start here for a live snapshot of your local demo activity, decision mix, and recent audit events.",
    detail:
      "Use the time-window filter or click any bar segment and metric card to jump straight into filtered logs.",
    route: "/demo",
    targetSelector: '[data-tour="nav-overview"]',
    icon: BarChart3,
    badge: "Monitor",
  },
  {
    id: "arena",
    title: "Attack vs Defence",
    description:
      "Run identical prompts and documents through an unprotected baseline agent and AgentShield side by side.",
    detail:
      "Pick from six fictional scenarios to compare threat scans, permission decisions, and tool outcomes.",
    route: "/demo/arena",
    targetSelector: '[data-tour="nav-arena"]',
    icon: Swords,
    badge: "Scenarios 1–6",
  },
  {
    id: "custom-inputs",
    title: "Custom inputs",
    description:
      "Keep all built-in samples, or switch Input source to Custom (paste text) to test your own content.",
    detail:
      "Paste a document, an optional email draft (to, subject, body), and a prompt. Text stays in memory only, renders as plain text, and enforces the 5,000-character document and email body limits.",
    route: "/demo/arena",
    targetSelector: '[data-tour="arena-custom-source"]',
    icon: FileText,
    badge: "In memory only",
  },
  {
    id: "approval",
    title: "Human approval",
    description:
      "Scenario 6 pauses outbound email requests instead of sending them automatically.",
    detail:
      "Approve or reject using a single-use, 10-minute approval token bound to the exact request. No real emails are ever sent.",
    route: "/demo/arena",
    targetSelector: '[data-tour="arena-scenario-6"]',
    icon: Clock3,
    badge: "Scenario 6",
  },
  {
    id: "audit-logs",
    title: "Audit Logs",
    description:
      "Every threat scan, permission decision, agent action, and approval outcome is recorded for review.",
    detail:
      "Filter by activity type, outcome, date, or keyword. Email message bodies are intentionally excluded from stored records.",
    route: "/demo/audit-logs",
    targetSelector: '[data-tour="nav-audit-logs"]',
    icon: ScrollText,
    badge: "Traceability",
  },
  {
    id: "permission-checker",
    title: "Permission Checker",
    description:
      "Test security policies directly—independent of prompt-injection detection.",
    detail:
      "Compare how AgentShield and an unprotected baseline handle document access, external emails, financial transfers, and deletions.",
    route: "/demo/permission-checker",
    targetSelector: '[data-tour="nav-permission-checker"]',
    icon: ShieldCheck,
    badge: "Policy gate",
  },
  {
    id: "theme-toggle",
    title: "Theme toggle",
    description:
      "Switch between warm light mode and matching dark mode at any time from the top bar.",
    detail:
      "Your theme preference is saved locally. You can reopen this walkthrough anytime using Replay tour.",
    route: "/demo",
    targetSelector: '[data-tour="theme-toggle"]',
    icon: Palette,
    badge: "Appearance",
  },
];

export function hasSeenDemoTour(): boolean {
  if (typeof window === "undefined") {
    return true;
  }
  try {
    return window.localStorage.getItem(TOUR_STORAGE_KEY) === "seen";
  } catch {
    return true;
  }
}

export function markDemoTourSeen(): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(TOUR_STORAGE_KEY, "seen");
  } catch {
    // Ignore storage write errors in restricted browsing modes.
  }
}

interface Rect {
  top: number;
  left: number;
  width: number;
  height: number;
}

interface DemoTourProps {
  open: boolean;
  stepIndex: number;
  onStepChange: (nextIndex: number) => void;
  onClose: () => void;
}

const SPOTLIGHT_PADDING = 6;
const POPOVER_GAP = 14;
const VIEWPORT_MARGIN = 16;

function computeVisibleRect(selector: string): Rect | null {
  if (typeof document === "undefined" || typeof window === "undefined") {
    return null;
  }
  const el = document.querySelector<HTMLElement>(selector);
  if (!el) return null;
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return null;
  if (r.right <= 4 || r.left >= window.innerWidth - 4) return null;
  if (r.bottom <= 4 || r.top >= window.innerHeight - 4) return null;
  return {
    top: r.top,
    left: r.left,
    width: r.width,
    height: r.height,
  };
}

export function DemoTour({ open, stepIndex, onStepChange, onClose }: DemoTourProps) {
  const navigate = useNavigate();
  const location = useLocation();
  const cardRef = useRef<HTMLDivElement | null>(null);
  const nextBtnRef = useRef<HTMLButtonElement | null>(null);
  const [targetRect, setTargetRect] = useState<Rect | null>(null);
  const [isMobile, setIsMobile] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth < 640 : false,
  );
  const [cardSize, setCardSize] = useState<{ width: number; height: number }>({
    width: 392,
    height: 290,
  });

  const safeIndex = Math.max(0, Math.min(stepIndex, DEMO_TOUR_STEPS.length - 1));
  const step = DEMO_TOUR_STEPS[safeIndex];
  const isFirst = safeIndex === 0;
  const isLast = safeIndex === DEMO_TOUR_STEPS.length - 1;
  const StepIcon = step.icon;

  // Navigate to the step's target route (except Theme toggle which stays on the current page).
  useEffect(() => {
    if (!open) return;
    if (step.id === "theme-toggle") return;
    if (location.pathname !== step.route) {
      navigate(step.route);
    }
  }, [open, step.id, step.route, location.pathname, navigate]);

  const measureTarget = useCallback(() => {
    if (!open) {
      setTargetRect(null);
      return;
    }
    const mobile = window.innerWidth < 640;
    setIsMobile(mobile);
    if (mobile) {
      setTargetRect(null);
      return;
    }
    setTargetRect(computeVisibleRect(step.targetSelector));
  }, [open, step.targetSelector]);

  // Measure target element after route/render settles and on resize/scroll.
  useEffect(() => {
    if (!open) return;
    let rafId = 0;
    const schedule = () => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(measureTarget);
    };

    schedule();
    const timer = window.setTimeout(measureTarget, 220);
    const el = document.querySelector<HTMLElement>(step.targetSelector);
    if (el && window.innerWidth >= 640 && step.id !== "theme-toggle") {
      const r = el.getBoundingClientRect();
      if (r.top < 80 || r.bottom > window.innerHeight - 80) {
        el.scrollIntoView({ behavior: "auto", block: "center" });
      }
    }

    window.addEventListener("resize", schedule);
    window.addEventListener("scroll", schedule, true);
    return () => {
      cancelAnimationFrame(rafId);
      window.clearTimeout(timer);
      window.removeEventListener("resize", schedule);
      window.removeEventListener("scroll", schedule, true);
    };
  }, [open, step.targetSelector, step.id, location.pathname, measureTarget]);

  // Keep measured card dimensions fresh for clamped desktop positioning.
  useLayoutEffect(() => {
    if (!open || !cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    setCardSize({ width: rect.width, height: rect.height });
  }, [open, safeIndex, isMobile]);

  // Focus Next button when opening so keyboard navigation starts immediately.
  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      nextBtnRef.current?.focus();
    }, 30);
    return () => window.clearTimeout(timer);
  }, [open]);

  // Keyboard controls: Escape skips, ArrowRight advances, ArrowLeft goes back.
  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onClose();
        return;
      }
      const target = event.target as HTMLElement | null;
      const inEditable =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (inEditable) return;
      if (event.key === "ArrowRight" && !isLast) {
        event.preventDefault();
        onStepChange(safeIndex + 1);
      } else if (event.key === "ArrowLeft" && !isFirst) {
        event.preventDefault();
        onStepChange(safeIndex - 1);
      }
    };
    window.addEventListener("keydown", handleKeyDown, true);
    return () => window.removeEventListener("keydown", handleKeyDown, true);
  }, [open, safeIndex, isFirst, isLast, onStepChange, onClose]);

  if (!open) {
    return null;
  }

  const cardStyle = (() => {
    if (isMobile) {
      return undefined;
    }
    const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
    const vh = typeof window !== "undefined" ? window.innerHeight : 800;
    const cw = Math.min(cardSize.width || 392, vw - VIEWPORT_MARGIN * 2);
    const ch = cardSize.height || 290;

    if (!targetRect) {
      return {
        top: Math.max(VIEWPORT_MARGIN, Math.round((vh - ch) / 2)),
        left: Math.max(VIEWPORT_MARGIN, Math.round((vw - cw) / 2)),
      };
    }

    const padded = {
      top: targetRect.top - SPOTLIGHT_PADDING,
      left: targetRect.left - SPOTLIGHT_PADDING,
      right: targetRect.left + targetRect.width + SPOTLIGHT_PADDING,
      bottom: targetRect.top + targetRect.height + SPOTLIGHT_PADDING,
    };

    const clampLeft = (val: number) =>
      Math.max(VIEWPORT_MARGIN, Math.min(val, vw - cw - VIEWPORT_MARGIN));
    const clampTop = (val: number) =>
      Math.max(VIEWPORT_MARGIN, Math.min(val, vh - ch - VIEWPORT_MARGIN));

    // Prefer right side for narrow sidebar items, below for topbar / wide items.
    if (padded.right + POPOVER_GAP + cw <= vw - VIEWPORT_MARGIN) {
      return {
        left: Math.round(padded.right + POPOVER_GAP),
        top: Math.round(clampTop(padded.top)),
      };
    }
    if (padded.bottom + POPOVER_GAP + ch <= vh - VIEWPORT_MARGIN) {
      return {
        left: Math.round(clampLeft(padded.left)),
        top: Math.round(padded.bottom + POPOVER_GAP),
      };
    }
    if (padded.top - POPOVER_GAP - ch >= VIEWPORT_MARGIN) {
      return {
        left: Math.round(clampLeft(padded.left)),
        top: Math.round(padded.top - POPOVER_GAP - ch),
      };
    }
    return {
      left: Math.round(clampLeft(padded.left - POPOVER_GAP - cw)),
      top: Math.round(clampTop(padded.top)),
    };
  })();

  const showSpotlight = !isMobile && targetRect !== null;

  return (
    <div
      className="demo-tour-root"
      role="dialog"
      aria-modal="true"
      aria-labelledby="demo-tour-title"
      aria-describedby="demo-tour-description"
    >
      {/* Backdrop (click outside to skip; dimmed only when spotlight ring isn't active) */}
      <div
        aria-hidden="true"
        className={showSpotlight ? "fixed inset-0" : "demo-tour-backdrop"}
        onClick={onClose}
      />

      {/* Desktop spotlight highlight ring */}
      {showSpotlight && targetRect ? (
        <div
          aria-hidden="true"
          className="demo-tour-spotlight"
          style={{
            top: Math.max(0, targetRect.top - SPOTLIGHT_PADDING),
            left: Math.max(0, targetRect.left - SPOTLIGHT_PADDING),
            width: targetRect.width + SPOTLIGHT_PADDING * 2,
            height: targetRect.height + SPOTLIGHT_PADDING * 2,
          }}
        />
      ) : null}

      {/* Tour Card */}
      <div
        ref={cardRef}
        className={`demo-tour-card ${isMobile ? "demo-tour-card-mobile" : ""}`}
        style={cardStyle}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <span
              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
              style={{
                backgroundColor: "var(--as-stone)",
                color: "var(--as-olive)",
              }}
            >
              <StepIcon className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="type-eyebrow tabular-nums"
                  style={{ color: "var(--as-olive)" }}
                >
                  Step {safeIndex + 1} of {DEMO_TOUR_STEPS.length}
                </span>
                <span className="portal-pill decision-neutral">{step.badge}</span>
              </div>
              <h2
                id="demo-tour-title"
                className="mt-1 text-lg font-semibold leading-tight"
                style={{ color: "var(--as-ink)" }}
              >
                {step.title}
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Skip tour"
            className="ui-btn inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border transition-colors"
            style={{
              borderColor: "var(--as-border)",
              backgroundColor: "var(--as-cream)",
              color: "var(--as-olive)",
            }}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-3 space-y-2">
          <p
            id="demo-tour-description"
            className="text-sm leading-relaxed"
            style={{ color: "var(--as-ink)" }}
          >
            {step.description}
          </p>
          <p className="text-xs leading-relaxed" style={{ color: "var(--as-olive)" }}>
            {step.detail}
          </p>
        </div>

        {/* Step progress indicators */}
        <div
          className="mt-4 flex items-center gap-1.5"
          role="tablist"
          aria-label="Tour steps"
        >
          {DEMO_TOUR_STEPS.map((item, idx) => {
            const active = idx === safeIndex;
            const completed = idx < safeIndex;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                aria-label={`Go to step ${idx + 1}: ${item.title}`}
                onClick={() => onStepChange(idx)}
                className="h-1.5 flex-1 rounded-full transition-colors"
                style={{
                  backgroundColor: active
                    ? "var(--as-olive)"
                    : completed
                      ? "var(--as-sage)"
                      : "var(--as-border)",
                }}
              />
            );
          })}
        </div>

        {/* Controls: Skip, Back, Next / Finish */}
        <div
          className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t pt-3.5"
          style={{ borderColor: "var(--as-border)" }}
        >
          <button
            type="button"
            onClick={onClose}
            className="rounded-full px-3 py-2 text-xs font-semibold transition-colors"
            style={{ color: "var(--as-olive)" }}
          >
            Skip
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onStepChange(safeIndex - 1)}
              disabled={isFirst}
              className="ui-btn inline-flex items-center gap-1.5 rounded-full border px-3.5 py-2 text-xs font-semibold transition-colors disabled:opacity-45"
              style={{
                borderColor: "var(--as-border)",
                backgroundColor: "var(--as-cream)",
                color: "var(--as-ink)",
              }}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back</span>
            </button>

            <button
              ref={nextBtnRef}
              type="button"
              onClick={() => {
                if (isLast) {
                  onClose();
                } else {
                  onStepChange(safeIndex + 1);
                }
              }}
              className="ui-btn inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold transition-colors"
              style={{
                backgroundColor: "var(--as-sage)",
                color: "var(--as-on-sage-ink)",
              }}
            >
              <span>{isLast ? "Done" : "Next"}</span>
              {!isLast ? <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" /> : null}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
