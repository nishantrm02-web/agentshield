import { useEffect, useState, type ReactNode } from "react";
import {
  BarChart3,
  BookOpen,
  ChevronDown,
  Command,
  Compass,
  FileSearch,
  FlaskConical,
  HelpCircle,
  LayoutDashboard,
  Menu,
  ScrollText,
  Search,
  ShieldCheck,
  Swords,
  Wrench,
  X,
} from "lucide-react";
import { motion } from "motion/react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { Brand } from "../components/Brand.tsx";
import {
  DemoTour,
  hasSeenDemoTour,
  markDemoTourSeen,
} from "../components/DemoTour.tsx";
import { GlobalSearchDialog } from "../components/GlobalSearchDialog.tsx";
import { ThemeToggle } from "../components/ThemeToggle.tsx";
import { Arena } from "../pages/Arena.tsx";
import { AuditLogs } from "../pages/AuditLogs.tsx";
import { Benchmarks } from "../pages/Benchmarks.tsx";
import { DocumentInspector } from "../pages/DocumentInspector.tsx";
import { Documentation } from "../pages/Documentation.tsx";
import { Overview } from "../pages/Overview.tsx";
import { PermissionChecker } from "../pages/PermissionChecker.tsx";
import { SecurityAnalysis } from "../pages/SecurityAnalysis.tsx";
import { ToolRegistry } from "../pages/ToolRegistry.tsx";
import { PortalDataProvider, usePortalData } from "./PortalDataContext.tsx";

interface NavItem {
  label: string;
  to: string;
  end?: boolean;
  icon: ReactNode;
  showCount?: boolean;
  tourId?: string;
}

const MONITOR_NAV: NavItem[] = [
  {
    label: "Overview",
    to: "/demo",
    end: true,
    icon: <LayoutDashboard className="h-4 w-4 shrink-0" aria-hidden="true" />,
    tourId: "nav-overview",
  },
  {
    label: "Attack vs Defence",
    to: "/demo/arena",
    icon: <Swords className="h-4 w-4 shrink-0" aria-hidden="true" />,
    tourId: "nav-arena",
  },
  {
    label: "Security Analysis",
    to: "/demo/analysis",
    icon: <BarChart3 className="h-4 w-4 shrink-0" aria-hidden="true" />,
  },
  {
    label: "Audit Logs",
    to: "/demo/audit-logs",
    icon: <ScrollText className="h-4 w-4 shrink-0" aria-hidden="true" />,
    showCount: true,
    tourId: "nav-audit-logs",
  },
  {
    label: "Permission Checker",
    to: "/demo/permission-checker",
    icon: <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />,
    tourId: "nav-permission-checker",
  },
  {
    label: "Benchmarks",
    to: "/demo/benchmarks",
    icon: <FlaskConical className="h-4 w-4 shrink-0" aria-hidden="true" />,
  },
  {
    label: "Document Inspector",
    to: "/demo/inspector",
    icon: <FileSearch className="h-4 w-4 shrink-0" aria-hidden="true" />,
  },
];

const EXPLORE_NAV: NavItem[] = [
  {
    label: "Tool registry",
    to: "/demo/tools",
    icon: <Wrench className="h-4 w-4 shrink-0" aria-hidden="true" />,
  },
  {
    label: "Documentation",
    to: "/demo/docs",
    icon: <BookOpen className="h-4 w-4 shrink-0" aria-hidden="true" />,
  },
];

function pageLabelForPath(pathname: string): string {
  if (pathname === "/demo/arena") return "Attack vs Defence";
  if (pathname === "/demo/analysis") return "Security Analysis";
  if (pathname === "/demo/audit-logs") return "Audit Logs";
  if (pathname === "/demo/permission-checker") return "Permission Checker";
  if (pathname === "/demo/benchmarks") return "Benchmarks";
  if (pathname === "/demo/inspector") return "Document Inspector";
  if (pathname === "/demo/tools") return "Tool registry";
  if (pathname === "/demo/docs") return "Documentation";
  return "Overview";
}

function PortalShell() {
  const { events } = usePortalData();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState<boolean>(() => {
    const normalized = location.pathname.replace(/\/+$/, "") || "/";
    return normalized === "/demo" && !hasSeenDemoTour();
  });
  const [tourStep, setTourStep] = useState<number>(0);

  const currentLabel = pageLabelForPath(location.pathname);

  const openReplayTour = () => {
    setSidebarOpen(false);
    setSearchOpen(false);
    setTourStep(0);
    setTourOpen(true);
  };

  const closeTour = () => {
    markDemoTourSeen();
    setTourOpen(false);
  };

  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearchOpen(true);
      } else if (event.key === "Escape") {
        setSidebarOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const renderNavGroup = (heading: string, items: NavItem[]) => (
    <div>
      <p
        className="px-3 text-xs font-semibold uppercase tracking-[0.12em]"
        style={{ color: "var(--as-on-charcoal-muted)", opacity: 0.72 }}
      >
        {heading}
      </p>
      <ul className="mt-2 space-y-1">
        {items.map((item) => (
          <li key={item.to}>
            <NavLink
              to={item.to}
              end={item.end}
              data-tour={item.tourId}
              className="group flex items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-[0.9375rem] font-medium transition-all duration-150 hover:translate-x-0.5"
              style={({ isActive }) => ({
                backgroundColor: isActive ? "var(--as-sage)" : "transparent",
                color: isActive ? "var(--as-on-sage-ink)" : "var(--as-pale-sage)",
              })}
            >
              {({ isActive }) => (
                <>
                  <span className="flex min-w-0 items-center gap-2.5">
                    {item.icon}
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.showCount && events.length > 0 ? (
                    <span
                      className="inline-flex h-5 min-w-[1.25rem] items-center justify-center rounded-full px-1.5 text-xs font-semibold tabular-nums transition-transform duration-150 group-hover:scale-105"
                      style={{
                        backgroundColor: isActive
                          ? "var(--as-charcoal)"
                          : "rgba(213, 219, 192, 0.16)",
                        color: isActive ? "var(--as-pale-sage)" : "var(--as-pale-sage)",
                      }}
                    >
                      {events.length}
                    </span>
                  ) : null}
                </>
              )}
            </NavLink>
          </li>
        ))}
      </ul>
    </div>
  );

  return (
    <div className="app-shell flex min-h-screen">
      {/* Mobile backdrop */}
      {sidebarOpen ? (
        <div
          aria-hidden="true"
          onClick={() => setSidebarOpen(false)}
          className="fixed inset-0 z-40 lg:hidden"
          style={{ backgroundColor: "var(--as-dialog-backdrop)" }}
        />
      ) : null}

      {/* Sidebar */}
      <aside
        id="demo-sidebar"
        aria-label="Portal navigation"
        className={`portal-sidebar fixed inset-y-0 left-0 z-50 flex flex-col transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {sidebarOpen ? (
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation menu"
            className="portal-icon-button absolute left-[286px] top-3 lg:hidden"
            style={{ backgroundColor: "var(--as-charcoal)" }}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        ) : null}

        <div
          className="flex h-[88px] shrink-0 items-center border-b px-5"
          style={{ borderColor: "rgba(213, 219, 192, 0.12)" }}
        >
          <Link to="/" aria-label="AgentShield home" className="transition-opacity hover:opacity-90">
            <Brand size="sidebar" surface="dark" />
          </Link>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
          {/* Workspace badge */}
          <div
            className="flex items-center gap-3 rounded-xl border px-3 py-2.5"
            style={{
              borderColor: "rgba(213, 219, 192, 0.16)",
              backgroundColor: "rgba(213, 219, 192, 0.06)",
            }}
          >
            <span
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
              style={{
                backgroundColor: "var(--as-pale-sage)",
                color: "var(--as-charcoal)",
              }}
            >
              <Command className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold" style={{ color: "var(--as-on-charcoal-ink)" }}>
                Local demo
              </p>
              <p className="truncate text-xs" style={{ color: "var(--as-on-charcoal-muted)" }}>
                Fictional data only
              </p>
            </div>
          </div>

          {renderNavGroup("Monitor", MONITOR_NAV)}
          {renderNavGroup("Explore", EXPLORE_NAV)}

          <div>
            <button
              type="button"
              onClick={openReplayTour}
              className="flex w-full items-center gap-2.5 rounded-xl border px-3 py-2 text-sm font-medium transition-colors"
              style={{
                borderColor: "rgba(213, 219, 192, 0.2)",
                backgroundColor: "rgba(213, 219, 192, 0.06)",
                color: "var(--as-pale-sage)",
              }}
            >
              <Compass className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="truncate">Replay tour</span>
            </button>
          </div>
        </div>

        {/* Bottom Profile Disclosure */}
        <div
          className="shrink-0 border-t p-3"
          style={{ borderColor: "rgba(213, 219, 192, 0.12)" }}
        >
          <button
            type="button"
            onClick={() => setProfileOpen((prev) => !prev)}
            aria-expanded={profileOpen}
            className="flex w-full items-center justify-between gap-2 rounded-xl px-3 py-2 text-left transition-colors"
            style={{ color: "var(--as-pale-sage)" }}
          >
            <div className="flex min-w-0 items-center gap-2.5">
              <span
                className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold"
                style={{
                  backgroundColor: "var(--as-pale-sage)",
                  color: "var(--as-charcoal)",
                }}
              >
                DR
              </span>
              <div className="min-w-0">
                <p className="truncate text-xs font-semibold" style={{ color: "var(--as-on-charcoal-ink)" }}>
                  Demo reviewer
                </p>
                <p className="truncate text-xs" style={{ color: "var(--as-on-charcoal-muted)" }}>
                  Local session
                </p>
              </div>
            </div>
            <ChevronDown
              className={`h-4 w-4 shrink-0 transition-transform ${profileOpen ? "rotate-180" : ""}`}
              aria-hidden="true"
            />
          </button>

          {profileOpen ? (
            <p
              className="mt-2 rounded-xl border px-3 py-2 text-xs leading-relaxed"
              style={{
                borderColor: "rgba(213, 219, 192, 0.16)",
                color: "var(--as-on-charcoal-muted)",
              }}
            >
              Demo environment using fictional data only. No external accounts are connected, and recorded activity remains local to this demo.
            </p>
          ) : null}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="portal-topbar sticky top-0 z-30 flex items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation menu"
              aria-controls="demo-sidebar"
              aria-expanded={sidebarOpen}
              className="portal-icon-button lg:hidden"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <p className="truncate text-sm" style={{ color: "var(--as-on-charcoal-muted)" }}>
              Local demo <span className="mx-1.5 opacity-60">/</span>{" "}
              <span className="font-semibold" style={{ color: "var(--as-on-charcoal-ink)" }}>
                {currentLabel}
              </span>
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={openReplayTour}
              aria-label="Replay tour"
              title="Replay tour"
              className="inline-flex h-9 items-center justify-center gap-1.5 rounded-full border px-2.5 text-xs font-semibold transition-colors sm:px-3"
              style={{
                borderColor: "rgba(213, 219, 192, 0.24)",
                color: "var(--as-pale-sage)",
                backgroundColor: "transparent",
              }}
            >
              <Compass className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="hidden md:inline">Replay tour</span>
            </button>
            <div data-tour="theme-toggle">
              <ThemeToggle tone="dark" />
            </div>
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              aria-label="Search portal (Ctrl/Cmd+K)"
              className="portal-icon-button"
            >
              <Search className="h-4 w-4" aria-hidden="true" />
            </button>
            <Link
              to="/demo/docs#checkpoint"
              aria-label="Checkpoint documentation"
              className="portal-icon-button"
            >
              <HelpCircle className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1450px] flex-1 px-4 py-6 sm:px-6 md:px-8 md:py-8">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
          >
            <Routes>
              <Route index element={<Overview />} />
              <Route path="analysis" element={<SecurityAnalysis />} />
              <Route path="arena" element={<Arena />} />
              <Route path="audit-logs" element={<AuditLogs />} />
              <Route path="benchmarks" element={<Benchmarks />} />
              <Route path="inspector" element={<DocumentInspector />} />
              <Route path="permission-checker" element={<PermissionChecker />} />
              <Route path="tools" element={<ToolRegistry />} />
              <Route path="docs" element={<Documentation />} />
              <Route path="*" element={<Overview />} />
            </Routes>
          </motion.div>
        </main>
      </div>

      {searchOpen ? <GlobalSearchDialog onClose={() => setSearchOpen(false)} /> : null}
      <DemoTour
        open={tourOpen}
        stepIndex={tourStep}
        onStepChange={setTourStep}
        onClose={closeTour}
      />
    </div>
  );
}

export function PortalLayout() {
  return (
    <PortalDataProvider>
      <PortalShell />
    </PortalDataProvider>
  );
}
