import { Link, Route, Routes } from "react-router-dom";
import { HowItsBuilt } from "./pages/HowItsBuilt.tsx";
import { PublicHome } from "./pages/PublicHome.tsx";
import { PortalLayout } from "./portal/PortalLayout.tsx";

function DemoNotFound() {
  return (
    <main className="app-shell flex min-h-screen flex-col items-center justify-center px-6 py-16 text-center">
      <h1 className="font-serif text-3xl" style={{ color: "var(--as-ink)" }}>
        Page not found.
      </h1>
      <p className="mt-3 max-w-md text-sm" style={{ color: "var(--as-olive)" }}>
        The requested route does not exist in this workspace.
      </p>
      <Link
        to="/"
        className="mt-6 inline-flex items-center rounded-full px-5 py-2.5 text-sm font-semibold"
        style={{ backgroundColor: "var(--as-sage)", color: "var(--as-on-sage-ink)" }}
      >
        Back to AgentShield
      </Link>
    </main>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<PublicHome />} />
      <Route path="/how-its-built" element={<HowItsBuilt />} />
      <Route path="/demo/*" element={<PortalLayout />} />
      <Route path="*" element={<DemoNotFound />} />
    </Routes>
  );
}
