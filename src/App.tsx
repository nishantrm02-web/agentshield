import { Link, Route, Routes } from "react-router-dom";
import { PublicHome } from "./pages/PublicHome.tsx";

function ComingSoonPage({ title, description }: { title: string; description: string }) {
  return (
    <main className="app-shell flex min-h-screen flex-col items-center justify-center px-6 py-16 text-center">
      <h1 className="font-serif text-3xl" style={{ color: "var(--as-ink)" }}>
        {title}
      </h1>
      <p className="mt-3 max-w-md text-sm" style={{ color: "var(--as-olive)" }}>
        {description}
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
      <Route
        path="/how-its-built"
        element={
          <ComingSoonPage
            title="How it's built"
            description="Architecture diagram, repeatable evaluation report, and local setup instructions will be added in Prompt 7."
          />
        }
      />
      <Route
        path="/demo/*"
        element={
          <ComingSoonPage
            title="AgentShield demo console"
            description="The demo portal shell, Overview, Arena, Analysis, Event History, Permissions, Tool Registry, and Docs will be built in Prompts 8–10."
          />
        }
      />
      <Route
        path="*"
        element={
          <ComingSoonPage
            title="Page not found."
            description="The requested route does not exist in this workspace."
          />
        }
      />
    </Routes>
  );
}
