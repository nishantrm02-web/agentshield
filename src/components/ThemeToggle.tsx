import { Moon, Sun } from "lucide-react";
import { useTheme } from "../theme.tsx";

interface ThemeToggleProps {
  tone?: "dark" | "surface";
  className?: string;
}

export function ThemeToggle({ tone = "surface", className = "" }: ThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";

  return (
    <button
      type="button"
      onClick={toggleTheme}
      data-tone={tone}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      aria-pressed={isDark}
      className={`theme-toggle ${className}`.trim()}
    >
      {isDark ? (
        <Sun className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      ) : (
        <Moon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      )}
      <span>{isDark ? "Light" : "Dark"}</span>
    </button>
  );
}
