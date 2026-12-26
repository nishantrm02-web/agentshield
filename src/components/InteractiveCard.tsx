import type { CSSProperties, ReactNode } from "react";
import { Link } from "react-router-dom";

export interface InteractiveCardProps {
  variant: "public" | "portal";
  to?: string;
  onClick?: () => void;
  expanded?: boolean;
  controls?: string;
  pressed?: boolean;
  label?: string;
  disabled?: boolean;
  className?: string;
  style?: CSSProperties;
  children: ReactNode;
}

export function InteractiveCard({
  variant,
  to,
  onClick,
  expanded,
  controls,
  pressed,
  label,
  disabled,
  className = "",
  style,
  children,
}: InteractiveCardProps) {
  const baseClass =
    variant === "public" ? "public-interactive-card" : "portal-interactive-card";
  const mergedClass = `${baseClass} ${className}`.trim();

  if (to) {
    return (
      <Link
        to={to}
        onClick={onClick}
        aria-label={label}
        aria-expanded={expanded}
        aria-controls={controls}
        className={`block ${mergedClass}`}
        style={style}
      >
        {children}
      </Link>
    );
  }

  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      aria-expanded={expanded}
      aria-controls={controls}
      aria-pressed={pressed}
      className={mergedClass}
      style={style}
    >
      {children}
    </button>
  );
}
