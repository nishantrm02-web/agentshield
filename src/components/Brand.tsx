import { ShieldCheck } from "lucide-react";

export interface BrandProps {
  size?: "navigation" | "footer" | "sidebar";
  className?: string;
}

const SIZE_STYLES: Record<NonNullable<BrandProps["size"]>, string> = {
  navigation: "w-[148px] sm:w-[176px] text-[1.05rem] sm:text-[1.18rem]",
  footer: "w-[136px] text-[0.98rem] opacity-75",
  sidebar: "w-[190px] text-[1.22rem]",
};

/**
 * Fallback typographic wordmark used while src/components/agentshield-logo-serif.svg
 * is not yet supplied by the repository owner.
 */
export function Brand({ size = "navigation", className = "" }: BrandProps) {
  const isFooter = size === "footer";

  return (
    <span
      className={`inline-flex items-center gap-2 font-serif leading-none tracking-[-0.04em] ${SIZE_STYLES[size]} ${className}`.trim()}
      style={{
        color: isFooter ? "var(--pub-ink)" : "var(--as-pale-sage)",
      }}
    >
      <ShieldCheck
        className={isFooter ? "h-4 w-4 shrink-0" : "h-5 w-5 shrink-0"}
        style={{ color: isFooter ? "var(--pub-ink)" : "var(--as-sage)" }}
        aria-hidden="true"
      />
      <span>AgentShield</span>
    </span>
  );
}
