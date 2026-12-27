export interface BrandProps {
  size?: "navigation" | "footer" | "sidebar";
  surface?: "auto" | "dark" | "plate";
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<BrandProps["size"]>, string> = {
  navigation: "h-7 w-auto sm:h-8",
  footer: "h-7 w-auto",
  sidebar: "h-8 w-auto sm:h-9",
};

/**
 * Renders the exact supplied AgentShield logo asset without modification.
 * Because the supplied file is an opaque-black-background JPEG with white text:
 * - "dark" blends out the pure black background seamlessly on solid dark UI surfaces.
 * - "plate" places it inside a subtle rounded dark badge over variable media/video.
 * - "auto" uses a dark plate in light mode and blends seamlessly in dark mode.
 */
export function Brand({ size = "navigation", surface, className = "" }: BrandProps) {
  const resolvedSurface = surface ?? (size === "footer" ? "auto" : "dark");
  const surfaceClass =
    resolvedSurface === "plate"
      ? "brand-mark-plate"
      : resolvedSurface === "auto"
        ? "brand-mark-surface"
        : "brand-mark-dark";

  return (
    <span
      className={`brand-mark inline-flex shrink-0 items-center leading-none ${surfaceClass} ${className}`.trim()}
    >
      <img
        src="/media/agentshield-logo.jpeg"
        alt="AgentShield"
        width={1600}
        height={404}
        className={`brand-mark-img block object-contain ${SIZE_CLASSES[size]}`}
        decoding="async"
      />
    </span>
  );
}
