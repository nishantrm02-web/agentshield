export interface BrandProps {
  size?: "navigation" | "footer" | "sidebar";
  surface?: "auto" | "dark" | "hero";
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<BrandProps["size"]>, string> = {
  navigation: "h-10 w-auto sm:h-12 md:h-[52px]",
  footer: "h-9 w-auto sm:h-10",
  sidebar: "h-10 w-auto sm:h-11",
};

/**
 * Renders the transparent AgentShield PNG logo assets derived directly from
 * the supplied mark, with zero static background box.
 * - "hero" floats cleanly over the moving galaxy video with a subtle legibility shadow.
 * - "dark" renders crisp white wordmark + original shield on solid dark surfaces.
 * - "auto" swaps to dark charcoal wordmark on light-mode cream surfaces and white in dark mode.
 */
export function Brand({ size = "navigation", surface, className = "" }: BrandProps) {
  const resolvedSurface = surface ?? (size === "footer" ? "auto" : "dark");

  if (resolvedSurface === "auto") {
    return (
      <span className={`brand-mark brand-mark-auto inline-flex shrink-0 items-center leading-none ${className}`.trim()}>
        <img
          src="/media/agentshield-logo-darktext.png"
          alt="AgentShield"
          width={1529}
          height={340}
          className={`brand-logo-light block object-contain ${SIZE_CLASSES[size]}`}
          decoding="async"
        />
        <img
          src="/media/agentshield-logo.png"
          alt=""
          aria-hidden="true"
          width={1529}
          height={340}
          className={`brand-logo-dark block object-contain ${SIZE_CLASSES[size]}`}
          decoding="async"
        />
      </span>
    );
  }

  return (
    <span
      className={`brand-mark inline-flex shrink-0 items-center leading-none ${
        resolvedSurface === "hero" ? "brand-mark-hero" : ""
      } ${className}`.trim()}
    >
      <img
        src="/media/agentshield-logo.png"
        alt="AgentShield"
        width={1529}
        height={340}
        className={`brand-mark-img block object-contain ${SIZE_CLASSES[size]}`}
        decoding="async"
      />
    </span>
  );
}
