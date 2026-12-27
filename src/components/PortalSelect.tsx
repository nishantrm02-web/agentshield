import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { motion } from "motion/react";
import { createPortal } from "react-dom";
import { EASE_OUT } from "./MotionPrimitives.tsx";
import { Check, ChevronDown } from "lucide-react";

export interface PortalSelectOption {
  value: string;
  label: string;
}

export interface PortalSelectProps {
  label: string;
  value: string;
  options: PortalSelectOption[];
  onChange: (value: string) => void;
  className?: string;
}

interface MenuPosition {
  top?: number;
  bottom?: number;
  right: number;
  minWidth: number;
  flipped: boolean;
}

const VIEWPORT_MARGIN = 8;
const MENU_OFFSET = 6;
const ESTIMATED_MAX_HEIGHT = 288;

export function PortalSelect({
  label,
  value,
  options,
  onChange,
  className = "",
}: PortalSelectProps) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(() =>
    Math.max(
      0,
      options.findIndex((option) => option.value === value),
    ),
  );
  const [menuPosition, setMenuPosition] = useState<MenuPosition | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const listboxId = useId();

  const selectedOption = options.find((option) => option.value === value) ?? options[0];

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) {
      return;
    }
    const rect = trigger.getBoundingClientRect();
    const measuredHeight = menuRef.current?.offsetHeight ?? Math.min(ESTIMATED_MAX_HEIGHT, options.length * 40 + 12);
    const spaceBelow = window.innerHeight - rect.bottom - VIEWPORT_MARGIN;
    const spaceAbove = rect.top - VIEWPORT_MARGIN;
    const shouldFlip = spaceBelow < measuredHeight && spaceAbove > spaceBelow;
    const right = Math.max(VIEWPORT_MARGIN, window.innerWidth - rect.right);

    if (shouldFlip) {
      setMenuPosition({
        bottom: window.innerHeight - rect.top + MENU_OFFSET,
        right,
        minWidth: rect.width,
        flipped: true,
      });
    } else {
      setMenuPosition({
        top: rect.bottom + MENU_OFFSET,
        right,
        minWidth: rect.width,
        flipped: false,
      });
    }
  }, [options.length]);

  useLayoutEffect(() => {
    if (!open) {
      return;
    }
    updatePosition();
    const frame = window.requestAnimationFrame(updatePosition);
    return () => window.cancelAnimationFrame(frame);
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        menuRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };
    const handleReposition = () => updatePosition();

    document.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("resize", handleReposition);
    window.addEventListener("scroll", handleReposition, true);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("resize", handleReposition);
      window.removeEventListener("scroll", handleReposition, true);
    };
  }, [open, updatePosition]);

  const openMenu = (startIndex?: number) => {
    const selectedIdx = Math.max(
      0,
      options.findIndex((option) => option.value === value),
    );
    setActiveIndex(startIndex ?? selectedIdx);
    setOpen(true);
  };

  const commitSelection = (index: number) => {
    const option = options[index];
    if (option) {
      onChange(option.value);
    }
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (event: React.KeyboardEvent) => {
    if (!open) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        openMenu(
          Math.min(
            options.length - 1,
            Math.max(0, options.findIndex((o) => o.value === value)),
          ),
        );
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        openMenu(
          Math.max(0, options.findIndex((o) => o.value === value)),
        );
      } else if (event.key === "Home") {
        event.preventDefault();
        openMenu(0);
      } else if (event.key === "End") {
        event.preventDefault();
        openMenu(Math.max(0, options.length - 1));
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openMenu();
      }
      return;
    }

    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((prev) => (prev + 1) % options.length);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((prev) => (prev - 1 + options.length) % options.length);
    } else if (event.key === "Home") {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setActiveIndex(Math.max(0, options.length - 1));
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      commitSelection(activeIndex);
    } else if (event.key === "Tab") {
      setOpen(false);
    }
  };

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={handleKeyDown}
        className={`portal-input inline-flex items-center justify-between gap-2 text-left ${className}`.trim()}
      >
        <span className="truncate">{selectedOption?.label ?? value}</span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
          style={{ color: "var(--as-olive)" }}
          aria-hidden="true"
        />
      </button>

      {open &&
        menuPosition &&
        createPortal(
          <motion.div
            ref={menuRef}
            id={listboxId}
            role="listbox"
            aria-label={label}
            data-flipped={menuPosition.flipped ? "true" : "false"}
            onKeyDown={handleKeyDown}
            initial={{ opacity: 0, y: menuPosition.flipped ? 6 : -6, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ duration: 0.16, ease: EASE_OUT }}
            className="portal-select-menu"
            style={{
              top: menuPosition.top,
              bottom: menuPosition.bottom,
              right: menuPosition.right,
              minWidth: menuPosition.minWidth,
            }}
          >
            {options.map((option, index) => {
              const selected = option.value === value;
              const active = index === activeIndex;
              return (
                <button
                  key={option.value}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => commitSelection(index)}
                  className="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-sm transition-colors"
                  style={{
                    backgroundColor: active ? "var(--as-stone)" : "transparent",
                    color: selected ? "var(--as-ink)" : "var(--as-ink)",
                    fontWeight: selected ? 600 : 400,
                  }}
                >
                  <span>{option.label}</span>
                  {selected && (
                    <Check
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--as-olive)" }}
                      aria-hidden="true"
                    />
                  )}
                </button>
              );
            })}
          </motion.div>,
          document.body,
        )}
    </>
  );
}
