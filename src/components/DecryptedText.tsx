import { useEffect, useState } from "react";
import { motion } from "motion/react";

const SCRAMBLE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$%&*!?";
const FRAME_INTERVAL_MS = 40;

export interface DecryptedTextProps {
  text: string;
  duration?: number;
  className?: string;
}

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function DecryptedText({
  text,
  duration = 1000,
  className = "",
}: DecryptedTextProps) {
  const [displayText, setDisplayText] = useState(() =>
    prefersReducedMotion() ? text : text,
  );

  useEffect(() => {
    if (prefersReducedMotion() || duration <= 0) {
      setDisplayText(text);
      return;
    }

    const startTime = performance.now();
    const intervalId = window.setInterval(() => {
      const elapsed = performance.now() - startTime;
      const progress = Math.min(1, elapsed / duration);
      const revealCount = Math.floor(progress * text.length);

      if (progress >= 1) {
        setDisplayText(text);
        window.clearInterval(intervalId);
        return;
      }

      let next = "";
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i];
        if (/\s/.test(ch) || i < revealCount) {
          next += ch;
        } else {
          const randIndex = Math.floor(Math.random() * SCRAMBLE_CHARS.length);
          next += SCRAMBLE_CHARS[randIndex];
        }
      }
      setDisplayText(next);
    }, FRAME_INTERVAL_MS);

    return () => {
      window.clearInterval(intervalId);
    };
  }, [text, duration]);

  return (
    <span className={className}>
      <span className="sr-only">{text}</span>
      <motion.span
        aria-hidden="true"
        initial={{ opacity: prefersReducedMotion() ? 1 : 0.72 }}
        animate={{ opacity: 1 }}
        transition={{ duration: prefersReducedMotion() ? 0 : 0.28 }}
        className="font-mono"
      >
        {displayText}
      </motion.span>
    </span>
  );
}
