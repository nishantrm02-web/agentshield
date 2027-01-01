import type { ReactNode } from "react";
import { motion } from "motion/react";

const EASE_OUT = [0.22, 1, 0.36, 1] as const;

export interface RevealSectionProps {
  children: ReactNode;
  className?: string;
  delay?: number;
  y?: number;
}

/**
 * Subtle viewport-triggered entrance animation respecting global MotionConfig reducedMotion="user".
 */
export function RevealSection({
  children,
  className = "",
  delay = 0,
  y = 18,
}: RevealSectionProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.12 }}
      transition={{ duration: 0.55, delay, ease: EASE_OUT }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export interface StaggerGridProps {
  children: ReactNode;
  className?: string;
  delayChildren?: number;
  stagger?: number;
}

/**
 * Coordinates staggered entrance motion for grouped cards and panels.
 */
export function StaggerGrid({
  children,
  className = "",
  delayChildren = 0.04,
  stagger = 0.07,
}: StaggerGridProps) {
  return (
    <motion.div
      initial="hidden"
      whileInView="visible"
      viewport={{ once: true, amount: 0.1 }}
      variants={{
        hidden: {},
        visible: {
          transition: {
            delayChildren,
            staggerChildren: stagger,
          },
        },
      }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export interface StaggerItemProps {
  children: ReactNode;
  className?: string;
}

export function StaggerItem({ children, className = "" }: StaggerItemProps) {
  return (
    <motion.div
      variants={{
        hidden: { opacity: 0, y: 16 },
        visible: {
          opacity: 1,
          y: 0,
          transition: { duration: 0.45, ease: EASE_OUT },
        },
      }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export { EASE_OUT };
