import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";

const tones = {
  neutral: "bg-surface-3 text-fg-muted",
  outline: "border border-border-strong text-fg-muted",
  accent: "bg-accent-soft text-accent-text",
  critical: "bg-critical/14 text-critical-text",
  high: "bg-high/16 text-high-text",
  medium: "bg-medium/20 text-medium-text",
  low: "bg-low/14 text-low-text",
  danger: "bg-danger/12 text-danger-text",
  warn: "bg-warn/20 text-warn-text",
} as const;

export type BadgeTone = keyof typeof tones;

export function Badge({ tone = "neutral", className, ...props }: ComponentProps<"span"> & { tone?: BadgeTone }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded px-1.5 text-xs font-medium whitespace-nowrap [&_svg]:size-3",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}

/** A small coloured dot with a text label; colour is never the only signal. */
export function StatusDot({ tone, className }: { tone: "ok" | "off" | "warn" | "danger"; className?: string }) {
  const color = { ok: "bg-accent", off: "bg-fg-subtle/50", warn: "bg-warn", danger: "bg-danger" }[tone];
  return <span aria-hidden className={cn("inline-block size-2 shrink-0 rounded-full", color, className)} />;
}
