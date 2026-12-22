import { Link, type LinkOptions } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

export type Delta = { text: string; tone: "better" | "worse" | "neutral" };

const deltaTones = { better: "text-accent-text", worse: "text-critical-text", neutral: "text-fg-subtle" };

/** One headline number: a label, the value in proportional figures, and an optional change or detail line. */
export function StatTile({
  label,
  value,
  delta,
  detail,
  link,
  className,
}: {
  label: string;
  value: ReactNode;
  delta?: Delta;
  detail?: ReactNode;
  /** Opens the list this number counts. */
  link?: LinkOptions;
  className?: string;
}) {
  return (
    <dl
      className={cn(
        "relative grid content-start gap-1 rounded-xl border bg-surface p-4 shadow-raise",
        link && "transition-colors focus-within:border-border-strong hover:border-border-strong hover:bg-surface-2",
        className,
      )}
    >
      <dt className="text-sm text-fg-muted">
        {link ? (
          <Link {...link} className="outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:after:ring-2 focus-visible:after:ring-ring/40">
            {label}
          </Link>
        ) : (
          label
        )}
      </dt>
      <dd className="text-3xl font-semibold tracking-tight text-fg">{value}</dd>
      {delta ? <dd className={cn("text-xs", deltaTones[delta.tone])}>{delta.text}</dd> : null}
      {detail ? <dd className="text-xs text-fg-subtle">{detail}</dd> : null}
    </dl>
  );
}
