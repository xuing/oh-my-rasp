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
  className,
}: {
  label: string;
  value: ReactNode;
  delta?: Delta;
  detail?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("grid content-start gap-1 rounded-xl border bg-surface p-4 shadow-raise", className)}>
      <p className="text-sm text-fg-muted">{label}</p>
      <p className="text-3xl font-semibold tracking-tight text-fg">{value}</p>
      {delta ? <p className={cn("text-xs", deltaTones[delta.tone])}>{delta.text}</p> : null}
      {detail ? <p className="text-xs text-fg-subtle">{detail}</p> : null}
    </div>
  );
}
