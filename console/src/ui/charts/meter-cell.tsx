import type { ReactNode } from "react";

/**
 * A table cell that is also a ranked bar: the figure is printed, and a thin one-hue bar behind it scales to the
 * column's largest value, so the eye finds the costly rows without colour carrying any value.
 */
export function MeterCell({ value, max, children }: { value: number; max: number; children: ReactNode }) {
  const share = max > 0 ? Math.max(0, Math.min(1, value / max)) : 0;
  return (
    <span className="grid grid-cols-[1fr_auto] items-center gap-3">
      <span className="h-1.5 min-w-8 rounded-full bg-surface-3">
        {share > 0 ? <span className="block h-full rounded-full bg-chart-emphasis" style={{ width: `${Math.max(2, share * 100)}%` }} /> : null}
      </span>
      <span className="min-w-14 text-right tnum">{children}</span>
    </span>
  );
}
