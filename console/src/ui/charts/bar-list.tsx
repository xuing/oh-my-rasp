import type { ReactNode } from "react";
import { useI18n } from "@/i18n";

export type BarListRow = { key: string; label: ReactNode; value: number };

/**
 * Ranked horizontal bars in one hue: the label names each row, the figure at the end gives its value, so colour
 * carries nothing on its own. Bars share one baseline and scale to the largest row.
 */
export function BarList({ rows, label, empty }: { rows: readonly BarListRow[]; label: string; empty: ReactNode }) {
  const { fmt } = useI18n();
  const max = Math.max(0, ...rows.map((row) => row.value));
  if (rows.length === 0 || max === 0) return <p className="py-6 text-center text-sm text-fg-subtle">{empty}</p>;
  return (
    <ul aria-label={label} className="grid gap-2.5">
      {rows.map((row) => (
        <li key={row.key} className="grid grid-cols-[minmax(6rem,40%)_1fr_auto] items-center gap-3 text-sm">
          <span className="min-w-0 truncate">{row.label}</span>
          <span className="h-2.5">
            {row.value > 0 ? (
              <span className="block h-full rounded-r-[4px] bg-chart-emphasis" style={{ width: `${Math.max(1, (row.value / max) * 100)}%` }} />
            ) : null}
          </span>
          <span className="min-w-10 text-right text-fg-muted tnum">{fmt.number(row.value)}</span>
        </li>
      ))}
    </ul>
  );
}
