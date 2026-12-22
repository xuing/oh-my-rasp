import { type KeyboardEvent, type PointerEvent, useId, useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { useElementWidth } from "@/lib/use-element-width";
import { labelIndices, niceTicks } from "./scale";

export type ColumnSeries<T> = { key: string; label: string; value: (row: T) => number; fill: string; swatch: string };

const height = 200;
const pad = { top: 8, right: 4, bottom: 24, left: 44 };
const gap = 2;
const radius = 4;

/** A rectangle whose top corners are rounded and whose bottom sits square on the baseline. */
function topRounded(x: number, y: number, width: number, h: number) {
  const r = Math.min(radius, width / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + h}Z`;
}

/**
 * Stacked columns over time. The first series sits on the baseline (the one the story is about), the rest stack
 * above it with a 2px surface gap. The plot is one slider over the periods: arrow keys move between them and
 * assistive technology reads each period's values, so a week of hourly columns is one tab stop.
 */
export function ColumnChart<T>({
  rows,
  series,
  xLabel,
  xTitle,
  label,
  onOpen,
}: {
  rows: readonly T[];
  series: readonly ColumnSeries<T>[];
  xLabel: (row: T) => string;
  xTitle: (row: T) => string;
  label: string;
  /** Opens what a period counts, by click or Enter. */
  onOpen: (row: T) => void;
}) {
  const { t, fmt } = useI18n();
  const hintId = useId();
  const [ref, width] = useElementWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const totals = rows.map((row) => series.reduce((sum, each) => sum + each.value(row), 0));
  const ticks = niceTicks(Math.max(0, ...totals));
  const top = ticks.at(-1) ?? 1;
  const plotWidth = Math.max(0, width - pad.left - pad.right);
  const plotHeight = height - pad.top - pad.bottom;
  const band = rows.length > 0 ? plotWidth / rows.length : 0;
  const barWidth = Math.max(1, Math.min(24, band * 0.7));
  const y = (value: number) => pad.top + plotHeight - (value / top) * plotHeight;
  const tickLabel = (value: number) => (top >= 10_000 ? fmt.compact(value) : fmt.number(value));
  const xLabels = new Set(labelIndices(rows.length, Math.max(2, Math.floor(plotWidth / 72))));

  const pick = (event: PointerEvent<SVGSVGElement>) => {
    const x = event.clientX - event.currentTarget.getBoundingClientRect().left - pad.left;
    const index = Math.floor(x / band);
    setActive(index >= 0 && index < rows.length ? index : null);
  };
  const open = () => {
    const row = active === null ? undefined : rows[active];
    if (row !== undefined && (totals[active ?? 0] ?? 0) > 0) onOpen(row);
  };
  const step = (event: KeyboardEvent) => {
    if (event.key === "Enter") open();
    const last = rows.length - 1;
    const next = { ArrowLeft: (active ?? last + 1) - 1, ArrowRight: (active ?? -1) + 1, Home: 0, End: last }[event.key];
    if (next === undefined || last < 0) return;
    event.preventDefault();
    setActive(Math.min(last, Math.max(0, next)));
  };

  const current = active === null ? undefined : rows[active];
  const readout = current
    ? [
        xTitle(current),
        ...series.map((each) => `${each.label} ${fmt.number(each.value(current))}`),
        `${t.charts.total} ${fmt.number(totals[active ?? 0] ?? 0)}`,
      ].join(", ")
    : "";

  return (
    <div ref={ref} className="relative">
      <div
        role="slider"
        tabIndex={0}
        aria-label={label}
        aria-describedby={hintId}
        aria-valuemin={0}
        aria-valuemax={Math.max(0, rows.length - 1)}
        aria-valuenow={active ?? rows.length - 1}
        aria-valuetext={readout || label}
        onKeyDown={step}
        onBlur={() => setActive(null)}
        className="rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
      >
        <svg
          width={width}
          height={height}
          onPointerMove={pick}
          onPointerLeave={() => setActive(null)}
          onClick={open}
          aria-hidden
          className={cn("block touch-pan-y", active !== null && (totals[active] ?? 0) > 0 && "cursor-pointer")}
        >
          {ticks.map((tick) => (
            <g key={tick}>
              <line x1={pad.left} x2={width - pad.right} y1={y(tick)} y2={y(tick)} className="stroke-border" strokeWidth={1} shapeRendering="crispEdges" />
              <text x={pad.left - 8} y={y(tick)} dy="0.32em" textAnchor="end" className="fill-fg-subtle text-[11px] tnum">
                {tickLabel(tick)}
              </text>
            </g>
          ))}
          {active !== null ? <rect x={pad.left + active * band} y={pad.top} width={band} height={plotHeight} className="fill-surface-2" /> : null}
          {rows.map((row, index) => {
            const x = pad.left + index * band + (band - barWidth) / 2;
            const values = series.map((each) => each.value(row));
            const topmost = values.findLastIndex((value) => value > 0);
            let base = 0;
            return (
              <g key={index}>
                {series.map((each, position) => {
                  const value = values[position] ?? 0;
                  if (value <= 0) return null;
                  const y0 = y(base) - (base > 0 ? gap : 0);
                  base += value;
                  const y1 = y(base);
                  const h = Math.max(0, y0 - y1);
                  return position === topmost ? (
                    <path key={each.key} d={topRounded(x, y1, barWidth, h)} className={each.fill} />
                  ) : (
                    <rect key={each.key} x={x} y={y1} width={barWidth} height={h} className={each.fill} />
                  );
                })}
                {xLabels.has(index) ? (
                  // On a narrow chart the last label is wider than its column: it ends with the plot instead of being cut off.
                  <text
                    x={band < 40 && index === rows.length - 1 ? width - pad.right : pad.left + index * band + band / 2}
                    y={height - 6}
                    textAnchor={band < 40 && index === rows.length - 1 ? "end" : "middle"}
                    className="fill-fg-subtle text-[11px]"
                  >
                    {xLabel(row)}
                  </text>
                ) : null}
              </g>
            );
          })}
          <line x1={pad.left} x2={width - pad.right} y1={y(0)} y2={y(0)} className="stroke-border-strong" strokeWidth={1} shapeRendering="crispEdges" />
        </svg>
      </div>
      {current && active !== null ? (
        <div
          className="pointer-events-none absolute top-0 z-10 grid min-w-40 gap-1 rounded-lg border bg-surface px-3 py-2 text-xs shadow-pop"
          style={{ left: Math.min(Math.max(0, pad.left + active * band + band / 2 - 80), Math.max(0, width - 168)) }}
        >
          <p className="text-fg-muted">{xTitle(current)}</p>
          {series.map((each) => (
            <p key={each.key} className="flex items-center gap-2">
              <span aria-hidden className={cn("h-0.5 w-3 rounded-full", each.swatch)} />
              <span className="font-semibold text-fg tnum">{fmt.number(each.value(current))}</span>
              <span className="text-fg-muted">{each.label}</span>
            </p>
          ))}
        </div>
      ) : null}
      <p id={hintId} className="sr-only">
        {t.charts.keyboardHint}
      </p>
      <div className="mt-2 flex flex-wrap gap-4 text-xs text-fg-muted">
        {series.map((each) => (
          <span key={each.key} className="flex items-center gap-1.5">
            <span aria-hidden className={cn("size-2.5 rounded-[3px]", each.swatch)} />
            {each.label}
          </span>
        ))}
      </div>
    </div>
  );
}

/** The same numbers as the chart, for reading exact values and for assistive technology. */
export function ColumnTable<T>({
  rows,
  series,
  xTitle,
  label,
}: {
  rows: readonly T[];
  series: readonly ColumnSeries<T>[];
  xTitle: (row: T) => string;
  label: string;
}) {
  const { t, fmt } = useI18n();
  return (
    <div className="max-h-72 overflow-auto rounded-md border">
      <table className="w-full text-sm">
        <caption className="sr-only">{label}</caption>
        <thead className="sticky top-0 bg-surface-2 text-left text-xs text-fg-muted">
          <tr>
            <th className="px-3 py-2 font-medium">{t.charts.time}</th>
            {series.map((each) => (
              <th key={each.key} className="px-3 py-2 text-right font-medium">
                {each.label}
              </th>
            ))}
            <th className="px-3 py-2 text-right font-medium">{t.charts.total}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index} className="border-t">
              <td className="px-3 py-1.5 text-fg-muted">{xTitle(row)}</td>
              {series.map((each) => (
                <td key={each.key} className="px-3 py-1.5 text-right tnum">
                  {fmt.number(each.value(row))}
                </td>
              ))}
              <td className="px-3 py-1.5 text-right font-medium tnum">{fmt.number(series.reduce((sum, each) => sum + each.value(row), 0))}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
