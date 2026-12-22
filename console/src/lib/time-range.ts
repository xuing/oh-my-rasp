import { useEffect, useState } from "react";
import { z } from "zod";
import type { Catalog } from "@/i18n/catalog";

const lengths = { "1h": 3_600_000, "24h": 86_400_000, "7d": 604_800_000, "30d": 2_592_000_000, all: undefined } as const;

export type TimeRange = keyof typeof lengths;
export const timeRanges = Object.keys(lengths) as TimeRange[];
export const timeRangeSchema = z.enum(timeRanges as [TimeRange, ...TimeRange[]]);

export const timeRangeLabel = (t: Catalog, range: TimeRange) =>
  ({ "1h": t.time.last1h, "24h": t.time.last24h, "7d": t.time.last7d, "30d": t.time.last30d, all: t.time.all })[range];

/** The start of the last `range` as of `now`; undefined for all time. */
export function windowStart(range: TimeRange, now = Date.now()): string | undefined {
  const length = lengths[range];
  return length === undefined ? undefined : new Date(now - length).toISOString();
}

/**
 * The start of a relative window for a paged list, fixed when the range is chosen. A start that moved with the clock would change
 * the query on every render and shift cursor pages under the reader; `reanchor` moves it on purpose.
 */
export function useAnchoredRange(range: TimeRange): { from: string | undefined; reanchor: () => void } {
  const [anchor, setAnchor] = useState(() => (last.range === range && Date.now() - last.at < keptFor ? last : { range, at: Date.now() }));
  if (anchor.range !== range) setAnchor({ range, at: Date.now() });
  useEffect(() => {
    last = anchor;
  }, [anchor]);
  return {
    from: windowStart(range, anchor.at),
    reanchor: () => setAnchor({ range, at: Date.now() }),
  };
}

// Coming back to a list within the time its pages stay cached finds the same window, so the same pages and place.
const keptFor = 5 * 60_000;
let last: { range: TimeRange | undefined; at: number } = { range: undefined, at: 0 };

/** An instant as a `datetime-local` input shows it: the reader's wall time, to the minute. Empty for none or nonsense. */
export function toLocalInput(instant: string | undefined): string {
  const date = instant ? new Date(instant) : undefined;
  if (!date || Number.isNaN(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

/** A `datetime-local` value as an instant the API takes; undefined when the input is empty or incomplete. */
export function fromLocalInput(value: string): string | undefined {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime()) ? date.toISOString() : undefined;
}
