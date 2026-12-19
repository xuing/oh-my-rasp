import { useState } from "react";
import { z } from "zod";
import type { Catalog } from "@/i18n/catalog";

const lengths = { "1h": 3_600_000, "24h": 86_400_000, "7d": 604_800_000, "30d": 2_592_000_000, all: undefined } as const;

export type TimeRange = keyof typeof lengths;
export const timeRanges = Object.keys(lengths) as TimeRange[];
export const timeRangeSchema = z.enum(timeRanges as [TimeRange, ...TimeRange[]]);

export const timeRangeLabel = (t: Catalog, range: TimeRange) =>
  ({ "1h": t.time.last1h, "24h": t.time.last24h, "7d": t.time.last7d, "30d": t.time.last30d, all: t.time.all })[range];

/**
 * The start of a relative window, fixed when the range is chosen. A start that moved with the clock would change
 * the query on every render and shift cursor pages under the reader; `reanchor` moves it on purpose.
 */
export function useAnchoredRange(range: TimeRange): { from: string | undefined; reanchor: () => void } {
  const [anchor, setAnchor] = useState(() => ({ range, at: Date.now() }));
  if (anchor.range !== range) setAnchor({ range, at: Date.now() });
  const length = lengths[range];
  return {
    from: length === undefined ? undefined : new Date(anchor.at - length).toISOString(),
    reanchor: () => setAnchor({ range, at: Date.now() }),
  };
}
