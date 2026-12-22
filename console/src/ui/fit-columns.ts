/**
 * How much a column matters. When a table runs out of room it gives up the 3s first, then the 2s, then the 1s, and a
 * card on a narrow table shows the 1s only.
 */
export type ColumnRank = 1 | 2 | 3;

export type Fit = { id: string; width: number; rank: ColumnRank };

/** The least the column that names the row keeps, in rem, unless it asks for more: enough to tell two hosts or two findings apart. */
export const primaryWidth = 14;

/** Below this, in rem, rows are cards: a table would hold the name and hardly anything else. */
export const cardsBelow = 34;

/**
 * The columns a table `available` rem wide has room for beside its primary column. The least important go first, and
 * among equals the last one, so what stays keeps its order and never squeezes the name of the row.
 */
export function fitColumns(columns: readonly Fit[], available: number, primary = primaryWidth): ReadonlySet<string> {
  const kept = [...columns];
  let used = primary + kept.reduce((sum, column) => sum + column.width, 0);
  while (used > available && kept.length > 0) {
    const lowest = Math.max(...kept.map((column) => column.rank));
    const [dropped] = kept.splice(
      kept.findLastIndex((column) => column.rank === lowest),
      1,
    );
    used -= dropped?.width ?? 0;
  }
  return new Set(kept.map((column) => column.id));
}
