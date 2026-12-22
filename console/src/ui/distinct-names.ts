/**
 * Each row's name for its checkbox, unique within the table: rows that would share one (two identical messages in the
 * same minute) are told apart by their place among them, so a screen reader never offers two controls of one name.
 */
export function distinctNames<T>(rows: readonly T[], name: (row: T) => string): string[] {
  const names = rows.map(name);
  const total = new Map<string, number>();
  for (const each of names) total.set(each, (total.get(each) ?? 0) + 1);
  const seen = new Map<string, number>();
  return names.map((each) => {
    if (total.get(each) === 1) return each;
    const place = (seen.get(each) ?? 0) + 1;
    seen.set(each, place);
    return `${each} (${place})`;
  });
}
