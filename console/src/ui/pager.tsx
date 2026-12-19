import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useEffectEvent } from "react";
import { useI18n } from "@/i18n";
import { Button } from "./button";

/**
 * Pages of a counted list; `total` is undefined until the first count arrives. Hidden when everything fits on one
 * page. An offset past the end (rows deleted, a smaller environment chosen) moves to the last page, or to the start
 * when nothing is left, instead of showing an empty one.
 */
export function Pager({
  offset,
  limit,
  total,
  onOffsetChange,
}: {
  offset: number;
  limit: number;
  total: number | undefined;
  onOffsetChange: (offset: number) => void;
}) {
  const { t, fmt } = useI18n();
  const clamp = useEffectEvent((known: number) => onOffsetChange(known === 0 ? 0 : Math.floor((known - 1) / limit) * limit));
  useEffect(() => {
    if (total !== undefined && offset > 0 && offset >= total) clamp(total);
  }, [offset, total]);
  if (total === undefined || (total <= limit && offset === 0)) return null;
  const first = Math.min(offset + 1, total);
  const last = Math.min(offset + limit, total);
  return (
    <nav
      aria-label={t.common.pageRange(fmt.number(first), fmt.number(last), fmt.number(total))}
      className="flex items-center justify-end gap-2 text-sm text-fg-muted"
    >
      <span className="tnum">{t.common.pageRange(fmt.number(first), fmt.number(last), fmt.number(total))}</span>
      <Button
        size="icon-sm"
        variant="ghost"
        aria-label={t.common.previousPage}
        disabled={offset === 0}
        onClick={() => onOffsetChange(Math.max(0, offset - limit))}
      >
        <ChevronLeft />
      </Button>
      <Button size="icon-sm" variant="ghost" aria-label={t.common.nextPage} disabled={last >= total} onClick={() => onOffsetChange(offset + limit)}>
        <ChevronRight />
      </Button>
    </nav>
  );
}
