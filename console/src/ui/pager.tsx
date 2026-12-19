import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useEffectEvent } from "react";
import { useI18n } from "@/i18n";
import { Button } from "./button";

/**
 * Pages of a counted list. Hidden when everything fits on one page. An offset past the end (rows deleted, a smaller
 * environment chosen) moves to the last page instead of showing an empty one.
 */
export function Pager({ offset, limit, total, onOffsetChange }: { offset: number; limit: number; total: number; onOffsetChange: (offset: number) => void }) {
  const { t, fmt } = useI18n();
  const clamp = useEffectEvent(() => onOffsetChange(Math.floor((total - 1) / limit) * limit));
  useEffect(() => {
    if (total > 0 && offset >= total) clamp();
  }, [offset, total]);
  if (total <= limit && offset === 0) return null;
  const last = Math.min(offset + limit, total);
  return (
    <nav
      aria-label={t.common.pageRange(fmt.number(offset + 1), fmt.number(last), fmt.number(total))}
      className="flex items-center justify-end gap-2 text-sm text-fg-muted"
    >
      <span className="tnum">{t.common.pageRange(fmt.number(total === 0 ? 0 : offset + 1), fmt.number(last), fmt.number(total))}</span>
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
