import type { ReactNode } from "react";
import { useI18n } from "@/i18n";
import { Button } from "./button";

/**
 * What narrows a list, in one order on every page: search, the status everyone switches first, the other filters, the
 * time range, and a way back to everything. What acts on the selected rows sits at the far end; what acts on the whole
 * list (create, export) belongs in the page header.
 */
export function FilterBar({
  search,
  status,
  children,
  range,
  onClear,
  selection,
}: {
  search?: ReactNode;
  status?: ReactNode;
  children?: ReactNode;
  range?: ReactNode;
  /** Given only while something is filtered. */
  onClear?: (() => void) | undefined;
  selection?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-2">
      {search}
      {status}
      {children}
      {range}
      {onClear ? (
        <Button variant="ghost" onClick={onClear}>
          {t.common.clearFilters}
        </Button>
      ) : null}
      {selection ? <div className="ml-auto flex flex-wrap items-center gap-2">{selection}</div> : null}
    </div>
  );
}
