import type { MouseEvent, ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Checkbox } from "./controls";
import { Skeleton } from "./states";

export type Column<T> = {
  id: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** Width and alignment classes shared by header and cells. */
  className?: string;
  align?: "left" | "right";
  /** Columns that matter less disappear on narrow screens instead of overflowing the page. */
  hideBelow?: "sm" | "md" | "lg" | "xl";
};

type Selection = { selected: ReadonlySet<string>; onChange: (next: Set<string>) => void };

type DataTableProps<T> = {
  columns: Column<T>[];
  rows: readonly T[] | undefined;
  getRowId: (row: T) => string;
  /** Mouse convenience; keyboard users reach the same place through a link or button in the row. */
  onRowClick?: (row: T) => void;
  isRowActive?: (row: T) => boolean;
  selection?: Selection;
  loading?: boolean;
  empty?: ReactNode;
  /** Text read by screen readers to describe the table. */
  label: string;
  className?: string;
};

const hide = { sm: "max-sm:hidden", md: "max-md:hidden", lg: "max-lg:hidden", xl: "max-xl:hidden" } as const;

function interactiveTarget(event: MouseEvent) {
  const target = event.target as HTMLElement;
  return target.closest("a,button,input,label,[role=checkbox],[role=menuitem]") !== null;
}

/**
 * The one table. Rows come from the server already filtered and paged; the
 * table only renders them, keeps long values inside their cell, and drops
 * low-priority columns on small screens so the page never scrolls sideways.
 */
export function DataTable<T>({
  columns,
  rows,
  getRowId,
  onRowClick,
  isRowActive,
  selection,
  loading = false,
  empty,
  label,
  className,
}: DataTableProps<T>) {
  const { t } = useI18n();
  const ids = rows?.map(getRowId) ?? [];
  const selectedCount = selection ? ids.filter((id) => selection.selected.has(id)).length : 0;
  const allState = selectedCount === 0 ? false : selectedCount === ids.length ? true : "indeterminate";

  const toggleAll = () => {
    if (!selection) return;
    const next = new Set(selection.selected);
    if (allState === true) ids.forEach((id) => next.delete(id));
    else ids.forEach((id) => next.add(id));
    selection.onChange(next);
  };
  const toggle = (id: string) => {
    if (!selection) return;
    const next = new Set(selection.selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    selection.onChange(next);
  };

  const cellBase = "px-3 first:pl-4 last:pr-4";
  const showEmpty = !loading && rows !== undefined && rows.length === 0;

  return (
    <div className={cn("min-w-0 overflow-x-auto", className)}>
      <table className="w-full table-fixed border-collapse text-sm" aria-label={label} aria-busy={loading || undefined}>
        <thead>
          <tr className="border-b border-border text-left text-xs font-medium text-fg-muted">
            {selection ? (
              <th scope="col" className="w-10 py-2 pl-4">
                <Checkbox checked={allState} onCheckedChange={toggleAll} aria-label={t.common.selectAll} disabled={ids.length === 0} />
              </th>
            ) : null}
            {columns.map((column) => (
              <th
                key={column.id}
                scope="col"
                className={cn(
                  cellBase,
                  "h-9 font-medium whitespace-nowrap",
                  column.align === "right" && "text-right",
                  column.hideBelow && hide[column.hideBelow],
                  column.className,
                )}
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading && rows === undefined
            ? Array.from({ length: 6 }, (_, index) => (
                <tr key={index} className="border-b border-border last:border-0">
                  {selection ? <td className="py-3 pl-4" /> : null}
                  {columns.map((column) => (
                    <td key={column.id} className={cn(cellBase, "py-3", column.hideBelow && hide[column.hideBelow], column.className)}>
                      <Skeleton className="h-4 w-3/4" />
                    </td>
                  ))}
                </tr>
              ))
            : rows?.map((row) => {
                const id = getRowId(row);
                const active = isRowActive?.(row) ?? false;
                const selected = selection?.selected.has(id) ?? false;
                return (
                  <tr
                    key={id}
                    data-active={active || undefined}
                    data-selected={selected || undefined}
                    onClick={onRowClick ? (event) => !interactiveTarget(event) && onRowClick(row) : undefined}
                    className={cn(
                      "border-b border-border transition-colors last:border-0",
                      onRowClick && "cursor-pointer hover:bg-surface-2",
                      "data-[selected]:bg-accent-soft/60 data-[active]:bg-surface-2",
                    )}
                  >
                    {selection ? (
                      <td className="py-2 pl-4">
                        <Checkbox checked={selected} onCheckedChange={() => toggle(id)} aria-label={t.common.selectRow} />
                      </td>
                    ) : null}
                    {columns.map((column) => (
                      <td
                        key={column.id}
                        className={cn(
                          cellBase,
                          "h-11 min-w-0 py-2 align-middle",
                          column.align === "right" && "text-right tnum",
                          column.hideBelow && hide[column.hideBelow],
                          column.className,
                        )}
                      >
                        {column.cell(row)}
                      </td>
                    ))}
                  </tr>
                );
              })}
        </tbody>
      </table>
      {showEmpty ? empty : null}
    </div>
  );
}
