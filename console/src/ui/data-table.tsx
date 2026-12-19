import { Link, type LinkOptions } from "@tanstack/react-router";
import { type MouseEvent, type ReactNode, useState } from "react";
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
  /** The cell that names the row and becomes its link or button; the first column unless one is marked. */
  primary?: boolean;
};

type Selection = { selected: ReadonlySet<string>; onChange: (next: Set<string>) => void };

/**
 * Row selection for a DataTable. It holds only rows on screen, so a filter, page or scope change drops what it hides
 * and a bulk action reaches only what the operator sees, and at most `max` of them, what one request accepts.
 * Pass no rows while the table shows the previous query's rows as placeholders.
 */
export function useSelection<T>(rows: readonly T[] | undefined, getRowId: (row: T) => string, max: number) {
  const [chosen, setChosen] = useState<ReadonlySet<string>>(() => new Set());
  const [overflowed, setOverflowed] = useState(false);
  const selected: ReadonlySet<string> = new Set((rows ?? []).map(getRowId).filter((id) => chosen.has(id)));
  const onChange = (next: Set<string>) => {
    setOverflowed(next.size > max);
    setChosen(new Set([...next].slice(0, max)));
  };
  const clear = () => onChange(new Set());
  return { selection: { selected, onChange }, ids: [...selected], clear, overflowed };
}

/**
 * How a row opens: a URL (a page, or a sheet kept in the search params) or, for state the URL does not hold, a
 * callback. Either way the primary cell becomes a real link or button, so keyboard and screen-reader users can open
 * every row a mouse can; clicking anywhere else on the row does the same.
 */
type RowOpen<T> =
  { rowLink: (row: T) => LinkOptions; onRowClick?: never } | { onRowClick: (row: T) => void; rowLink?: never } | { rowLink?: never; onRowClick?: never };

/** Selectable rows each say which row their checkbox selects. */
type RowSelect<T> = { selection: Selection | undefined; rowName: (row: T) => string } | { selection?: never; rowName?: never };

type DataTableProps<T> = RowOpen<T> &
  RowSelect<T> & {
    columns: Column<T>[];
    rows: readonly T[] | undefined;
    getRowId: (row: T) => string;
    isRowActive?: (row: T) => boolean;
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
  rowLink,
  onRowClick,
  isRowActive,
  selection,
  rowName,
  loading = false,
  empty,
  label,
  className,
}: DataTableProps<T>) {
  const { t } = useI18n();
  const primaryId = (columns.find((column) => column.primary) ?? columns[0])?.id;
  const opens = rowLink !== undefined || onRowClick !== undefined;
  // A click anywhere on the row goes through its opener, so focus sits on a control the sheet can give it back to.
  const openFrom = (tr: HTMLElement) => {
    const opener = tr.querySelector<HTMLElement>("[data-row-opener]");
    opener?.focus();
    opener?.click();
  };
  const opener = "block w-full min-w-0 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/40";
  const renderCell = (column: Column<T>, row: T) => {
    if (column.id !== primaryId) return column.cell(row);
    if (rowLink)
      return (
        <Link {...rowLink(row)} className={opener} data-row-opener>
          {column.cell(row)}
        </Link>
      );
    if (onRowClick)
      return (
        <button type="button" onClick={() => onRowClick(row)} className={opener} data-row-opener>
          {column.cell(row)}
        </button>
      );
    return column.cell(row);
  };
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
                    onClick={opens ? (event) => !interactiveTarget(event) && openFrom(event.currentTarget) : undefined}
                    className={cn(
                      "border-b border-border transition-colors last:border-0",
                      opens && "cursor-pointer hover:bg-surface-2",
                      "data-[selected]:bg-accent-soft/60 data-[active]:bg-surface-2",
                    )}
                  >
                    {selection ? (
                      <td className="py-2 pl-4">
                        <Checkbox checked={selected} onCheckedChange={() => toggle(id)} aria-label={t.common.selectRow(rowName(row))} />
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
                        {renderCell(column, row)}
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
