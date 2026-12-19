/* eslint-disable jsx-a11y-x/no-redundant-roles, jsx-a11y-x/no-interactive-element-to-noninteractive-role -- the stacked
   layout restyles the table with display: block, which drops the implicit table roles in some browsers; the explicit
   roles are the elements' own, kept through the restyle. */
import { Link, type LinkOptions } from "@tanstack/react-router";
import { type MouseEvent, type ReactNode, useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Checkbox } from "./controls";
import { useLastShown } from "./overlay";
import { Skeleton } from "./states";
import { distinctNames } from "./distinct-names";

export type Column<T> = {
  id: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** Width and alignment classes shared by header and cells. */
  className?: string;
  align?: "left" | "right";
} & (
  | {
      /** The cell that names the row and becomes its link or button, so it shows at every width. */
      primary: true;
      hideBelow?: never;
    }
  | {
      primary?: false;
      /** Columns that matter less disappear on narrow screens, header and cells alike, instead of overflowing the page. */
      hideBelow?: "sm" | "md" | "lg" | "xl";
    }
);

type Selection = { selected: ReadonlySet<string>; onChange: (next: Set<string>) => void };

/**
 * Row selection for a DataTable, belonging to one query: a filter, page or scope change (a new `query`) starts it
 * empty, so nothing comes back selected when a filter is cleared. A row the query stops returning leaves it for good,
 * so it does not come back selected if a later refresh returns it, and a bulk action reaches only what the operator
 * sees selected, at most `max` rows, what one request accepts.
 */
export function useSelection<T>(rows: readonly T[] | undefined, getRowId: (row: T) => string, max: number, query: unknown) {
  const key = JSON.stringify(query) ?? "";
  const [state, setState] = useState<{ key: string; chosen: ReadonlySet<string>; overflowed: boolean }>(() => ({ key, chosen: new Set(), overflowed: false }));
  const fresh = state.key === key ? state : { key, chosen: new Set<string>(), overflowed: false };
  const present = rows === undefined ? fresh.chosen : new Set(rows.map(getRowId).filter((id) => fresh.chosen.has(id)));
  const current = present.size === fresh.chosen.size ? fresh : { ...fresh, chosen: present };
  if (current !== state) setState(current);
  const selected: ReadonlySet<string> = rows === undefined ? new Set() : current.chosen;
  const onChange = (next: Set<string>) => setState({ key, chosen: new Set([...next].slice(0, max)), overflowed: next.size > max });
  const clear = () => onChange(new Set());
  return { selection: { selected, onChange }, ids: [...selected], clear, overflowed: current.overflowed };
}

/**
 * A confirmation of an action on the selection, holding the ids it opened for. It stays open only while the selection is
 * still exactly those rows, or while its own action runs: a filter change, Back, or a refresh that drops a selected row
 * cancels it, so it never acts on rows the operator no longer sees selected. `shown` keeps the last ids while it closes.
 */
export function useSelectionConfirm(ids: readonly string[], running: boolean) {
  const [held, setHeld] = useState<readonly string[] | null>(null);
  const current = held === null || running || sameMembers(held, ids) ? held : null;
  if (current !== held) setHeld(current);
  return { ids: current, shown: useLastShown(current) ?? [], open: () => setHeld(ids), close: () => setHeld(null) };
}

const sameMembers = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((id) => b.includes(id));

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
    /** The rows are the previous query's, shown while the new one loads: visible, but nothing in them can be used. */
    stale?: boolean;
    getRowId: (row: T) => string;
    isRowActive?: (row: T) => boolean;
    loading?: boolean;
    empty?: ReactNode;
    /** Text read by screen readers to describe the table. */
    label: string;
    className?: string;
  };

const hide = { sm: "max-sm:hidden", md: "max-md:hidden", lg: "max-lg:hidden", xl: "max-xl:hidden" } as const;

/**
 * A column's one visibility rule, which its header and its cells both follow: hidden below its breakpoint, or else shown
 * at every width, stacked on a phone, where its header stays for screen readers to name each cell by.
 */
const placement = <T,>(column: Column<T>, stacked: string) => (column.hideBelow ? hide[column.hideBelow] : stacked);

function interactiveTarget(event: MouseEvent) {
  const target = event.target as HTMLElement;
  return target.closest("a,button,input,label,[role=checkbox],[role=menuitem]") !== null;
}

/**
 * The one table. Rows come from the server already filtered and paged; the table only renders them, keeps long values
 * inside their cell, and drops low-priority columns on small screens so the page never scrolls sideways. Below `sm`
 * each row stacks: its primary cell on top, every other column as a labelled line under it. The roles are explicit
 * because a table restyled with `display: block` loses its table semantics in some browsers; with them, a screen
 * reader still announces each value with its column header.
 */
export function DataTable<T>({
  columns,
  rows,
  stale = false,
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
  const names = rowName && rows ? distinctNames(rows, rowName) : [];
  const primaryId = (columns.find((column) => column.primary) ?? columns.find((column) => !column.hideBelow))?.id;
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

  // With anything selected the header clears it all, so a selection capped short of every row can still be undone.
  const toggleAll = () => selection?.onChange(allState === false ? new Set(ids) : new Set());
  const toggle = (id: string) => {
    if (!selection) return;
    const next = new Set(selection.selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    selection.onChange(next);
  };

  const cellBase = "px-3 first:pl-4 last:pr-4";
  const stackedRow = cn("max-sm:relative max-sm:flex max-sm:flex-col max-sm:gap-1 max-sm:px-4 max-sm:py-3", selection && "max-sm:pl-12");
  const stackedCell = (column: Column<T>) =>
    column.id === primaryId
      ? "max-sm:order-first max-sm:h-auto max-sm:w-full max-sm:p-0 max-sm:font-medium"
      : "max-sm:flex max-sm:h-auto max-sm:w-full max-sm:items-baseline max-sm:justify-between max-sm:gap-3 max-sm:p-0 max-sm:text-right";
  const stackedLabel = (column: Column<T>) =>
    column.id === primaryId ? null : (
      <span aria-hidden className="shrink-0 text-xs text-fg-muted sm:hidden">
        {column.header}
      </span>
    );
  const stackedCheckbox = "max-sm:absolute max-sm:top-3 max-sm:left-4 max-sm:p-0";
  const showEmpty = !loading && rows !== undefined && rows.length === 0;

  return (
    <div className={cn("min-w-0 overflow-x-auto", className)}>
      <table role="table" className="w-full table-fixed border-collapse text-sm max-sm:block" aria-label={label} aria-busy={loading || undefined}>
        <thead role="rowgroup" className="max-sm:block">
          <tr
            role="row"
            className="border-b border-border text-left text-xs font-medium text-fg-muted max-sm:flex max-sm:min-h-9 max-sm:items-center max-sm:px-4"
          >
            {selection ? (
              <th role="columnheader" scope="col" className="w-10 py-2 pl-4 max-sm:p-0">
                <Checkbox
                  checked={allState}
                  onCheckedChange={toggleAll}
                  aria-label={allState === false ? t.common.selectAll : t.common.clearSelection}
                  disabled={ids.length === 0 || stale}
                />
              </th>
            ) : null}
            {columns.map((column) => (
              <th
                key={column.id}
                role="columnheader"
                scope="col"
                className={cn(
                  cellBase,
                  "h-9 font-medium whitespace-nowrap",
                  column.align === "right" && "text-right",
                  column.className,
                  placement(column, "max-sm:sr-only"),
                )}
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup" inert={stale} className={cn("max-sm:block", stale && "opacity-60")}>
          {loading && rows === undefined
            ? Array.from({ length: 6 }, (_, index) => (
                <tr key={index} role="row" className={cn("border-b border-border last:border-0", stackedRow)}>
                  {selection ? <td role="cell" className={cn("py-3 pl-4", stackedCheckbox)} /> : null}
                  {columns.map((column) => (
                    <td key={column.id} role="cell" className={cn(cellBase, "py-3", column.className, placement(column, stackedCell(column)))}>
                      <Skeleton className="h-4 w-3/4" />
                    </td>
                  ))}
                </tr>
              ))
            : rows?.map((row, index) => {
                const id = getRowId(row);
                const active = isRowActive?.(row) ?? false;
                const selected = selection?.selected.has(id) ?? false;
                return (
                  <tr
                    key={id}
                    role="row"
                    data-active={active || undefined}
                    data-selected={selected || undefined}
                    onClick={opens ? (event) => !interactiveTarget(event) && openFrom(event.currentTarget) : undefined}
                    className={cn(
                      "border-b border-border transition-colors last:border-0",
                      opens && "cursor-pointer hover:bg-surface-2",
                      "data-[selected]:bg-accent-soft/60 data-[active]:bg-surface-2",
                      stackedRow,
                    )}
                  >
                    {selection ? (
                      <td role="cell" className={cn("py-2 pl-4", stackedCheckbox)}>
                        <Checkbox checked={selected} onCheckedChange={() => toggle(id)} aria-label={t.common.selectRow(names[index] ?? "")} />
                      </td>
                    ) : null}
                    {columns.map((column) => (
                      <td
                        key={column.id}
                        role="cell"
                        className={cn(
                          cellBase,
                          "h-11 min-w-0 py-2 align-middle",
                          column.align === "right" && "text-right tnum",
                          column.className,
                          placement(column, stackedCell(column)),
                        )}
                      >
                        {stackedLabel(column)}
                        {column.id === primaryId ? renderCell(column, row) : <span className="min-w-0 max-sm:truncate">{renderCell(column, row)}</span>}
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
