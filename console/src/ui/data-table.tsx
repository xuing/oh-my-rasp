/* eslint-disable jsx-a11y-x/no-redundant-roles, jsx-a11y-x/no-interactive-element-to-noninteractive-role -- the stacked
   layout restyles the table with display: block, which drops the implicit table roles in some browsers; the explicit
   roles are the elements' own, kept through the restyle. */
import { Link, type LinkOptions } from "@tanstack/react-router";
import { type MouseEvent, type ReactNode, useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { useElementWidth } from "@/lib/use-element-width";
import { Checkbox } from "./controls";
import { useLastShown } from "./overlay";
import { distinctNames } from "./distinct-names";
import { cardsBelow, type ColumnRank, fitColumns } from "./fit-columns";
import { EmptyState, type EmptyStateProps, Skeleton } from "./states";

export type Column<T> = {
  id: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  className?: string;
  align?: "left" | "right";
} & (
  | {
      /** The cell that names the row and becomes its link or button. It takes the room the others leave, never less than `min` rem. */
      primary: true;
      /** `primaryWidth` unless the row is named by a sentence. */
      min?: number;
    }
  | {
      /** In rem, padding included: wide enough for the longest value in every language, since a cell never draws outside itself. */
      width: number;
      rank: ColumnRank;
      /** On a card the header goes before the value. A right-aligned number always has it: it says nothing without its name. */
      named?: true;
    }
  | {
      /** Buttons for the row, in rem: always there, in the corner of a card. */
      action: true;
      width: number;
    }
);

/** The width of a column of relative times ("59 minutes ago" and its translations), in rem. */
export const timeWidth = 9;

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
    /** What to say when there are no rows; left out where there always are some. */
    empty?: EmptyStateProps;
    /** Text read by screen readers to describe the table. */
    label: string;
    className?: string;
  };

function interactiveTarget(event: MouseEvent) {
  const target = event.target as HTMLElement;
  return target.closest("a,button,input,label,[role=checkbox],[role=menuitem]") !== null;
}

/** The columns this table has room for, in their order, and whether its rows are cards. */
function useLayout<T>(columns: readonly Column<T>[], selectable: boolean) {
  const [ref, width] = useElementWidth<HTMLDivElement>();
  const available = width / parseFloat(getComputedStyle(document.documentElement).fontSize);
  const cards = available < cardsBelow;
  const fixed = columns.reduce((sum, column) => sum + ("action" in column ? column.width : 0), selectable ? selectWidth : 0);
  const ranked = columns.filter((column) => "rank" in column);
  const primary = columns.find((column) => "primary" in column);
  const fits = cards ? new Set(ranked.filter((column) => column.rank === 1).map((column) => column.id)) : fitColumns(ranked, available - fixed, primary?.min);
  return { ref, cards, shown: columns.filter((column) => !("rank" in column) || fits.has(column.id)) };
}

const selectWidth = 2.5;

/**
 * The one table. Rows come from the server already filtered and paged; the table only renders them. It measures its own
 * room, not the window's: columns give way by rank until the name of the row has its width, nothing is drawn outside
 * its cell, and in a narrow place each row is a card with its name on top and what matters most under it. The roles are
 * explicit because a table restyled with `display: block` loses its table semantics in some browsers.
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
  const { ref, cards, shown } = useLayout(columns, selection !== undefined);
  const names = rowName && rows ? distinctNames(rows, rowName) : [];
  const opens = rowLink !== undefined || onRowClick !== undefined;
  // A click anywhere on the row goes through its opener, so focus sits on a control the sheet can give it back to.
  const openFrom = (tr: HTMLElement) => {
    const opener = tr.querySelector<HTMLElement>("[data-row-opener]");
    opener?.focus();
    opener?.click();
  };
  const opener = "block w-full min-w-0 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/40";
  const renderCell = (column: Column<T>, row: T) => {
    if (!("primary" in column)) return column.cell(row);
    if (rowLink) {
      const link = rowLink(row);
      // A sheet opens over the list, which stays where it is; a page starts at its top.
      return (
        <Link {...link} resetScroll={link.to !== "."} className={opener} data-row-opener>
          {column.cell(row)}
        </Link>
      );
    }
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

  const rowClass = cards && cn("relative flex flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-3", selection && "pl-12");
  const cellClass = (column: Column<T>) =>
    cards
      ? cn(
          "min-w-0 overflow-hidden",
          "primary" in column && "order-first basis-full font-medium",
          "action" in column && "absolute top-2 right-3",
          "rank" in column && column.named && "flex items-center",
          column.align === "right" && "tnum",
        )
      : cn("h-11 overflow-hidden px-3 py-2 align-middle first:pl-4 last:pr-4", column.align === "right" && "text-right tnum", column.className);
  const checkboxClass = cards ? "absolute top-3 left-4" : "py-2 pl-4";
  const cardLabel = (column: Column<T>) =>
    cards && "rank" in column && (column.named || column.align === "right") ? (
      <span aria-hidden className="mr-1.5 text-xs text-fg-muted">
        {column.header}
      </span>
    ) : null;
  const showEmpty = !loading && rows !== undefined && rows.length === 0;

  return (
    <div ref={ref} className={cn("min-w-0", className)}>
      <table role="table" className={cn("w-full border-collapse text-sm", cards ? "block" : "table-fixed")} aria-label={label} aria-busy={loading || undefined}>
        <thead role="rowgroup" className={cn(cards && "block", cards && !selection && "sr-only")}>
          <tr role="row" className={cn("border-b border-border text-left text-xs font-medium text-fg-muted", cards && "flex min-h-9 items-center px-4")}>
            {selection ? (
              <th role="columnheader" scope="col" style={{ width: `${selectWidth}rem` }} className={cards ? undefined : "py-2 pl-4"}>
                <Checkbox
                  checked={allState}
                  onCheckedChange={toggleAll}
                  aria-label={allState === false ? t.common.selectAll : t.common.clearSelection}
                  disabled={ids.length === 0 || stale}
                />
              </th>
            ) : null}
            {shown.map((column) => (
              <th
                key={column.id}
                role="columnheader"
                scope="col"
                style={"width" in column ? { width: `${column.width}rem` } : undefined}
                className={
                  cards ? "sr-only" : cn("h-9 truncate px-3 font-medium first:pl-4 last:pr-4", column.align === "right" && "text-right", column.className)
                }
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup" inert={stale} className={cn(cards && "block", stale && "opacity-60")}>
          {loading && rows === undefined
            ? Array.from({ length: 6 }, (_, index) => (
                <tr key={index} role="row" className={cn("border-b border-border last:border-0", rowClass)}>
                  {selection ? <td role="cell" className={checkboxClass} /> : null}
                  {shown.map((column) => (
                    <td key={column.id} role="cell" className={cellClass(column)}>
                      <Skeleton className={cn("h-4", cards && !("primary" in column) ? "w-16" : "w-3/4")} />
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
                      rowClass,
                    )}
                  >
                    {selection ? (
                      <td role="cell" className={checkboxClass}>
                        <Checkbox checked={selected} onCheckedChange={() => toggle(id)} aria-label={t.common.selectRow(names[index] ?? "")} />
                      </td>
                    ) : null}
                    {shown.map((column) => (
                      <td key={column.id} role="cell" className={cellClass(column)}>
                        {cardLabel(column)}
                        {renderCell(column, row)}
                      </td>
                    ))}
                  </tr>
                );
              })}
        </tbody>
      </table>
      {showEmpty && empty ? <EmptyState {...empty} /> : null}
    </div>
  );
}
