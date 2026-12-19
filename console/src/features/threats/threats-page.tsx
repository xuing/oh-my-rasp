import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { ArchiveRestore, ArrowLeft, ArrowUp, Search, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import {
  deleteEventsMutation,
  getEventFacetsOptions,
  listEventsInfiniteOptions,
  listEventsInfiniteQueryKey,
  listEventsOptions,
  purgeEventsMutation,
  restoreEventsMutation,
} from "@/api/gen/@tanstack/react-query.gen";
import type { KeyCount, SecurityEvent } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { timeRangeLabel, timeRanges, useAnchoredRange } from "@/lib/time-range";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { FacetFilter, FilterChip } from "@/ui/facet-filter";
import { Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { ActionBadge, detectionSite, eventActions, eventSeverities, eventTypes, SeverityBadge } from "../events/presentation";
import { eventQueries } from "../events/queries";
import { EventSheet } from "./event-sheet";
import { clearedFilters, eventFilters, hasFilters, type ThreatsSearch } from "./search";

const route = getRouteApi("/_app/apps/$appId/threats");

const countsOf = (counts: KeyCount[] | undefined) => new Map(counts?.map((entry) => [entry.key, entry.count]));

export function ThreatsPage() {
  const { t } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const queryClient = useQueryClient();
  const { app, environmentId } = useAppScope();
  const canManage = useMe().can("events:manage");
  const range = search.range ?? "24h";
  const { from, reanchor } = useAnchoredRange(range);
  const filters = eventFilters(search, { applicationId: app.id, environmentId }, from);
  const setSearch = (patch: Partial<ThreatsSearch>) => void navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });

  const list = useInfiniteQuery({
    ...listEventsInfiniteOptions({ query: filters }),
    initialPageParam: { query: {} },
    getNextPageParam: (page) => page.next_cursor,
    refetchOnWindowFocus: false,
  });
  const rows = list.data?.pages.flatMap((page) => page.items);

  const facets = useQuery({
    ...getEventFacetsOptions({ query: { ...filters, type: undefined, severity: undefined, action: undefined } }),
    placeholderData: keepPreviousData,
  });
  const newest = useQuery({
    ...listEventsOptions({ query: { ...filters, limit: 1 } }),
    refetchInterval: 15_000,
    enabled: !search.bin && list.isSuccess,
  });
  const newestId = newest.data?.items[0]?.id;
  const hasNew = newestId !== undefined && newestId !== rows?.[0]?.id && !list.isFetching;
  const showNew = () => {
    void queryClient.resetQueries({ queryKey: listEventsInfiniteQueryKey({ query: filters }) });
    reanchor();
  };

  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [selectionScope, setSelectionScope] = useState(JSON.stringify(filters));
  if (selectionScope !== JSON.stringify(filters)) {
    setSelectionScope(JSON.stringify(filters));
    setSelected(new Set());
  }
  const [purging, setPurging] = useState<string[] | null>(null);
  const settle = (message: string) => {
    toast.success(message);
    setSelected(new Set());
    void invalidateOperations(queryClient, eventQueries);
  };
  const failed = (error: unknown) => toast.error(errorMessage(error, t));
  const remove = useMutation({ ...deleteEventsMutation(), onSuccess: (report) => settle(t.threats.moved(report.ids.length)), onError: failed });
  const restore = useMutation({ ...restoreEventsMutation(), onSuccess: (report) => settle(t.threats.restored(report.ids.length)), onError: failed });
  const purge = useMutation({ ...purgeEventsMutation(), onSuccess: (report) => settle(t.threats.purged(report.ids.length)) });

  const type = countsOf(facets.data?.by_type);
  const severity = countsOf(facets.data?.by_severity);
  const action = countsOf(facets.data?.by_action);

  const columns: Column<SecurityEvent>[] = [
    { id: "time", header: t.threats.time, className: "w-28 whitespace-nowrap text-fg-muted", cell: (event) => <RelativeTime value={event.occurred_at} /> },
    { id: "severity", header: t.threats.severity, className: "w-24", cell: (event) => <SeverityBadge severity={event.severity} /> },
    {
      id: "event",
      header: t.threats.event,
      cell: (event) => (
        <Link
          to="."
          search={(previous) => ({ ...previous, event: event.id })}
          className="grid min-w-0 gap-0.5 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
        >
          <span className="truncate font-medium text-fg">{event.message || t.events.type[event.type]}</span>
          <span className="truncate text-xs text-fg-subtle">
            {[t.events.type[event.type], detectionSite(event), event.request?.uri].filter(Boolean).join(" · ")}
          </span>
        </Link>
      ),
    },
    { id: "action", header: t.threats.action, className: "w-28", hideBelow: "sm", cell: (event) => <ActionBadge action={event.action} /> },
    {
      id: "instance",
      header: t.threats.instance,
      className: "w-44",
      hideBelow: "lg",
      cell: (event) => <span className="block truncate text-fg-muted">{event.agent?.display_name ?? event.agent_id}</span>,
    },
  ];

  const ids = [...selected];
  const bulk = canManage && ids.length > 0 && (
    <div className="flex items-center gap-2">
      <span className="text-sm text-fg-muted">{t.common.selected(ids.length)}</span>
      {search.bin ? (
        <>
          <Button size="sm" onClick={() => restore.mutate({ body: { ids } })} pending={restore.isPending}>
            <ArchiveRestore />
            {t.threats.restore}
          </Button>
          <Button size="sm" variant="danger" onClick={() => setPurging(ids)}>
            <Trash2 />
            {t.threats.purge}
          </Button>
        </>
      ) : (
        <Button size="sm" onClick={() => remove.mutate({ body: { ids } })} pending={remove.isPending}>
          <Trash2 />
          {t.threats.moveToBin}
        </Button>
      )}
    </div>
  );

  return (
    <Page>
      <PageHeader
        title={search.bin ? t.threats.recycleBin : t.nav.threats}
        description={search.bin ? t.threats.binEmptyBody : t.threats.description}
        actions={
          search.bin ? (
            <Button onClick={() => setSearch({ bin: undefined })}>
              <ArrowLeft />
              {t.threats.backToEvents}
            </Button>
          ) : (
            <Button variant="ghost" onClick={() => setSearch({ bin: true })}>
              <Trash2 />
              {t.threats.recycleBin}
            </Button>
          )
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} placeholder={t.threats.searchPlaceholder} />
        <FacetFilter
          label={t.threats.type}
          options={eventTypes.map((value) => ({ value, label: t.events.type[value], count: type.get(value) ?? 0 }))}
          selected={search.type ?? []}
          onChange={(next) => setSearch({ type: next.length ? next : undefined })}
        />
        <FacetFilter
          label={t.threats.severity}
          options={eventSeverities.map((value) => ({ value, label: t.events.severity[value], count: severity.get(value) ?? 0 }))}
          selected={search.severity ?? []}
          onChange={(next) => setSearch({ severity: next.length ? next : undefined })}
        />
        <FacetFilter
          label={t.threats.action}
          options={eventActions.map((value) => ({ value, label: t.events.action[value], count: action.get(value) ?? 0 }))}
          selected={search.action ?? []}
          onChange={(next) => setSearch({ action: next.length ? next : undefined })}
        />
        <Select
          aria-label={t.time.range}
          className="h-8 w-auto"
          value={range}
          options={timeRanges.map((value) => ({ value, label: timeRangeLabel(t, value) }))}
          onValueChange={(value) => setSearch({ range: value === "24h" ? undefined : value })}
        />
        {search.hook ? <FilterChip label={t.threats.hook} value={search.hook} onRemove={() => setSearch({ hook: undefined })} /> : null}
        {search.algorithm ? <FilterChip label={t.threats.algorithm} value={search.algorithm} onRemove={() => setSearch({ algorithm: undefined })} /> : null}
        {hasFilters(search) ? (
          <Button variant="ghost" onClick={() => setSearch(clearedFilters)}>
            {t.common.clearFilters}
          </Button>
        ) : null}
        <div className="ml-auto">{bulk}</div>
      </div>

      {hasNew ? (
        <button
          type="button"
          onClick={showNew}
          className="mx-auto flex items-center gap-2 rounded-full border border-accent/40 bg-accent-soft px-3 py-1 text-sm font-medium text-accent-text shadow-raise transition-colors hover:bg-accent-soft/70"
        >
          <ArrowUp className="size-3.5" />
          {t.threats.newEvents}
          <span className="text-accent-text/80">· {t.threats.showNew}</span>
        </button>
      ) : null}

      {list.isError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={search.bin ? t.threats.recycleBin : t.nav.threats}
          columns={columns}
          rows={rows}
          getRowId={(event) => event.id}
          loading={list.isPending}
          onRowClick={(event) => void navigate({ search: (previous) => ({ ...previous, event: event.id }) })}
          isRowActive={(event) => event.id === search.event}
          selection={canManage ? { selected, onChange: setSelected } : undefined}
          empty={
            search.bin ? (
              <EmptyState icon={Trash2} title={t.threats.binEmptyTitle} description={t.threats.binEmptyBody} />
            ) : hasFilters(search) ? (
              <EmptyState
                icon={Search}
                title={t.threats.filteredTitle}
                action={<Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button>}
              />
            ) : (
              <EmptyState icon={ShieldCheck} title={t.threats.emptyTitle} description={t.threats.emptyBody} />
            )
          }
        />
      )}

      {list.hasNextPage ? (
        <Button className="mx-auto" onClick={() => void list.fetchNextPage()} pending={list.isFetchingNextPage}>
          {t.common.loadMore}
        </Button>
      ) : null}

      <EventSheet eventId={search.event} onClose={() => void navigate({ search: (previous) => ({ ...previous, event: undefined }) })} />
      <ConfirmDialog
        open={purging !== null}
        onOpenChange={(open) => !open && setPurging(null)}
        title={t.threats.purgeTitle(purging?.length ?? 0)}
        description={t.threats.purgeBody}
        confirmLabel={t.threats.purge}
        onConfirm={() => purge.mutateAsync({ body: { ids: purging ?? [] } })}
      />
    </Page>
  );
}
