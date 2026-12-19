import { keepPreviousData, useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { ArchiveRestore, ArrowLeft, ArrowUp, Search, ShieldCheck, Trash2 } from "lucide-react";
import { useDeferredValue, useEffect, useEffectEvent, useState } from "react";
import {
  deleteEventsMutation,
  getAgentOptions,
  getEventFacetsOptions,
  listEventsInfiniteOptions,
  listEventsInfiniteQueryKey,
  listEventsOptions,
  listAgentsOptions,
  listPoliciesOptions,
  listPolicyAlgorithmsOptions,
  purgeEventsMutation,
  restoreEventsMutation,
} from "@/api/gen/@tanstack/react-query.gen";
import type { KeyCount, SecurityEvent } from "@/api/gen/types.gen";
import { actorName } from "@/api/actor";
import { useMe } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { useI18n } from "@/i18n";
import { LoadMore } from "@/ui/load-more";
import { fromLocalInput, timeRangeLabel, timeRanges, toLocalInput, useAnchoredRange } from "@/lib/time-range";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { type Column, DataTable, useSelection, useSelectionConfirm } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { FacetFilter, FilterChip, PickFilter } from "@/ui/facet-filter";
import { Input } from "@/ui/input";
import { Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { useAction } from "@/api/use-action";
import { idListMax } from "@/api/limits";
import { ActionBadge, detectionSite, eventActions, eventSeverities, eventTypes, SeverityBadge } from "../events/presentation";
import { EventSheet } from "./event-sheet";
import { clearedFilters, eventFilters, hasFilters, type ThreatsSearch } from "./search";

const route = getRouteApi("/_app/apps/$appId/threats");

const countsOf = (counts: KeyCount[] | undefined) => new Map(counts?.map((entry) => [entry.key, entry.count]));

export function ThreatsPage() {
  const { t, fmt } = useI18n();
  const queryClient = useQueryClient();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const { can } = useMe();
  const canManage = can("events:manage");
  // The instance, policy and hook pickers read what events:read does not cover; without it a picker shows only to
  // remove a filter that arrived in a link.
  const canAgents = can("agents:read");
  const canPolicies = can("policies:read");
  const range = search.range ?? "24h";
  const { from, reanchor } = useAnchoredRange(range === "custom" ? "all" : range);
  const filters = eventFilters(search, { applicationId: app.id, environmentId }, from);
  const setSearch = (patch: Partial<ThreatsSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });

  const list = useInfiniteQuery({
    ...listEventsInfiniteOptions({ query: filters }),
    ...cursorPaging(filters),
    refetchOnWindowFocus: false,
  });
  const rows = list.data?.pages.flatMap((page) => page.items);

  const facets = useQuery({
    ...getEventFacetsOptions({ query: { ...filters, type: undefined, severity: undefined, action: undefined } }),
    placeholderData: keepPreviousData,
  });
  // The exact count the list's filters match; the facets above leave three filters out so each option can count itself.
  // No placeholder: the count shows only once it is this filter's, never the previous filter's beside these rows.
  const matching = useQuery(getEventFacetsOptions({ query: filters }));
  const newest = useQuery({
    ...listEventsOptions({ query: { ...filters, limit: 1 } }),
    refetchInterval: 10_000,
    enabled: !search.bin && list.isSuccess,
  });
  const newestId = newest.data?.items[0]?.id;
  const hasNew = newestId !== undefined && newestId !== rows?.[0]?.id && !list.isFetching;
  const showNew = () => {
    void queryClient.resetQueries({ queryKey: listEventsInfiniteQueryKey({ query: filters }) });
    reanchor();
  };
  // An empty list has nothing to keep in place, so the first event arriving simply shows.
  const fillEmpty = useEffectEvent(showNew);
  useEffect(() => {
    if (rows?.length === 0 && newestId !== undefined) fillEmpty();
  }, [rows?.length, newestId]);

  const [agentTerm, setAgentTerm] = useState("");
  const agentQuery = useDeferredValue(agentTerm.trim());
  const agents = useQuery({
    ...listAgentsOptions({ query: { application_id: app.id, environment_id: environmentId, q: agentQuery || undefined, limit: 20 } }),
    placeholderData: keepPreviousData,
    enabled: canAgents,
  });
  const chosenAgent = useQuery({ ...getAgentOptions({ path: { agentID: search.agent ?? "" } }), enabled: canAgents && Boolean(search.agent) });
  const policies = useQuery({ ...listPoliciesOptions(), enabled: canPolicies });
  const hooks = useQuery({ ...listPolicyAlgorithmsOptions(), enabled: canPolicies });

  const { selection, ids, clear, overflowed } = useSelection(rows, (event) => event.id, idListMax, filters);
  const settle = (message: string) => {
    toast.success(message);
    clear();
  };
  const restore = useAction({ ...restoreEventsMutation(), onSuccess: (report) => settle(t.threats.restored(report.ids.length)) }, "toast");
  const remove = useAction(
    {
      ...deleteEventsMutation(),
      onSuccess: (report) => {
        clear();
        toast.success(t.threats.moved(report.ids.length), { action: { label: t.threats.undo, onClick: () => restore.run({ body: { ids: report.ids } }) } });
      },
    },
    "toast",
  );
  const purge = useAction({ ...purgeEventsMutation(), onSuccess: (report) => settle(t.threats.purged(report.ids.length)) }, "inline");
  const purging = useSelectionConfirm(ids, purge.isPending);

  const type = countsOf(facets.data?.by_type);
  const severity = countsOf(facets.data?.by_severity);
  const action = countsOf(facets.data?.by_action);

  const when: Column<SecurityEvent>[] = search.bin
    ? [
        {
          id: "moved",
          header: t.threats.movedAt,
          className: "w-28 whitespace-nowrap text-fg-muted",
          cell: (event) => (event.deleted_at ? <RelativeTime value={event.deleted_at} /> : null),
        },
        {
          id: "moved-by",
          header: t.threats.movedBy,
          className: "w-36",
          hideBelow: "md",
          cell: (event) => <span className="block truncate text-fg-muted">{actorName(event.deleted_by, t.common.unknown)}</span>,
        },
      ]
    : [{ id: "time", header: t.threats.time, className: "w-28 whitespace-nowrap text-fg-muted", cell: (event) => <RelativeTime value={event.occurred_at} /> }];
  const columns: Column<SecurityEvent>[] = [
    ...when,
    { id: "severity", header: t.threats.severity, className: "w-24", cell: (event) => <SeverityBadge severity={event.severity} /> },
    {
      id: "event",
      header: t.threats.event,
      primary: true,
      cell: (event) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{event.message || t.events.type[event.type]}</span>
          <span className="truncate text-xs text-fg-subtle">
            {[t.events.type[event.type], detectionSite(event), event.request?.uri].filter(Boolean).join(" · ")}
          </span>
        </span>
      ),
    },
    { id: "action", header: t.threats.action, className: "w-28", hideBelow: "sm", cell: (event) => <ActionBadge action={event.action} /> },
    {
      id: "confidence",
      header: t.threats.confidence,
      className: "w-24",
      align: "right",
      hideBelow: "md",
      cell: (event) => (event.confidence === undefined ? <span className="text-fg-subtle">—</span> : fmt.percent(event.confidence / 100, 0)),
    },
    {
      id: "instance",
      header: t.threats.instance,
      className: "w-44",
      hideBelow: "lg",
      cell: (event) => <span className="block truncate text-fg-muted">{event.agent?.display_name ?? event.agent_id}</span>,
    },
  ];

  const bulk = canManage && ids.length > 0 && (
    <div className="flex items-center gap-2">
      <span className="text-sm text-fg-muted">{overflowed ? t.common.selectedAtMost(ids.length) : t.common.selected(ids.length)}</span>
      {search.bin ? (
        <>
          <Button size="sm" onClick={() => restore.run({ body: { ids } })} pending={restore.isPending}>
            <ArchiveRestore />
            {t.threats.restore}
          </Button>
          <Button size="sm" variant="danger" onClick={purging.open}>
            <Trash2 />
            {t.threats.purge}
          </Button>
        </>
      ) : (
        <Button size="sm" onClick={() => remove.run({ body: { ids } })} pending={remove.isPending}>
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
        <SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.threats.searchPlaceholder} />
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
        {canAgents || search.agent ? (
          <PickFilter
            label={t.threats.instance}
            options={(agents.data?.items ?? []).map((agent) => ({ value: agent.id, label: agent.display_name }))}
            value={search.agent}
            chosenLabel={chosenAgent.data?.display_name}
            onChange={(agent) => setSearch({ agent })}
            onSearch={setAgentTerm}
          />
        ) : null}
        {canPolicies || search.policy ? (
          <PickFilter
            label={t.threats.policy}
            options={(policies.data?.items ?? []).map((policy) => ({ value: policy.id, label: policy.name }))}
            value={search.policy}
            onChange={(policy) => setSearch({ policy })}
          />
        ) : null}
        {canPolicies || search.hook ? (
          <PickFilter
            label={t.threats.hook}
            options={(hooks.data?.items ?? []).map((entry) => ({ value: entry.hook, label: entry.hook }))}
            value={search.hook}
            onChange={(hook) => setSearch({ hook })}
          />
        ) : null}
        <Select
          aria-label={t.time.range}
          className="h-8 w-auto"
          value={range}
          options={[...timeRanges.map((value) => ({ value, label: timeRangeLabel(t, value) })), { value: "custom" as const, label: t.time.custom }]}
          onValueChange={(value) =>
            setSearch(
              value === "custom"
                ? { range: value, from: from ?? undefined, to: undefined }
                : { range: value === "24h" ? undefined : value, from: undefined, to: undefined },
            )
          }
        />
        {range === "custom" ? (
          <>
            <Input
              type="datetime-local"
              aria-label={t.time.from}
              className="h-8 w-auto"
              value={toLocalInput(search.from)}
              onChange={(event) => setSearch({ from: fromLocalInput(event.target.value) })}
            />
            <Input
              type="datetime-local"
              aria-label={t.time.to}
              className="h-8 w-auto"
              value={toLocalInput(search.to)}
              onChange={(event) => setSearch({ to: fromLocalInput(event.target.value) })}
            />
          </>
        ) : null}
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

      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={search.bin ? t.threats.recycleBin : t.nav.threats}
          columns={columns}
          rows={rows}
          stale={list.isPlaceholderData}
          getRowId={(event) => event.id}
          loading={list.isPending}
          rowLink={(event) => ({ to: ".", search: (previous) => ({ ...previous, event: event.id }) })}
          isRowActive={(event) => event.id === search.event}
          selection={canManage ? selection : undefined}
          rowName={(event) => t.threats.rowName(event.message || t.events.type[event.type], fmt.dateTime(event.occurred_at))}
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

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-fg-subtle">
        {rows && matching.data ? <span className="tnum">{t.threats.loadedOf(fmt.number(rows.length), fmt.number(matching.data.total))}</span> : <span />}
        {search.bin || !list.isSuccess ? null : newest.isError ? (
          <span role="status" className="text-warn-text">
            {t.threats.notChecking}
          </span>
        ) : (
          <span role="status" className="flex items-center gap-1.5">
            <span aria-hidden className="size-1.5 rounded-full bg-accent motion-safe:animate-pulse" />
            {t.threats.checking}
          </span>
        )}
      </div>
      <LoadMore list={list} />

      <EventSheet eventId={search.event} onClose={() => void navigate({ search: (previous) => ({ ...previous, event: undefined }), replace: true })} />
      <ConfirmDialog
        open={purging.ids !== null}
        onOpenChange={(open) => !open && purging.close()}
        title={t.threats.purgeTitle(purging.shown.length)}
        description={t.threats.purgeBody}
        confirmLabel={t.threats.purge}
        onConfirm={() => (purging.ids ? purge.runAsync({ body: { ids: [...purging.ids] } }) : Promise.resolve())}
      />
    </Page>
  );
}
