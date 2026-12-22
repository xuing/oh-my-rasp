import { keepPreviousData, useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { ArchiveRestore, ArrowLeft, ArrowUp, Search, ShieldCheck, Trash2 } from "lucide-react";
import { useDeferredValue, useEffect, useEffectEvent, useState } from "react";
import {
  getAgentOptions,
  getEventFacetsOptions,
  listEventsInfiniteOptions,
  listEventsInfiniteQueryKey,
  listEventsOptions,
  listAgentsOptions,
  listPoliciesOptions,
  listPolicyAlgorithmsOptions,
  purgeEventsMutation,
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
import { type Column, DataTable, useSelection, useSelectionConfirm, timeWidth } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { FacetFilter, FilterChip, PickFilter } from "@/ui/facet-filter";
import { Input } from "@/ui/input";
import { Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Select } from "@/ui/select";
import { ErrorState } from "@/ui/states";
import { RelativeTime, Moment } from "@/ui/time";
import { useBulkToast } from "@/ui/toaster";
import { useAction } from "@/api/use-action";
import { useBinActions } from "./bin-actions";
import { idListMax } from "@/api/limits";
import { ActionBadge, detectionSite, eventActions, eventSeverities, eventTypes, SeverityBadge } from "../events/presentation";
import { EventSheet } from "./event-sheet";
import { clearedFilters, eventFilters, hasFilters, shownTypes, type ThreatsSearch, typeParam } from "./search";
import { FilterBar } from "@/ui/filter-bar";
import { HostName } from "@/ui/text";

const route = getRouteApi("/_app/apps/$appId/threats");

const countsOf = (counts: KeyCount[] | undefined) => new Map(counts?.map((entry) => [entry.key, entry.count]));

export function ThreatsPage() {
  const { t, fmt } = useI18n();
  const queryClient = useQueryClient();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const { may } = useMe();
  const selects = may(search.bin ? "restoreEvents" : "deleteEvents");
  // The instance, policy and hook pickers read what events:read does not cover; without it a picker shows only to
  // remove a filter that arrived in a link.
  const readsAgents = may("listAgents");
  const readsPolicies = may("listPolicies");
  const range = search.range ?? "24h";
  const { from, reanchor } = useAnchoredRange(range === "custom" ? "all" : range);
  const filters = eventFilters(search, { applicationId: app.id, environmentId }, from);
  const setSearch = (patch: Partial<ThreatsSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true, resetScroll: false });

  const list = useInfiniteQuery({
    ...listEventsInfiniteOptions({ query: filters }),
    ...cursorPaging(filters),
    refetchOnWindowFocus: false,
  });
  const rows = list.data?.pages.flatMap((page) => page.items);

  // The counts beside a filter's options leave that filter out, so each option can count itself. Severity and action keep
  // the type: what is not an attack is not shown, and so not counted there.
  const uncut = { ...filters, severity: undefined, action: undefined };
  const byType = useQuery({ ...getEventFacetsOptions({ query: { ...uncut, type: undefined } }), placeholderData: keepPreviousData });
  const facets = useQuery({ ...getEventFacetsOptions({ query: uncut }), placeholderData: keepPreviousData });
  // The exact count the list's filters match.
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
    enabled: readsAgents,
  });
  const chosenAgent = useQuery({ ...getAgentOptions({ path: { agentID: search.agent ?? "" } }), enabled: readsAgents && Boolean(search.agent) });
  const policies = useQuery({ ...listPoliciesOptions(), enabled: readsPolicies });
  const hooks = useQuery({ ...listPolicyAlgorithmsOptions(), enabled: readsPolicies });

  const { selection, ids, clear, overflowed } = useSelection(rows, (event) => event.id, idListMax, filters);
  const { remove, restore } = useBinActions(clear);
  const announce = useBulkToast();
  const purge = useAction(
    {
      ...purgeEventsMutation(),
      onSuccess: (report) => {
        clear();
        announce(report.ids, t.threats.purged);
      },
    },
    "inline",
  );
  const purging = useSelectionConfirm(ids, purge.isPending);

  const type = countsOf(byType.data?.by_type);
  const severity = countsOf(facets.data?.by_severity);
  const action = countsOf(facets.data?.by_action);

  const when: Column<SecurityEvent>[] = search.bin
    ? [
        {
          id: "moved",
          header: t.threats.movedAt,
          className: "text-fg-muted",
          width: timeWidth,
          rank: 1,
          cell: (event) => (event.deleted_at ? <RelativeTime value={event.deleted_at} /> : null),
        },
        {
          id: "moved-by",
          header: t.threats.movedBy,
          width: 10,
          rank: 1,
          cell: (event) => <span className="block truncate text-fg-muted">{actorName(event.deleted_by, t.common.unknown)}</span>,
        },
      ]
    : [{ id: "time", header: t.threats.time, className: "text-fg-muted", width: 10, rank: 1, cell: (event) => <Moment value={event.occurred_at} /> }];
  const columns: Column<SecurityEvent>[] = [
    ...when,
    { id: "severity", header: t.threats.severity, width: 6.5, rank: 1, cell: (event) => <SeverityBadge severity={event.severity} /> },
    {
      id: "event",
      header: t.threats.event,
      primary: true,
      min: 20,
      cell: (event) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{event.message || t.events.type[event.type]}</span>
          <span className="truncate text-xs text-fg-subtle">
            {[event.type === "attack" ? undefined : t.events.type[event.type], detectionSite(event), event.request?.uri].filter(Boolean).join(" · ")}
          </span>
        </span>
      ),
    },
    {
      id: "action",
      header: t.threats.action,
      width: 6.5,
      rank: search.bin ? 3 : 1,
      cell: (event) => (event.type === "attack" ? <ActionBadge action={event.action} /> : null),
    },
    {
      id: "source",
      header: t.threats.source,
      width: 9.5,
      rank: 2,
      cell: (event) => {
        const address = event.request?.remote_addr;
        return address ? (
          <span title={address} className="block truncate font-mono text-[13px] text-fg-muted">
            {address}
          </span>
        ) : (
          <span className="text-fg-subtle">—</span>
        );
      },
    },
    {
      id: "confidence",
      header: t.threats.confidence,
      align: "right",
      width: 6.5,
      rank: 3,
      cell: (event) => (event.confidence === undefined ? <span className="text-fg-subtle">—</span> : fmt.percent(event.confidence / 100, 0)),
    },
    {
      id: "instance",
      header: t.threats.instance,
      width: 14,
      rank: 2,
      cell: (event) => <HostName className="text-fg-muted">{event.agent?.display_name ?? event.agent_id}</HostName>,
    },
  ];

  const bulk = selects && ids.length > 0 && (
    <>
      <span className="text-sm text-fg-muted">{overflowed ? t.common.selectedAtMost(ids.length) : t.common.selected(ids.length)}</span>
      {search.bin ? (
        <>
          <Button size="sm" onClick={() => restore.run({ body: { ids } })} pending={restore.isPending}>
            <ArchiveRestore />
            {t.threats.restore}
          </Button>
          {may("purgeEvents") ? (
            <Button size="sm" variant="danger" onClick={purging.open}>
              <Trash2 />
              {t.threats.purge}
            </Button>
          ) : null}
        </>
      ) : (
        <Button size="sm" onClick={() => remove.run({ body: { ids } })} pending={remove.isPending}>
          <Trash2 />
          {t.threats.moveToBin}
        </Button>
      )}
    </>
  );

  return (
    <Page>
      <PageHeader
        title={search.bin ? t.threats.recycleBin : t.nav.threats}
        description={search.bin ? t.threats.binEmptyBody : t.threats.description}
        actions={
          search.bin ? (
            <Button onClick={() => setSearch({ bin: undefined, type: undefined })}>
              <ArrowLeft />
              {t.threats.backToEvents}
            </Button>
          ) : (
            <Button variant="ghost" onClick={() => setSearch({ bin: true, type: undefined })}>
              <Trash2 />
              {t.threats.recycleBin}
            </Button>
          )
        }
      />

      <FilterBar
        search={<SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.threats.searchPlaceholder} />}
        range={
          <>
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
          </>
        }
        onClear={hasFilters(search) ? () => setSearch(clearedFilters) : undefined}
        selection={bulk}
      >
        <FacetFilter
          label={t.threats.type}
          options={eventTypes.map((value) => ({ value, label: t.events.type[value], count: type.get(value) ?? 0 }))}
          selected={shownTypes(search)}
          onChange={(next) => setSearch({ type: typeParam(next, search.bin) })}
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
        {readsAgents || search.agent ? (
          <PickFilter
            label={t.threats.instance}
            options={(agents.data?.items ?? []).map((agent) => ({ value: agent.id, label: agent.display_name }))}
            value={search.agent}
            chosenLabel={chosenAgent.data?.display_name}
            onChange={(agent) => setSearch({ agent })}
            onSearch={setAgentTerm}
          />
        ) : null}
        {readsPolicies || search.policy ? (
          <PickFilter
            label={t.threats.policy}
            options={(policies.data?.items ?? []).map((policy) => ({ value: policy.id, label: policy.name }))}
            value={search.policy}
            onChange={(policy) => setSearch({ policy })}
          />
        ) : null}
        {readsPolicies || search.hook ? (
          <PickFilter
            label={t.threats.hook}
            options={(hooks.data?.items ?? []).map((entry) => ({ value: entry.hook, label: entry.hook }))}
            value={search.hook}
            onChange={(hook) => setSearch({ hook })}
          />
        ) : null}
        {search.remote_addr ? <FilterChip label={t.threats.source} value={search.remote_addr} onRemove={() => setSearch({ remote_addr: undefined })} /> : null}
        {search.algorithm ? <FilterChip label={t.threats.algorithm} value={search.algorithm} onRemove={() => setSearch({ algorithm: undefined })} /> : null}
      </FilterBar>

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
          selection={selects ? selection : undefined}
          rowName={(event) => t.threats.rowName(event.message || t.events.type[event.type], fmt.dateTime(event.occurred_at))}
          empty={
            search.bin
              ? { icon: Trash2, title: t.threats.binEmptyTitle, description: t.threats.binEmptyBody }
              : hasFilters(search)
                ? { icon: Search, title: t.threats.filteredTitle, action: <Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button> }
                : {
                    icon: ShieldCheck,
                    title: t.threats.noAttacksTitle,
                    description: t.threats.emptyBody,
                    action: <Button onClick={() => setSearch({ type: [] })}>{t.threats.showEveryType}</Button>,
                  }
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

      <EventSheet
        eventId={search.event}
        loaded={rows}
        onOpen={(event) => void navigate({ search: (previous) => ({ ...previous, event }), replace: true, resetScroll: false })}
        more={list.hasNextPage ? async () => (await list.fetchNextPage()).data?.pages.at(-1)?.items[0]?.id : undefined}
      />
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
