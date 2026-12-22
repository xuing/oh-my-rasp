import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Download, History } from "lucide-react";
import { actorName } from "@/api/actor";
import { getAuditLogOptions, listAuditLogsInfiniteOptions, listUsersOptions } from "@/api/gen/@tanstack/react-query.gen";
import { exportAuditLogs } from "@/api/gen/sdk.gen";
import type { Actor, AuditAction, AuditLog } from "@/api/gen/types.gen";
import { zAuditAction } from "@/api/gen/zod.gen";
import { useMe } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { ApiError } from "@/api/errors";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { LoadMore } from "@/ui/load-more";
import { downloadText } from "@/lib/download";
import { timeRangeLabel, timeRanges, useAnchoredRange } from "@/lib/time-range";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { DescriptionList, Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Select } from "@/ui/select";
import { Sheet, SheetSection, SheetPlaceholder, SheetBody } from "@/ui/sheet";
import { ErrorState, Notice } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { CodeBlock, Identifier } from "@/ui/text";
import { useAction } from "@/api/use-action";
import type { AuditSearch } from "./search";
import { useLastShown } from "@/ui/overlay";
import { ExactTime, Moment } from "@/ui/time";
import { FilterBar } from "@/ui/filter-bar";
import { PickFilter } from "@/ui/facet-filter";

const route = getRouteApi("/_app/admin/audit");

/** What was done, in words; an entry of an earlier version may hold a name this one no longer records, shown as it is. */
const actionLabel = (t: Catalog, action: string) => (Object.hasOwn(t.audit.actions, action) ? t.audit.actions[action as AuditAction] : action);

/** What stands for an object without an id where the action already says what it was. */
const saidByAction = new Set(["session", "system-settings", "operational-data"]);

/** What it was done to: by the name it had then, over its id, which stays the same whatever it is called now. */
function ResourceCell({ entry }: { entry: AuditLog }) {
  const { t, fmt } = useI18n();
  const count = entry.details?.count;
  if (typeof count === "number") return <span className="block truncate">{t.audit.items(fmt.number(count))}</span>;
  if (saidByAction.has(entry.resource)) return null;
  return (
    <span className="grid min-w-0 gap-0.5">
      {entry.resource_name ? <span className="truncate">{entry.resource_name}</span> : null}
      <span className="truncate font-mono text-xs text-fg-muted">{entry.resource}</span>
    </span>
  );
}

/** The application and environment an assignment or a setting is for, as they were called then. */
const placeOf = ({ details }: AuditLog) =>
  [details?.application_name, details?.environment_name].filter((name) => typeof name === "string" && name !== "").join(" · ");

function ActorCell({ actor }: { actor: Actor }) {
  const { t } = useI18n();
  return (
    <span className="flex min-w-0 items-center gap-2">
      {actor.kind === "user" ? null : <Badge>{t.audit.actorKinds[actor.kind]}</Badge>}
      <span className="truncate">{actorName(actor, actor.kind === "system" ? t.audit.actorKinds.system : (actor.id ?? t.common.unknown))}</span>
    </span>
  );
}

export function AuditPage() {
  const { t } = useI18n();
  const { may } = useMe();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const setSearch = (patch: Partial<AuditSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true, resetScroll: false });
  const range = search.range ?? "all";
  const { from } = useAnchoredRange(range);
  const filters = { actor_id: search.actor, action: search.action, resource: search.resource, from };
  const list = useInfiniteQuery({
    ...listAuditLogsInfiniteOptions({ query: filters }),
    ...cursorPaging(filters),
    refetchOnWindowFocus: false,
  });
  const users = useQuery({ ...listUsersOptions(), enabled: may("listUsers") });
  const rows = list.data?.pages.flatMap((page) => page.items);
  const filtered = Boolean(search.actor || search.action || search.resource || from);
  const exporter = useAction(
    {
      meta: { invalidates: false },
      mutationFn: async (_: void) => {
        const { data, response } = await exportAuditLogs({ query: filters, parseAs: "text", throwOnError: true });
        return { csv: data, truncated: response.headers.get("X-Truncated") === "true" };
      },
      onSuccess: ({ csv, truncated }) => {
        downloadText(`audit-log-${new Date().toISOString().slice(0, 10)}.csv`, csv, "text/csv");
        if (truncated) toast.warning(t.audit.exportTruncated);
      },
    },
    "toast",
  );

  const columns: Column<AuditLog>[] = [
    { id: "time", header: t.audit.time, width: 10, rank: 1, cell: (entry) => <Moment value={entry.created_at} className="text-fg-muted" /> },
    { id: "actor", header: t.audit.actor, width: 14, rank: 1, cell: (entry) => <ActorCell actor={entry.actor} /> },
    {
      id: "action",
      header: t.audit.action,
      primary: true,
      cell: (entry) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{actionLabel(t, entry.action)}</span>
          {placeOf(entry) ? <span className="truncate text-xs text-fg-muted">{placeOf(entry)}</span> : null}
        </span>
      ),
    },
    {
      id: "resource",
      header: t.audit.resource,
      width: 22,
      rank: 1,
      cell: (entry) => <ResourceCell entry={entry} />,
    },
  ];

  return (
    <Page>
      <PageHeader
        title={t.nav.audit}
        description={t.audit.description}
        actions={
          <Button onClick={() => exporter.run()} pending={exporter.isPending}>
            <Download />
            {t.audit.exportCsv}
          </Button>
        }
      />
      <FilterBar
        search={
          <SearchBox
            value={search.resource ?? ""}
            onCommit={(resource) => setSearch({ resource: resource || undefined })}
            label={t.audit.resourceFilter}
            placeholder={t.audit.resourcePlaceholder}
          />
        }
        range={
          <Select
            aria-label={t.time.range}
            value={range}
            onValueChange={(next) => setSearch({ range: next === "all" ? undefined : next })}
            options={timeRanges.map((value) => ({ value, label: timeRangeLabel(t, value) }))}
            className="w-44"
          />
        }
        onClear={filtered ? () => setSearch({ actor: undefined, action: undefined, resource: undefined }) : undefined}
      >
        <PickFilter
          label={t.audit.action}
          value={search.action}
          onChange={(action) => setSearch({ action })}
          options={zAuditAction.options.map((action) => ({ value: action as string, label: t.audit.actions[action] }))}
        />
        {users.data ? (
          <PickFilter
            label={t.audit.actor}
            value={search.actor}
            onChange={(actor) => setSearch({ actor })}
            options={users.data.items.map((user) => ({ value: user.id, label: user.name || user.email }))}
          />
        ) : null}
      </FilterBar>
      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={t.nav.audit}
          columns={columns}
          rows={rows}
          getRowId={(entry) => entry.id}
          loading={list.isPending}
          rowLink={(entry) => ({ to: ".", search: (previous) => ({ ...previous, entry: entry.id }) })}
          isRowActive={(entry) => entry.id === search.entry}
          empty={{ icon: History, title: filtered ? t.audit.filteredTitle : t.audit.emptyTitle }}
        />
      )}
      <LoadMore list={list} />
      <AuditSheet entryId={search.entry} loaded={rows} onClose={() => setSearch({ entry: undefined })} />
    </Page>
  );
}

/** The entry named in the URL: from the loaded pages when it is there, else fetched, so a link opens it from any page of the log. */
function AuditSheet({ entryId, loaded, onClose }: { entryId: string | undefined; loaded: AuditLog[] | undefined; onClose: () => void }) {
  const { t } = useI18n();
  const shown = useLastShown(entryId);
  const listed = loaded?.find((entry) => entry.id === shown);
  const query = useQuery({ ...getAuditLogOptions({ path: { auditLogID: shown ?? "" } }), enabled: entryId !== undefined && listed === undefined });
  const entry = listed ?? query.data;
  const gone = query.error instanceof ApiError && query.error.code === "not_found";

  return (
    <Sheet
      open={entryId !== undefined}
      onOpenChange={(open) => !open && onClose()}
      title={entry ? actionLabel(t, entry.action) : t.audit.entry}
      description={entry?.resource_name}
    >
      {entry ? <AuditEntry entry={entry} /> : <SheetPlaceholder query={query} gone={gone} />}
    </Sheet>
  );
}

function AuditEntry({ entry }: { entry: AuditLog }) {
  const { t } = useI18n();
  const details = entry.details && Object.keys(entry.details).length > 0 ? JSON.stringify(entry.details, null, 2) : undefined;
  return (
    <SheetBody>
      <DescriptionList
        items={[
          { label: t.audit.time, value: <ExactTime value={entry.created_at} /> },
          {
            label: t.audit.actor,
            value: (
              <span className="grid gap-0.5">
                <ActorCell actor={entry.actor} />
                {entry.actor.email && entry.actor.name ? <span className="text-xs text-fg-muted">{entry.actor.email}</span> : null}
                {entry.actor.id ? <Identifier value={entry.actor.id} name={t.audit.actorId} className="text-xs" /> : null}
              </span>
            ),
          },
          { label: t.audit.actionCode, value: <span className="font-mono text-[13px]">{entry.action}</span> },
          { label: t.audit.resource, value: <Identifier value={entry.resource} name={t.audit.resource} /> },
        ]}
      />
      <SheetSection title={t.audit.details}>
        {details ? <CodeBlock value={details} name={t.audit.details} /> : <Notice>{t.audit.noDetails}</Notice>}
      </SheetSection>
    </SheetBody>
  );
}
