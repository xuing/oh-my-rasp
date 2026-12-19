import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Download, History } from "lucide-react";
import { actorName } from "@/api/actor";
import { listAuditLogsInfiniteOptions, listUsersOptions } from "@/api/gen/@tanstack/react-query.gen";
import { exportAuditLogs } from "@/api/gen/sdk.gen";
import type { Actor, AuditLog } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { useI18n } from "@/i18n";
import { LoadMore } from "@/ui/load-more";
import { downloadText } from "@/lib/download";
import { timeRangeLabel, timeRanges, useAnchoredRange } from "@/lib/time-range";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { DescriptionList, Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Select } from "@/ui/select";
import { Sheet } from "@/ui/sheet";
import { EmptyState, ErrorState, Notice } from "@/ui/states";
import { CodeBlock, Identifier } from "@/ui/text";
import { DateTime, RelativeTime } from "@/ui/time";
import { useAction } from "@/api/use-action";
import type { AuditSearch } from "./search";
import { useLastShown } from "@/ui/overlay";

const route = getRouteApi("/_app/admin/audit");
const anyone = "*";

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
  const { can } = useMe();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const setSearch = (patch: Partial<AuditSearch>) => void navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });
  const range = search.range ?? "all";
  const { from } = useAnchoredRange(range);
  const filters = { actor_id: search.actor, action: search.action, resource: search.resource, from };
  const list = useInfiniteQuery({
    ...listAuditLogsInfiniteOptions({ query: filters }),
    ...cursorPaging(filters),
    refetchOnWindowFocus: false,
  });
  const users = useQuery({ ...listUsersOptions(), enabled: can("users:read") });
  const rows = list.data?.pages.flatMap((page) => page.items);
  const selected = rows?.find((entry) => entry.id === search.entry);
  const selectedShown = useLastShown(selected);
  const filtered = Boolean(search.actor || search.action || search.resource || from);
  const exporter = useAction(
    {
      meta: { invalidates: false },
      mutationFn: async (_: void) => (await exportAuditLogs({ query: filters, parseAs: "text", throwOnError: true })).data,
      onSuccess: (csv) => downloadText(`audit-log-${new Date().toISOString().slice(0, 10)}.csv`, csv, "text/csv"),
    },
    "toast",
  );

  const columns: Column<AuditLog>[] = [
    { id: "time", header: t.audit.time, className: "w-36", cell: (entry) => <RelativeTime value={entry.created_at} className="text-fg-muted" /> },
    { id: "actor", header: t.audit.actor, className: "w-56", cell: (entry) => <ActorCell actor={entry.actor} /> },
    {
      id: "action",
      header: t.audit.action,
      className: "w-56",
      primary: true,
      cell: (entry) => <span className="block truncate font-mono text-[13px]">{entry.action}</span>,
    },
    {
      id: "resource",
      header: t.audit.resource,
      hideBelow: "md",
      cell: (entry) => <span className="block truncate font-mono text-[13px] text-fg-muted">{entry.resource}</span>,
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
      <div className="flex flex-wrap items-center gap-2">
        {users.data ? (
          <Select
            aria-label={t.audit.actor}
            value={search.actor ?? anyone}
            onValueChange={(actor) => setSearch({ actor: actor === anyone ? undefined : actor })}
            options={[{ value: anyone, label: t.audit.anyActor }, ...users.data.items.map((user) => ({ value: user.id, label: user.name, hint: user.email }))]}
            className="w-52"
          />
        ) : null}
        <SearchBox
          value={search.action ?? ""}
          onCommit={(action) => setSearch({ action: action || undefined })}
          label={t.audit.actionFilter}
          placeholder={t.audit.actionPlaceholder}
          className="sm:w-60"
        />
        <SearchBox
          value={search.resource ?? ""}
          onCommit={(resource) => setSearch({ resource: resource || undefined })}
          label={t.audit.resourceFilter}
          placeholder={t.audit.resourcePlaceholder}
          className="sm:w-60"
        />
        <Select
          aria-label={t.time.range}
          value={range}
          onValueChange={(next) => setSearch({ range: next === "all" ? undefined : next })}
          options={timeRanges.map((value) => ({ value, label: timeRangeLabel(t, value) }))}
          className="w-44"
        />
      </div>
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
          empty={<EmptyState icon={History} title={filtered ? t.audit.filteredTitle : t.audit.emptyTitle} />}
        />
      )}
      <LoadMore list={list} />
      <Sheet open={Boolean(selected)} onOpenChange={(open) => !open && setSearch({ entry: undefined })} title={selectedShown?.action ?? ""}>
        {selectedShown ? <AuditEntry entry={selectedShown} /> : null}
      </Sheet>
    </Page>
  );
}

function AuditEntry({ entry }: { entry: AuditLog }) {
  const { t } = useI18n();
  const details = entry.details && Object.keys(entry.details).length > 0 ? JSON.stringify(entry.details, null, 2) : undefined;
  return (
    <div className="grid gap-5 p-5">
      <DescriptionList
        items={[
          { label: t.audit.time, value: <DateTime value={entry.created_at} /> },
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
          { label: t.audit.action, value: <span className="font-mono text-[13px]">{entry.action}</span> },
          { label: t.audit.resource, value: <Identifier value={entry.resource} name={t.audit.resource} /> },
        ]}
      />
      <section className="grid gap-2">
        <h3 className="text-sm font-medium">{t.audit.details}</h3>
        {details ? <CodeBlock value={details} name={t.audit.details} /> : <Notice>{t.audit.noDetails}</Notice>}
      </section>
    </div>
  );
}
