import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Search, ShieldCheck } from "lucide-react";
import { listBaselineFindingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { BaselineFinding } from "@/api/gen/types.gen";
import { zBaselineSeverity, zBaselineStatus } from "@/api/gen/zod.gen";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { Pager } from "@/ui/pager";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { FindingSheet } from "./finding-sheet";
import { FindingStatus } from "./presentation";
import { clearedFilters, findingFilters, hasFindingFilters, type SoftwareSearch } from "./search";

const route = getRouteApi("/_app/apps/$appId/software");
const limit = 50;
const anyValue = "*";

export function BaselineView() {
  const { t } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const offset = search.offset ?? 0;
  const setSearch = (patch: Partial<SoftwareSearch>) => void navigate({ search: (previous) => ({ ...previous, offset: undefined, ...patch }), replace: true });
  const list = useQuery({
    ...listBaselineFindingsOptions({ query: { ...findingFilters(search, { application_id: app.id, environment_id: environmentId }), limit, offset } }),
    placeholderData: keepPreviousData,
  });
  const filtered = hasFindingFilters(search);
  const environmentName = (id: string) => app.environments.find((environment) => environment.id === id)?.name ?? id;

  const columns: Column<BaselineFinding>[] = [
    {
      id: "finding",
      header: t.software.finding,
      cell: (finding) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{finding.title}</span>
          <span className="truncate font-mono text-xs text-fg-subtle">{finding.check_id}</span>
        </span>
      ),
    },
    {
      id: "resource",
      header: t.software.resource,
      className: "w-64",
      hideBelow: "lg",
      cell: (finding) => (
        <span title={finding.resource} className="block truncate font-mono text-[13px] text-fg-muted">
          {finding.resource || "—"}
        </span>
      ),
    },
    { id: "severity", header: t.software.minSeverity, className: "w-28", cell: (finding) => <SeverityBadge severity={finding.severity} /> },
    { id: "status", header: t.software.status, className: "w-28", cell: (finding) => <FindingStatus status={finding.status} /> },
    {
      id: "instance",
      header: t.software.instance,
      className: "w-48",
      hideBelow: "md",
      cell: (finding) => (
        <span className="grid min-w-0">
          <span className="truncate">{finding.agent?.display_name ?? finding.agent_id}</span>
          {environmentId ? null : <span className="truncate text-xs text-fg-subtle">{environmentName(finding.environment_id)}</span>}
        </span>
      ),
    },
    {
      id: "observed",
      header: t.software.observed,
      className: "w-28",
      align: "right",
      hideBelow: "md",
      cell: (finding) => <RelativeTime value={finding.observed_at} className="text-fg-muted" />,
    },
  ];

  if (list.isSuccess && list.data.total === 0 && !filtered)
    return <EmptyState icon={ShieldCheck} title={t.software.baselineEmptyTitle} description={t.software.baselineEmptyBody} />;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} placeholder={t.software.searchFindings} />
        <Segmented
          label={t.software.status}
          value={search.status ?? "all"}
          onValueChange={(status) => setSearch({ status: status === "all" ? undefined : status })}
          options={[{ value: "all", label: t.common.all }, ...zBaselineStatus.options.map((status) => ({ value: status, label: t.software.statuses[status] }))]}
        />
        <Select
          aria-label={t.software.minSeverity}
          value={search.severity ?? anyValue}
          onValueChange={(value) => setSearch({ severity: value === anyValue ? undefined : value })}
          options={[
            { value: anyValue, label: t.software.anySeverity },
            ...zBaselineSeverity.options.map((severity) => ({ value: severity, label: t.events.severity[severity] })),
          ]}
          className="w-40"
        />
      </div>
      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={t.software.baseline}
          columns={columns}
          rows={list.data?.items}
          getRowId={(finding) => finding.id}
          loading={list.isPending}
          rowLink={(finding) => ({ to: ".", search: (previous) => ({ ...previous, finding: finding.id }) })}
          isRowActive={(finding) => finding.id === search.finding}
          empty={
            <EmptyState
              icon={Search}
              title={t.software.filteredTitle}
              action={<Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button>}
            />
          }
        />
      )}
      <Pager offset={offset} limit={limit} total={list.data?.total ?? 0} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
      <FindingSheet
        app={app}
        finding={list.data?.items.find((finding) => finding.id === search.finding)}
        onClose={() => void navigate({ search: (previous) => ({ ...previous, finding: undefined }), replace: true })}
      />
    </>
  );
}
