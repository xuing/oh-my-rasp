import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Search, ShieldCheck } from "lucide-react";
import { listBaselineFindingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { BaselineFinding } from "@/api/gen/types.gen";
import { zBaselineSeverity, zBaselineStatus } from "@/api/gen/zod.gen";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { Pager } from "@/ui/pager";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { FindingSheet } from "./finding-sheet";
import { FindingStatus } from "./presentation";
import { clearedFilters, findingFilters, hasFindingFilters, type SoftwareSearch } from "./search";
import { FilterBar } from "@/ui/filter-bar";
import { PickFilter } from "@/ui/facet-filter";

const route = getRouteApi("/_app/apps/$appId/software");
const limit = 50;

export function BaselineView() {
  const { t } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const offset = search.offset ?? 0;
  const setSearch = (patch: Partial<SoftwareSearch>) =>
    navigate({ search: (previous) => ({ ...previous, offset: undefined, ...patch }), replace: true, resetScroll: "offset" in patch });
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
      primary: true,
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
      width: 16,
      rank: 3,
      cell: (finding) => (
        <span title={finding.resource} className="block truncate font-mono text-[13px] text-fg-muted">
          {finding.resource || "—"}
        </span>
      ),
    },
    { id: "severity", header: t.software.minSeverity, width: 7, rank: 1, cell: (finding) => <SeverityBadge severity={finding.severity} /> },
    { id: "status", header: t.software.status, width: 7, rank: 1, cell: (finding) => <FindingStatus status={finding.status} /> },
    {
      id: "instance",
      header: t.software.instance,
      width: 14,
      rank: 2,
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
      align: "right",
      width: timeWidth,
      rank: 3,
      cell: (finding) => <RelativeTime value={finding.observed_at} className="text-fg-muted" />,
    },
  ];

  if (list.isSuccess && list.data.total === 0 && !filtered)
    return <EmptyState icon={ShieldCheck} title={t.software.baselineEmptyTitle} description={t.software.baselineEmptyBody} />;

  return (
    <>
      <FilterBar
        search={<SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.software.searchFindings} />}
        status={
          <Segmented
            label={t.software.status}
            value={search.status ?? "all"}
            onValueChange={(status) => setSearch({ status: status === "all" ? undefined : status })}
            options={[
              { value: "all", label: t.common.all },
              ...zBaselineStatus.options.map((status) => ({ value: status, label: t.software.statuses[status] })),
            ]}
          />
        }
        onClear={filtered ? () => setSearch(clearedFilters) : undefined}
      >
        <PickFilter
          label={t.software.minSeverity}
          value={search.severity}
          onChange={(severity) => setSearch({ severity })}
          options={zBaselineSeverity.options.map((severity) => ({ value: severity, label: t.events.severity[severity] }))}
        />
      </FilterBar>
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
          empty={{ icon: Search, title: t.software.filteredTitle, action: <Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button> }}
        />
      )}
      <Pager offset={offset} limit={limit} total={list.data?.total} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
      <FindingSheet
        app={app}
        finding={list.data?.items.find((finding) => finding.id === search.finding)}
        onClose={() => void navigate({ search: (previous) => ({ ...previous, finding: undefined }), replace: true, resetScroll: false })}
      />
    </>
  );
}
