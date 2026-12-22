import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Search, ShieldCheck } from "lucide-react";
import { listBaselineChecksOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { BaselineCheck } from "@/api/gen/types.gen";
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
import { CheckSheet } from "./check-sheet";
import { CheckCounts } from "./presentation";
import { clearedFilters, checkFilters, hasCheckFilters, type SoftwareSearch } from "./search";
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
  const filters = checkFilters(search, { application_id: app.id, environment_id: environmentId });
  const list = useQuery({
    ...listBaselineChecksOptions({ query: { ...filters, limit, offset } }),
    placeholderData: keepPreviousData,
  });
  const filtered = hasCheckFilters(search);

  const columns: Column<BaselineCheck>[] = [
    {
      id: "check",
      header: t.software.check,
      primary: true,
      min: 20,
      cell: (check) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{check.title}</span>
          <span className="truncate font-mono text-xs text-fg-subtle">{check.check_id}</span>
        </span>
      ),
    },
    { id: "severity", header: t.software.minSeverity, width: 7, rank: 1, cell: (check) => <SeverityBadge severity={check.severity} /> },
    { id: "results", header: t.software.results, width: 16, rank: 1, cell: (check) => <CheckCounts check={check} /> },
    {
      id: "category",
      header: t.software.category,
      width: 11,
      rank: 3,
      cell: (check) => <span className="block truncate text-fg-muted">{check.category}</span>,
    },
    {
      id: "observed",
      header: t.software.observed,
      align: "right",
      width: timeWidth,
      rank: 2,
      cell: (check) => <RelativeTime value={check.observed_at} className="text-fg-muted" />,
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
          getRowId={(check) => check.check_id}
          loading={list.isPending}
          rowLink={(check) => ({ to: ".", search: (previous) => ({ ...previous, check: check.check_id }) })}
          isRowActive={(check) => check.check_id === search.check}
          empty={{ icon: Search, title: t.software.filteredTitle, action: <Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button> }}
        />
      )}
      <Pager offset={offset} limit={limit} total={list.data?.total} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
      <CheckSheet
        app={app}
        check={list.data?.items.find((check) => check.check_id === search.check)}
        filters={filters}
        onClose={() => void navigate({ search: (previous) => ({ ...previous, check: undefined }), replace: true, resetScroll: false })}
      />
    </>
  );
}
