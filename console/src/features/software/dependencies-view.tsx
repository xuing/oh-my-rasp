import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi, linkOptions } from "@tanstack/react-router";
import { Download, Package, Search } from "lucide-react";
import { getDependencySummaryOptions, listDependenciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import { exportDependencies } from "@/api/gen/sdk.gen";
import type { Dependency } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { downloadText } from "@/lib/download";
import { useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { StatTile } from "@/ui/charts/stat-tile";
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { Pager } from "@/ui/pager";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { EmptyState, ErrorState, Skeleton } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { DependencySheet } from "./dependency-sheet";
import { FixedIn, VulnerabilitySummary } from "./presentation";
import { clearedFilters, dependencyFilters, hasDependencyFilters, type SoftwareSearch } from "./search";
import { PickFilter } from "@/ui/facet-filter";
import { FilterBar } from "@/ui/filter-bar";

const route = getRouteApi("/_app/apps/$appId/software");
const limit = 50;
const severities = ["critical", "high", "medium", "low"] as const;

/** The whole list the filters match, not the page on screen. */
export function ExportDependencies() {
  const { t } = useI18n();
  const search = route.useSearch();
  const { app, environmentId } = useAppScope();
  const exporter = useAction(
    {
      meta: { invalidates: false },
      mutationFn: async (_: void) =>
        (
          await exportDependencies({
            query: dependencyFilters(search, { application_id: app.id, environment_id: environmentId }),
            parseAs: "text",
            throwOnError: true,
          })
        ).data,
      onSuccess: (csv) => downloadText(`${app.name.replace(/[^\w.-]+/g, "-")}-dependencies-${new Date().toISOString().slice(0, 10)}.csv`, csv, "text/csv"),
    },
    "toast",
  );
  return (
    <Button onClick={() => exporter.run()} pending={exporter.isPending}>
      <Download />
      {t.software.exportCsv}
    </Button>
  );
}

export function DependenciesView() {
  const { t, fmt } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const scope = { application_id: app.id, environment_id: environmentId };
  const offset = search.offset ?? 0;
  const setSearch = (patch: Partial<SoftwareSearch>) =>
    navigate({ search: (previous) => ({ ...previous, offset: undefined, ...patch }), replace: true, resetScroll: "offset" in patch });

  const filters = dependencyFilters(search, scope);
  const summary = useQuery({ ...getDependencySummaryOptions({ query: scope }), placeholderData: keepPreviousData });
  const list = useQuery({ ...listDependenciesOptions({ query: { ...filters, limit, offset } }), placeholderData: keepPreviousData });
  const filtered = hasDependencyFilters(search);
  const narrowed = (filter: Partial<SoftwareSearch>) =>
    linkOptions({ to: ".", search: (previous) => ({ ...previous, ...clearedFilters, ...filter }), replace: true, resetScroll: false });
  const totals = summary.data;
  const nothingReported = totals?.dependency_count === 0;
  const columns: Column<Dependency>[] = [
    {
      id: "package",
      header: t.software.package,
      primary: true,
      cell: (dependency) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">{dependency.name}</span>
          {dependency.package_path ? (
            <span title={dependency.package_path} className="truncate font-mono text-xs text-fg-subtle">
              {dependency.package_path}
            </span>
          ) : null}
        </span>
      ),
    },
    {
      id: "version",
      header: t.software.version,
      width: 9,
      rank: 2,
      cell: (dependency) => <span className="truncate font-mono text-[13px]">{dependency.version}</span>,
    },
    {
      id: "ecosystem",
      header: t.software.ecosystem,
      width: 7,
      rank: 3,
      cell: (dependency) => <Badge tone="outline">{dependency.ecosystem}</Badge>,
    },
    { id: "vulnerabilities", header: t.software.vulnerabilities, width: 16, rank: 1, cell: (dependency) => <VulnerabilitySummary dependency={dependency} /> },
    { id: "fixed", header: t.software.fixedIn, width: 9, rank: 1, named: true, cell: (dependency) => <FixedIn dependency={dependency} /> },
    {
      id: "seen",
      header: t.software.lastSeen,
      align: "right",
      width: timeWidth,
      rank: 3,
      cell: (dependency) => <RelativeTime value={dependency.observed_at} className="text-fg-muted" />,
    },
  ];

  if (nothingReported && !filtered)
    return <EmptyState icon={Package} title={t.software.dependenciesEmptyTitle} description={t.software.dependenciesEmptyBody} />;

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        {totals ? (
          <>
            <StatTile label={t.software.dependencies} value={fmt.number(totals.dependency_count)} link={narrowed({})} />
            <StatTile
              label={t.software.vulnerable}
              value={fmt.number(totals.vulnerable_count)}
              link={narrowed({ risk: "vulnerable" })}
              detail={totals.dependency_count ? t.software.ofDependencies(fmt.percent(totals.vulnerable_count / totals.dependency_count, 0)) : undefined}
            />
            <StatTile
              label={t.software.exploited}
              value={fmt.number(totals.known_exploited_count)}
              detail={t.software.exploitedHint}
              link={narrowed({ risk: "exploited" })}
            />
            <StatTile
              label={t.events.severity.critical}
              value={fmt.number(totals.by_max_severity.critical)}
              detail={t.software.criticalHint}
              link={narrowed({ min_severity: "critical" })}
            />
          </>
        ) : summary.isLoadingError ? (
          <ErrorState error={summary.error} onRetry={() => void summary.refetch()} className="sm:col-span-2 xl:col-span-4" />
        ) : (
          Array.from({ length: 4 }, (_, index) => <Skeleton key={index} className="h-24" />)
        )}
      </div>
      <FilterBar
        search={<SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.software.searchDependencies} />}
        status={
          <Segmented
            label={t.software.risk}
            value={search.risk ?? "all"}
            onValueChange={(risk) => setSearch({ risk: risk === "all" ? undefined : risk })}
            options={[
              { value: "all", label: t.common.all },
              { value: "vulnerable", label: t.software.vulnerable },
              { value: "exploited", label: t.software.exploited },
            ]}
          />
        }
        onClear={filtered ? () => setSearch(clearedFilters) : undefined}
      >
        <PickFilter
          label={t.software.minSeverity}
          value={search.min_severity}
          onChange={(min_severity) => setSearch({ min_severity })}
          options={severities.map((severity) => ({ value: severity, label: t.software.atLeast(t.events.severity[severity]) }))}
        />
        <PickFilter
          label={t.software.ecosystem}
          value={search.ecosystem}
          onChange={(ecosystem) => setSearch({ ecosystem })}
          options={(totals?.by_ecosystem ?? []).map((entry) => ({ value: entry.key, label: entry.key, count: entry.count }))}
        />
      </FilterBar>
      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={t.software.dependencies}
          columns={columns}
          rows={list.data?.items}
          getRowId={(dependency) => dependency.id}
          loading={list.isPending}
          rowLink={(dependency) => ({ to: ".", search: (previous) => ({ ...previous, dependency: dependency.id }) })}
          isRowActive={(dependency) => dependency.id === search.dependency}
          empty={{ icon: Search, title: t.software.filteredTitle, action: <Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button> }}
        />
      )}
      <Pager offset={offset} limit={limit} total={list.data?.total} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
      <DependencySheet
        app={app}
        dependency={list.data?.items.find((dependency) => dependency.id === search.dependency)}
        onClose={() => void navigate({ search: (previous) => ({ ...previous, dependency: undefined }), replace: true, resetScroll: false })}
      />
    </>
  );
}
