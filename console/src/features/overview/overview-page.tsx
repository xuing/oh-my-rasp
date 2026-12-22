import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, linkOptions } from "@tanstack/react-router";
import { ArrowRight, CircleCheck } from "lucide-react";
import { z } from "zod";
import { getOverviewAnalyticsQueryKey } from "@/api/gen/@tanstack/react-query.gen";
import { getOverviewAnalytics } from "@/api/gen/sdk.gen";
import type { AttackCounts, AttackTrendPoint, Overview } from "@/api/gen/types.gen";
import type { AgentPolicyStatus, AgentVersionStatus } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { timeRangeLabel, windowStart } from "@/lib/time-range";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { BarList } from "@/ui/charts/bar-list";
import { useChartView } from "@/ui/charts/chart-view";
import { ColumnChart, type ColumnSeries, ColumnTable } from "@/ui/charts/column-chart";
import { type Delta, StatTile } from "@/ui/charts/stat-tile";
import { Page, PageHeader, Panel } from "@/ui/page";
import { Select } from "@/ui/select";
import { ErrorState, Skeleton } from "@/ui/states";
import { byDay } from "./days";
import { ConnectInstance } from "../applications/connect-instance";
import { together } from "../policies/coverage";
import { useCoverage } from "../policies/running-policy";
import { eventSeverities, SeverityBadge } from "../events/presentation";
import type { ThreatsSearch } from "../threats/search";

export const overviewRanges = ["24h", "7d", "30d"] as const;
export const overviewSearch = z.object({ range: z.enum(overviewRanges).optional().catch(undefined) });

const route = getRouteApi("/_app/apps/$appId/overview");

export function OverviewPage() {
  const { t } = useI18n();
  const { range: chosen } = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const range = chosen ?? "24h";
  const threats = useThreatsLink();
  const scope = { query: { application_id: app.id, environment_id: environmentId, bucket: "hour" as const } };
  // The key names the range, not an instant: the window starts when each fetch runs, so the minute refresh keeps
  // covering the latest period instead of growing from when the page was opened.
  const query = useQuery({
    queryKey: [...getOverviewAnalyticsQueryKey(scope), range] as const,
    queryFn: async ({ signal }) => (await getOverviewAnalytics({ query: { ...scope.query, from: windowStart(range) }, signal, throwOnError: true })).data,
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });

  return (
    <Page>
      <PageHeader
        title={t.nav.overview}
        description={t.overview.description}
        actions={
          <Select
            aria-label={t.time.range}
            className="w-auto"
            value={range}
            options={overviewRanges.map((value) => ({ value, label: timeRangeLabel(t, value) }))}
            onValueChange={(value) => void navigate({ search: (previous) => ({ ...previous, range: value === "24h" ? undefined : value }), replace: true })}
          />
        }
      />
      {query.isLoadingError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data && query.data.fleet.total === 0 && query.data.attacks.total === 0 ? (
        <Panel title={t.connect.title} description={t.overview.connectBody}>
          <ConnectInstance app={app} environmentId={environmentId} />
        </Panel>
      ) : query.data ? (
        <div className={cn("grid gap-4 transition-opacity", query.isPlaceholderData && "opacity-60")}>
          <Headline overview={query.data} />
          <Activity overview={query.data} hourly={range === "24h"} />
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title={t.overview.bySeverity}>
              <BarList
                label={t.overview.bySeverity}
                empty={t.overview.noAttacks}
                rows={eventSeverities.map((severity) => ({
                  key: severity,
                  label: <SeverityBadge severity={severity} />,
                  value: query.data.attacks_by_severity[severity],
                  link: threats({ severity: [severity] }),
                }))}
              />
            </Panel>
            <Panel title={t.overview.byHook}>
              <BarList
                label={t.overview.byHook}
                empty={t.overview.noAttacks}
                rows={query.data.attacks_by_hook.map(({ key, count }) => ({
                  key,
                  value: count,
                  label: <code className="font-mono text-[13px]">{key}</code>,
                  link: threats({ hook: key }),
                }))}
              />
            </Panel>
            <Panel title={t.overview.byAlgorithm}>
              <BarList
                label={t.overview.byAlgorithm}
                empty={t.overview.noAttacks}
                rows={query.data.attacks_by_algorithm.map(({ key, count }) => ({
                  key,
                  value: count,
                  label: <code className="font-mono text-[13px]">{key}</code>,
                  link: threats({ algorithm: key }),
                }))}
              />
            </Panel>
          </div>
          <FleetHealth overview={query.data} />
        </div>
      ) : (
        <div className="grid gap-4">
          <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            {[0, 1, 2, 3].map((index) => (
              <Skeleton key={index} className="h-28" />
            ))}
          </div>
          <Skeleton className="h-72" />
        </div>
      )}
    </Page>
  );
}

/** The list behind a number on this page: the same application, environment and period, narrowed to what it counts. */
function useThreatsLink() {
  const { app } = useAppScope();
  const { env, range } = route.useSearch();
  return (filter: Omit<ThreatsSearch, "event" | "bin"> = {}) =>
    linkOptions({ to: "/apps/$appId/threats", params: { appId: app.id }, search: { env, range, ...filter } });
}

function change(current: number, previous: number, t: ReturnType<typeof useI18n>["t"], fmt: ReturnType<typeof useI18n>["fmt"]): Delta {
  if (previous === 0) return { text: t.overview.noPrevious, tone: "neutral" };
  if (current === previous) return { text: t.overview.sameAsPrevious, tone: "neutral" };
  const ratio = (current - previous) / previous;
  const text = t.overview.vsPrevious(`${ratio > 0 ? "+" : ""}${fmt.percent(ratio, 0)}`);
  return { text, tone: ratio > 0 ? "worse" : "better" };
}

function Headline({ overview }: { overview: Overview }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const { env } = route.useSearch();
  const threats = useThreatsLink();
  const { attacks, previous_attacks: previous, fleet } = overview;
  return (
    <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
      <StatTile label={t.overview.attacks} value={fmt.number(attacks.total)} link={threats()} delta={change(attacks.total, previous.total, t, fmt)} />
      <StatTile
        label={t.overview.blockedShare}
        value={attacks.total > 0 ? fmt.percent(attacks.blocked / attacks.total, 0) : "—"}
        detail={t.overview.ofAttacks(fmt.number(attacks.total))}
        link={threats({ action: ["blocked"] })}
      />
      <StatTile
        label={t.overview.instancesOnline}
        value={`${fmt.number(fleet.online)} / ${fmt.number(fleet.total)}`}
        link={linkOptions({ to: "/apps/$appId/instances", params: { appId: app.id }, search: { env } })}
      />
      <StatTile label={t.overview.errors} value={fmt.number(overview.errors)} detail={t.overview.errorsHint} link={threats({ type: ["error"] })} />
    </div>
  );
}

const notBlocked = (counts: AttackCounts | AttackTrendPoint) => counts.total - counts.blocked;

function Activity({ overview, hourly }: { overview: Overview; hourly: boolean }) {
  const { t, fmt } = useI18n();
  const navigate = route.useNavigate();
  const threats = useThreatsLink();
  const { table, toggle } = useChartView();
  const points = hourly ? overview.attack_trend : byDay(overview.attack_trend);
  const title = hourly ? t.overview.activityHour : t.overview.activityDay;
  const series: ColumnSeries<AttackTrendPoint>[] = [
    { key: "blocked", label: t.overview.blocked, value: (point) => point.blocked, fill: "fill-chart-emphasis", swatch: "bg-chart-emphasis" },
    { key: "other", label: t.overview.notBlocked, value: notBlocked, fill: "fill-chart-context", swatch: "bg-chart-context" },
  ];
  const xLabel = (point: AttackTrendPoint) => (hourly ? fmt.time(point.bucket_start) : fmt.day(point.bucket_start));
  const xTitle = (point: AttackTrendPoint) => (hourly ? fmt.dateTime(point.bucket_start) : fmt.date(point.bucket_start));
  // A period ends where the next one starts, and the last one ends with the window.
  const open = (point: AttackTrendPoint) => {
    const next = points[points.indexOf(point) + 1];
    void navigate(threats({ range: "custom", from: point.bucket_start, to: next?.bucket_start ?? overview.window.to }));
  };
  return (
    <Panel
      title={title}
      actions={
        <div className="flex items-center gap-1">
          {toggle}
          <Button size="sm" variant="ghost" asChild>
            <Link {...threats()}>
              {t.overview.viewThreats}
              <ArrowRight />
            </Link>
          </Button>
        </div>
      }
    >
      {table ? (
        <ColumnTable rows={points} series={series} xTitle={xTitle} label={title} />
      ) : (
        <ColumnChart rows={points} series={series} xLabel={xLabel} xTitle={xTitle} label={title} onOpen={open} />
      )}
    </Panel>
  );
}

function FleetHealth({ overview }: { overview: Overview }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const { fleet } = overview;
  const coverage = useCoverage(app.id);
  const { env } = route.useSearch();
  const reportingOnly = together(coverage.data?.items.filter((environment) => !env || environment.environment_id === env) ?? []).reportingOnly;
  const problems: {
    key: string;
    label: string;
    count: number;
    search: { status?: "offline"; version?: AgentVersionStatus[]; policy?: AgentPolicyStatus[] };
  }[] = [
    { key: "offline", label: t.overview.offline, count: fleet.offline, search: { status: "offline" } },
    ...(coverage.data ? [{ key: "reporting", label: t.overview.reportingOnly, count: reportingOnly, search: {} }] : []),
    { key: "outdated", label: t.overview.outdated, count: fleet.outdated, search: { version: ["outdated"] } },
    { key: "drift", label: t.overview.drift, count: fleet.drift, search: { policy: ["drift", "refused"] } },
  ];
  const healthy = fleet.total > 0 && problems.every((problem) => problem.count === 0);
  return (
    <Panel title={t.overview.fleet}>
      {fleet.total === 0 ? (
        <p className="text-sm text-fg-subtle">{t.overview.noInstances}</p>
      ) : healthy ? (
        <p className="flex items-center gap-2 text-sm text-fg-muted">
          <CircleCheck className="size-4 text-accent-text" />
          {t.overview.allHealthy}
        </p>
      ) : (
        <ul className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {problems.map((problem) => (
            <li key={problem.key}>
              <Link
                to="/apps/$appId/instances"
                params={{ appId: app.id }}
                search={(previous) => ({ env: previous.env, ...problem.search })}
                className={cn(
                  "flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5 text-sm transition-colors hover:bg-surface-2",
                  problem.count > 0 ? "border-warn/50" : "text-fg-subtle",
                )}
              >
                <span>{problem.label}</span>
                <span className="font-semibold tnum">{fmt.number(problem.count)}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
