import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { ArrowRight, CircleCheck } from "lucide-react";
import { z } from "zod";
import { getOverviewAnalyticsQueryKey } from "@/api/gen/@tanstack/react-query.gen";
import { getOverviewAnalytics } from "@/api/gen/sdk.gen";
import type { AttackCounts, AttackTrendPoint, Overview, TimeBucket } from "@/api/gen/types.gen";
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
import { eventSeverities, SeverityBadge } from "../events/presentation";

export const overviewRanges = ["24h", "7d", "30d"] as const;
export const overviewSearch = z.object({ range: z.enum(overviewRanges).optional().catch(undefined) });
const buckets: Record<(typeof overviewRanges)[number], TimeBucket> = { "24h": "hour", "7d": "hour", "30d": "day" };

const route = getRouteApi("/_app/apps/$appId/overview");

export function OverviewPage() {
  const { t } = useI18n();
  const { range: chosen } = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const range = chosen ?? "24h";
  const scope = { query: { application_id: app.id, environment_id: environmentId, bucket: buckets[range] } };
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
      ) : query.data ? (
        <div className={cn("grid gap-4 transition-opacity", query.isPlaceholderData && "opacity-60")}>
          <Headline overview={query.data} />
          <Activity overview={query.data} />
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title={t.overview.bySeverity}>
              <BarList
                label={t.overview.bySeverity}
                empty={t.overview.noAttacks}
                rows={eventSeverities.map((severity) => ({
                  key: severity,
                  label: <SeverityBadge severity={severity} />,
                  value: query.data.attacks_by_severity[severity],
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
                  label: <ThreatsLink filter={{ hook: key }}>{key}</ThreatsLink>,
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
                  label: <ThreatsLink filter={{ algorithm: key }}>{key}</ThreatsLink>,
                }))}
              />
            </Panel>
          </div>
          <FleetHealth overview={query.data} />
        </div>
      ) : (
        <div className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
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

/** The rankings count attacks over the chosen period, so the list they open keeps both. */
function ThreatsLink({ filter, children }: { filter: { hook?: string; algorithm?: string }; children: string }) {
  const { app } = useAppScope();
  return (
    <Link
      to="/apps/$appId/threats"
      params={{ appId: app.id }}
      search={(previous) => ({ env: previous.env, range: previous.range, type: ["attack"], ...filter })}
      className="font-mono text-[13px] text-fg underline-offset-2 hover:text-accent-text hover:underline"
    >
      {children}
    </Link>
  );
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
  const { attacks, previous_attacks: previous, fleet } = overview;
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatTile label={t.overview.attacks} value={fmt.number(attacks.total)} delta={change(attacks.total, previous.total, t, fmt)} />
      <StatTile
        label={t.overview.blockedShare}
        value={attacks.total > 0 ? fmt.percent(attacks.blocked / attacks.total, 0) : "—"}
        detail={t.overview.ofAttacks(fmt.number(attacks.total))}
      />
      <StatTile label={t.overview.instancesOnline} value={`${fmt.number(fleet.online)} / ${fmt.number(fleet.total)}`} />
      <StatTile label={t.overview.errors} value={fmt.number(overview.errors)} detail={t.overview.errorsHint} />
    </div>
  );
}

const notBlocked = (counts: AttackCounts | AttackTrendPoint) => counts.total - counts.blocked;

function Activity({ overview }: { overview: Overview }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const { table, toggle } = useChartView();
  const hourly = overview.window.bucket !== "day";
  const title = hourly ? t.overview.activityHour : t.overview.activityDay;
  const series: ColumnSeries<AttackTrendPoint>[] = [
    { key: "blocked", label: t.overview.blocked, value: (point) => point.blocked, fill: "fill-chart-emphasis", swatch: "bg-chart-emphasis" },
    { key: "other", label: t.overview.notBlocked, value: notBlocked, fill: "fill-chart-context", swatch: "bg-chart-context" },
  ];
  const xLabel = (point: AttackTrendPoint) => (hourly ? fmt.time(point.bucket_start) : fmt.date(point.bucket_start));
  const xTitle = (point: AttackTrendPoint) => (hourly ? fmt.dateTime(point.bucket_start) : fmt.date(point.bucket_start));
  return (
    <Panel
      title={title}
      actions={
        <div className="flex items-center gap-1">
          {toggle}
          <Button size="sm" variant="ghost" asChild>
            <Link to="/apps/$appId/threats" params={{ appId: app.id }} search={(previous) => ({ env: previous.env, range: previous.range, type: ["attack"] })}>
              {t.overview.viewThreats}
              <ArrowRight />
            </Link>
          </Button>
        </div>
      }
    >
      {table ? (
        <ColumnTable rows={overview.attack_trend} series={series} xTitle={xTitle} label={title} />
      ) : (
        <ColumnChart rows={overview.attack_trend} series={series} xLabel={xLabel} xTitle={xTitle} label={title} />
      )}
    </Panel>
  );
}

function FleetHealth({ overview }: { overview: Overview }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const { fleet } = overview;
  const problems: {
    key: string;
    label: string;
    count: number;
    search: { status?: "offline"; version?: AgentVersionStatus[]; policy?: AgentPolicyStatus[] };
  }[] = [
    { key: "offline", label: t.overview.offline, count: fleet.offline, search: { status: "offline" } },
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
        <ul className="grid gap-2 sm:grid-cols-3">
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
