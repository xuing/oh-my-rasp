import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { z } from "zod";
import { getObservabilityAnalyticsQueryKey, listAgentsOptions, listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import { getObservabilityAnalytics } from "@/api/gen/sdk.gen";
import type { AgentOverhead, HookLatency, PolicyPerformance, RuleOverhead } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { timeRangeLabel, windowStart } from "@/lib/time-range";
import { useAppScope } from "@/shell/app-scope";
import { MeterCell } from "@/ui/charts/meter-cell";
import { type Column, DataTable } from "@/ui/data-table";
import { Page, PageHeader, Panel } from "@/ui/page";
import { Select } from "@/ui/select";
import { ErrorState, Notice } from "@/ui/states";

export const observabilityRanges = ["1h", "24h", "7d", "30d"] as const;
export const observabilitySearch = z.object({ range: z.enum(observabilityRanges).optional().catch(undefined) });

const route = getRouteApi("/_app/apps/$appId/observability");

type Dataset<T> = { available: boolean; items: T[] };

export function ObservabilityPage() {
  const { t } = useI18n();
  const { range: chosen } = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const range = chosen ?? "24h";
  const scope = { query: { application_id: app.id, environment_id: environmentId } };
  // The key names the range, not an instant: the window starts when each fetch runs, so the minute refresh keeps
  // covering the latest period instead of growing from when the page was opened.
  const query = useQuery({
    queryKey: [...getObservabilityAnalyticsQueryKey(scope), range] as const,
    queryFn: async ({ signal }) => (await getObservabilityAnalytics({ query: { ...scope.query, from: windowStart(range) }, signal, throwOnError: true })).data,
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });
  const report = query.data;

  return (
    <Page>
      <PageHeader
        title={t.nav.observability}
        description={t.observability.description}
        actions={
          <Select
            aria-label={t.time.range}
            className="w-auto"
            value={range}
            options={observabilityRanges.map((value) => ({ value, label: timeRangeLabel(t, value) }))}
            onValueChange={(value) => void navigate({ search: (previous) => ({ ...previous, range: value === "24h" ? undefined : value }), replace: true })}
          />
        }
      />
      {query.isLoadingError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className={cn("grid gap-4 transition-opacity", query.isPlaceholderData && "opacity-60")}>
          <Section title={t.observability.latency} description={t.observability.latencyHint} dataset={report?.detection_latency}>
            {(items) => <LatencyTable items={items} />}
          </Section>
          <Section title={t.observability.ruleCost} description={t.observability.ruleCostHint} dataset={report?.rule_overhead}>
            {(items) => <RuleCostTable items={items} />}
          </Section>
          <Section
            title={t.observability.agentOverhead}
            description={t.observability.performanceHint}
            dataset={report?.agent_overhead}
            empty={t.observability.performanceEmpty}
          >
            {(items) => <AgentOverheadTable items={items} />}
          </Section>
          <Section
            title={t.observability.policyPerformance}
            description={t.observability.performanceHint}
            dataset={report?.policy_performance}
            empty={t.observability.performanceEmpty}
          >
            {(items) => <PolicyPerformanceTable items={items} />}
          </Section>
        </div>
      )}
    </Page>
  );
}

function Section<T>({
  title,
  description,
  dataset,
  empty,
  children,
}: {
  title: string;
  description: string;
  dataset: Dataset<T> | undefined;
  empty?: string;
  children: (items: T[] | undefined) => ReactNode;
}) {
  const { t } = useI18n();
  return (
    <Panel title={title} description={description} flush={dataset?.available !== false && (dataset?.items.length ?? 1) > 0}>
      {dataset === undefined ? (
        children(undefined)
      ) : !dataset.available ? (
        <Notice tone="warn">{t.observability.unavailable}</Notice>
      ) : dataset.items.length === 0 ? (
        <p className="py-4 text-center text-sm text-fg-subtle">{empty ?? t.observability.noSamples}</p>
      ) : (
        children(dataset.items)
      )}
    </Panel>
  );
}

const mono = "font-mono text-[13px]";
const largest = <T,>(items: readonly T[], value: (item: T) => number) => Math.max(0, ...items.map(value));

function LatencyTable({ items }: { items: HookLatency[] | undefined }) {
  const { t, fmt } = useI18n();
  const rows = items?.toSorted((a, b) => b.p95_latency_us - a.p95_latency_us);
  const max = largest(rows ?? [], (row) => row.p95_latency_us);
  const columns: Column<HookLatency>[] = [
    {
      id: "hook",
      header: t.observability.hook,
      primary: true,
      cell: (row) => (row.hook ? <span className={mono}>{row.hook}</span> : <span className="text-fg-muted">{t.observability.noHook}</span>),
    },
    {
      id: "samples",
      header: t.observability.samples,
      align: "right",
      width: 7.5,
      rank: 2,
      cell: (row) => <span className="tnum">{fmt.number(row.samples)}</span>,
    },
    {
      id: "p50",
      header: t.observability.p50,
      align: "right",
      width: 6.5,
      rank: 1,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.p50_latency_us))}</span>,
    },
    {
      id: "p95",
      header: t.observability.p95,
      width: 18,
      rank: 1,
      named: true,
      cell: (row) => (
        <MeterCell value={row.p95_latency_us} max={max}>
          {measured(row.samples, fmt.duration(row.p95_latency_us))}
        </MeterCell>
      ),
    },
    {
      id: "max",
      header: t.observability.max,
      align: "right",
      width: 6.5,
      rank: 3,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.max_latency_us))}</span>,
    },
  ];
  return <DataTable label={t.observability.latency} columns={columns} rows={rows} loading={items === undefined} getRowId={(row) => row.hook} />;
}

/** A value measured over `count` samples or executions: with none it was never measured, which reads "—", not zero. */
const measured = (count: number, value: ReactNode) => (count > 0 ? value : <span className="text-fg-subtle">—</span>);

const totalTime = (row: RuleOverhead) => row.executions * row.average_latency_us;

function RuleCostTable({ items }: { items: RuleOverhead[] | undefined }) {
  const { t, fmt } = useI18n();
  const rows = items?.toSorted((a, b) => totalTime(b) - totalTime(a));
  const max = largest(rows ?? [], totalTime);
  const columns: Column<RuleOverhead>[] = [
    {
      id: "algorithm",
      header: t.observability.algorithm,
      primary: true,
      cell: (row) => (
        <span className="grid min-w-0">
          <span className={cn(mono, "truncate")}>{row.algorithm}</span>
          <span className="truncate text-xs text-fg-subtle">
            {[row.hook, row.policy_name && `${row.policy_name} v${row.policy_version ?? "?"}`].filter(Boolean).join(" · ")}
          </span>
        </span>
      ),
    },
    {
      id: "executions",
      header: t.observability.executions,
      align: "right",
      width: 7.5,
      rank: 2,
      cell: (row) => <span className="tnum">{fmt.number(row.executions)}</span>,
    },
    {
      id: "blocked",
      header: t.observability.blocked,
      align: "right",
      width: 6.5,
      rank: 3,
      cell: (row) => <span className="tnum">{fmt.number(row.blocked)}</span>,
    },
    {
      id: "average",
      header: t.observability.average,
      align: "right",
      width: 6.5,
      rank: 1,
      cell: (row) => <span className="tnum">{measured(row.executions, fmt.duration(row.average_latency_us))}</span>,
    },
    {
      id: "total",
      header: t.observability.totalTime,
      width: 18,
      rank: 1,
      named: true,
      cell: (row) => (
        <MeterCell value={totalTime(row)} max={max}>
          {measured(row.executions, fmt.duration(totalTime(row)))}
        </MeterCell>
      ),
    },
  ];
  return (
    <DataTable
      label={t.observability.ruleCost}
      columns={columns}
      rows={rows}
      loading={items === undefined}
      getRowId={(row) => [row.hook, row.algorithm, row.policy_id ?? "", row.policy_version ?? ""].join("\u0000")}
    />
  );
}

const cpu = (fmt: ReturnType<typeof useI18n>["fmt"], points: number) => fmt.percent(points / 100, 1);

function AgentOverheadTable({ items }: { items: AgentOverhead[] | undefined }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const agents = useQuery({ ...listAgentsOptions({ query: { application_id: app.id, ignored: true, limit: 500 } }), enabled: Boolean(items?.length) });
  const names = new Map(agents.data?.items.map((agent) => [agent.id, agent.alias || agent.hostname]));
  const rows = items?.toSorted((a, b) => b.cpu_overhead_pct - a.cpu_overhead_pct);
  const max = largest(rows ?? [], (row) => row.cpu_overhead_pct);
  const columns: Column<AgentOverhead>[] = [
    {
      id: "instance",
      header: t.observability.instance,
      primary: true,
      cell: (row) => (
        <Link
          to="/apps/$appId/instances"
          params={{ appId: app.id }}
          search={(previous) => ({ env: previous.env, agent: row.agent_id })}
          className="block truncate font-medium text-accent-text underline-offset-2 hover:underline"
        >
          {names.get(row.agent_id) ?? <span className={mono}>{row.agent_id.slice(0, 12)}</span>}
        </Link>
      ),
    },
    {
      id: "samples",
      header: t.observability.samples,
      align: "right",
      width: 6.5,
      rank: 3,
      cell: (row) => <span className="tnum">{fmt.number(row.samples)}</span>,
    },
    {
      id: "cpu",
      header: t.observability.cpu,
      width: 18,
      rank: 1,
      named: true,
      cell: (row) => (
        <MeterCell value={row.cpu_overhead_pct} max={max}>
          {measured(row.samples, cpu(fmt, row.cpu_overhead_pct))}
        </MeterCell>
      ),
    },
    {
      id: "memory",
      header: t.observability.memory,
      align: "right",
      width: 6.5,
      rank: 1,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.bytes(row.memory_overhead_bytes))}</span>,
    },
    {
      id: "hook",
      header: t.observability.hookP95,
      align: "right",
      width: 6.5,
      rank: 2,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.hook_latency_p95_us))}</span>,
    },
    {
      id: "rule",
      header: t.observability.ruleP95,
      align: "right",
      width: 6.5,
      rank: 2,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.rule_eval_p95_us))}</span>,
    },
  ];
  return <DataTable label={t.observability.agentOverhead} columns={columns} rows={rows} loading={items === undefined} getRowId={(row) => row.agent_id} />;
}

function PolicyPerformanceTable({ items }: { items: PolicyPerformance[] | undefined }) {
  const { t, fmt } = useI18n();
  const policies = useQuery({ ...listPoliciesOptions({ query: { archived: true } }), enabled: Boolean(items?.length) });
  const names = new Map(policies.data?.items.map((policy) => [policy.id, policy.name]));
  const rows = items?.toSorted((a, b) => b.cpu_overhead_pct - a.cpu_overhead_pct);
  const max = largest(rows ?? [], (row) => row.cpu_overhead_pct);
  const columns: Column<PolicyPerformance>[] = [
    {
      id: "policy",
      header: t.observability.policy,
      primary: true,
      cell: (row) => (
        <Link
          to="/policies/$policyId"
          params={{ policyId: row.policy_id }}
          className="block truncate font-medium text-accent-text underline-offset-2 hover:underline"
        >
          {names.get(row.policy_id) ?? <span className={mono}>{row.policy_id.slice(0, 12)}</span>}
          <span className="ml-1.5 font-normal text-fg-subtle">v{row.policy_version}</span>
        </Link>
      ),
    },
    {
      id: "samples",
      header: t.observability.samples,
      align: "right",
      width: 6.5,
      rank: 3,
      cell: (row) => <span className="tnum">{fmt.number(row.samples)}</span>,
    },
    {
      id: "cpu",
      header: t.observability.cpu,
      width: 18,
      rank: 1,
      named: true,
      cell: (row) => (
        <MeterCell value={row.cpu_overhead_pct} max={max}>
          {measured(row.samples, cpu(fmt, row.cpu_overhead_pct))}
        </MeterCell>
      ),
    },
    {
      id: "hook",
      header: t.observability.hookP95,
      align: "right",
      width: 6.5,
      rank: 1,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.hook_latency_p95_us))}</span>,
    },
    {
      id: "rule",
      header: t.observability.ruleP95,
      align: "right",
      width: 6.5,
      rank: 2,
      cell: (row) => <span className="tnum">{measured(row.samples, fmt.duration(row.rule_eval_p95_us))}</span>,
    },
  ];
  return (
    <DataTable
      label={t.observability.policyPerformance}
      columns={columns}
      rows={rows}
      loading={items === undefined}
      getRowId={(row) => `${row.policy_id}:${row.policy_version}`}
    />
  );
}
