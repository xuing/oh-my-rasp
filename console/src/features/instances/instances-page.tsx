import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { Search, Server, Trash2 } from "lucide-react";
import { useState } from "react";
import { deleteAgentsMutation, listAgentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent } from "@/api/gen/types.gen";
import { zAgentPolicyStatus, zAgentVersionStatus } from "@/api/gen/zod.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Switch } from "@/ui/controls";
import { type Column, DataTable } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { FacetFilter } from "@/ui/facet-filter";
import { Page, PageHeader, Panel } from "@/ui/page";
import { Pager } from "@/ui/pager";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { EmptyState, ErrorState } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { ConnectInstance } from "../applications/connect-instance";
import { AgentSheet } from "./agent-sheet";
import { AgentStatus, agentQueries, EffectivePolicyCell } from "./presentation";
import { hasFilters, type InstancesSearch } from "./search";

const route = getRouteApi("/_app/apps/$appId/instances");
const limit = 50;

export function InstancesPage() {
  const { t, fmt } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const queryClient = useQueryClient();
  const { app, environmentId } = useAppScope();
  const canManage = useMe().can("agents:manage");
  const offset = search.offset ?? 0;
  const setSearch = (patch: Partial<InstancesSearch>) => void navigate({ search: (previous) => ({ ...previous, offset: undefined, ...patch }), replace: true });

  const query = useQuery({
    ...listAgentsOptions({
      query: {
        application_id: app.id,
        environment_id: environmentId,
        q: search.q?.trim() || undefined,
        status: search.status,
        version_status: search.version?.length ? search.version : undefined,
        policy_status: search.policy?.length ? search.policy : undefined,
        ignored: search.ignored || undefined,
        limit,
        offset,
      },
    }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [removing, setRemoving] = useState<string[] | null>(null);
  const remove = useMutation({
    ...deleteAgentsMutation(),
    onSuccess: (report) => {
      toast.success(t.instances.deleted(report.ids.length));
      setSelected(new Set());
      void invalidateOperations(queryClient, agentQueries);
    },
  });

  const environmentName = (id: string) => app.environments.find((environment) => environment.id === id)?.name ?? id;
  const columns: Column<Agent>[] = [
    {
      id: "instance",
      header: t.instances.instance,
      cell: (agent) => (
        <Link
          to="."
          search={(previous) => ({ ...previous, agent: agent.id })}
          className="grid min-w-0 gap-0.5 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
        >
          <span className="flex items-center gap-2 truncate font-medium text-fg">
            {agent.display_name}
            {agent.ignored_at ? <Badge>{t.instances.ignoredBadge}</Badge> : null}
          </span>
          <span className="truncate text-xs text-fg-subtle">
            {[agent.alias ? agent.hostname : null, environmentId ? null : environmentName(agent.environment_id)].filter(Boolean).join(" · ")}
          </span>
        </Link>
      ),
    },
    { id: "status", header: t.instances.status, className: "w-36", cell: (agent) => <AgentStatus agent={agent} /> },
    {
      id: "version",
      header: t.instances.version,
      className: "w-40",
      hideBelow: "md",
      cell: (agent) => (
        <span className="flex items-center gap-2">
          <span className="truncate font-mono text-[13px]">{agent.version}</span>
          {agent.version_status === "outdated" ? <Badge tone="warn">{t.agents.versionStatus.outdated}</Badge> : null}
        </span>
      ),
    },
    { id: "policy", header: t.instances.policy, className: "w-72", hideBelow: "lg", cell: (agent) => <EffectivePolicyCell agent={agent} /> },
  ];

  const total = query.data?.total ?? 0;
  const filtered = hasFilters(search);
  const firstRun = query.isSuccess && total === 0 && !filtered && !search.ignored;

  return (
    <Page>
      <PageHeader
        title={t.nav.instances}
        description={t.instances.description}
        meta={query.data ? t.shell.fleetOnline(fmt.number(app.fleet.online), fmt.number(app.fleet.total)) : undefined}
      />
      {firstRun ? (
        <Panel title={t.connect.title} description={t.instances.emptyBody}>
          <ConnectInstance app={app} />
        </Panel>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} placeholder={t.instances.searchPlaceholder} />
            <Segmented
              label={t.instances.status}
              value={search.status ?? "all"}
              onValueChange={(value) => setSearch({ status: value === "all" ? undefined : value })}
              options={[
                { value: "all", label: t.common.all },
                { value: "online", label: t.agents.status.online },
                { value: "offline", label: t.agents.status.offline },
              ]}
            />
            <FacetFilter
              label={t.instances.version}
              options={zAgentVersionStatus.options.map((value) => ({ value, label: t.agents.versionStatus[value] }))}
              selected={search.version ?? []}
              onChange={(next) => setSearch({ version: next.length ? next : undefined })}
            />
            <FacetFilter
              label={t.instances.policy}
              options={zAgentPolicyStatus.options.map((value) => ({ value, label: t.agents.policyStatus[value] }))}
              selected={search.policy ?? []}
              onChange={(next) => setSearch({ policy: next.length ? next : undefined })}
            />
            <label className="flex items-center gap-2 px-1 text-sm text-fg-muted">
              <Switch checked={search.ignored ?? false} onCheckedChange={(ignored) => setSearch({ ignored: ignored || undefined })} />
              {t.instances.showIgnored}
            </label>
            {canManage && selected.size > 0 ? (
              <div className="ml-auto flex items-center gap-2">
                <span className="text-sm text-fg-muted">{t.common.selected(selected.size)}</span>
                <Button size="sm" variant="danger" onClick={() => setRemoving([...selected])}>
                  <Trash2 />
                  {t.instances.delete}
                </Button>
              </div>
            ) : null}
          </div>
          {query.isError ? (
            <ErrorState error={query.error} onRetry={() => void query.refetch()} />
          ) : (
            <DataTable
              label={t.nav.instances}
              columns={columns}
              rows={query.data?.items}
              getRowId={(agent) => agent.id}
              loading={query.isPending}
              onRowClick={(agent) => void navigate({ search: (previous) => ({ ...previous, agent: agent.id }) })}
              isRowActive={(agent) => agent.id === search.agent}
              selection={canManage ? { selected, onChange: setSelected } : undefined}
              empty={
                <EmptyState
                  icon={filtered ? Search : Server}
                  title={filtered ? t.instances.filteredTitle : t.instances.emptyTitle}
                  action={
                    filtered ? (
                      <Button onClick={() => setSearch({ q: undefined, status: undefined, version: undefined, policy: undefined })}>
                        {t.common.clearFilters}
                      </Button>
                    ) : undefined
                  }
                />
              }
            />
          )}
          <Pager offset={offset} limit={limit} total={total} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
        </>
      )}
      <AgentSheet agentId={search.agent} onClose={() => void navigate({ search: (previous) => ({ ...previous, agent: undefined }) })} />
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={t.instances.deleteTitle(removing?.length ?? 0)}
        description={t.instances.deleteBody}
        confirmLabel={t.instances.delete}
        onConfirm={() => remove.mutateAsync({ body: { ids: removing ?? [] } })}
      />
    </Page>
  );
}
