import { useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Search, Server, Trash2, Plus } from "lucide-react";
import { deleteAgentsMutation, listAgentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent } from "@/api/gen/types.gen";
import { zAgentPolicyStatus, zAgentVersionStatus } from "@/api/gen/zod.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Switch } from "@/ui/controls";
import { type Column, DataTable, useSelection, useSelectionConfirm } from "@/ui/data-table";
import { ConfirmDialog, Dialog, DialogContent } from "@/ui/dialog";
import { FacetFilter } from "@/ui/facet-filter";
import { Page, PageHeader, Panel } from "@/ui/page";
import { Pager } from "@/ui/pager";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { ErrorState } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { useAction } from "@/api/use-action";
import { idListMax } from "@/api/limits";
import { ConnectInstance } from "../applications/connect-instance";
import { AgentSheet } from "./agent-sheet";
import { AgentMode, AgentStatus, EffectivePolicyCell, VersionStatusBadge } from "./presentation";
import { clearedFilters, hasFilters, type InstancesSearch } from "./search";
import { FilterBar } from "@/ui/filter-bar";
import { HostName } from "@/ui/text";

const route = getRouteApi("/_app/apps/$appId/instances");
const limit = 50;

export function InstancesPage() {
  const { t, fmt } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const { app, environmentId } = useAppScope();
  const deletes = useMe().may("deleteAgents");
  const offset = search.offset ?? 0;
  const setSearch = (patch: Partial<InstancesSearch>) =>
    navigate({ search: (previous) => ({ ...previous, offset: undefined, ...patch }), replace: true, resetScroll: "offset" in patch });

  const filters = {
    application_id: app.id,
    environment_id: environmentId,
    q: search.q?.trim() || undefined,
    status: search.status,
    version_status: search.version?.length ? search.version : undefined,
    policy_status: search.policy?.length ? search.policy : undefined,
    ignored: search.ignored || undefined,
    limit,
    offset,
  };
  const query = useQuery({
    ...listAgentsOptions({ query: filters }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

  const { selection, ids, clear, overflowed } = useSelection(query.data?.items, (agent) => agent.id, idListMax, filters);
  const remove = useAction(
    {
      ...deleteAgentsMutation(),
      onSuccess: (report) => {
        toast.success(t.instances.deleted(report.ids.length));
        clear();
      },
    },
    "inline",
  );
  const removing = useSelectionConfirm(ids, remove.isPending);

  const environmentName = (id: string) => app.environments.find((environment) => environment.id === id)?.name ?? id;
  const columns: Column<Agent>[] = [
    {
      id: "instance",
      header: t.instances.instance,
      primary: true,
      cell: (agent) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="flex items-center gap-2 truncate font-medium text-fg">
            <HostName>{agent.display_name}</HostName>
            {agent.ignored_at ? <Badge>{t.instances.ignoredBadge}</Badge> : null}
          </span>
          {agent.alias ? <HostName className="text-xs text-fg-subtle">{agent.hostname}</HostName> : null}
        </span>
      ),
    },
    ...(environmentId
      ? []
      : [
          {
            id: "environment",
            header: t.instances.environment,
            width: 9,
            rank: 2 as const,
            cell: (agent: Agent) => <span className="block truncate text-fg-muted">{environmentName(agent.environment_id)}</span>,
          },
        ]),
    { id: "status", header: t.instances.status, width: 9, rank: 1, cell: (agent) => <AgentStatus agent={agent} /> },
    { id: "mode", header: t.instances.modeLabel, width: 9.5, rank: 1, cell: (agent) => <AgentMode mode={agent.runtime_state?.mode} /> },
    {
      id: "version",
      header: t.instances.version,
      width: 9,
      rank: 3,
      cell: (agent) => (
        <span className="grid justify-items-start gap-0.5">
          <span className="truncate font-mono text-[13px]">{agent.version}</span>
          {agent.version_status === "outdated" ? <VersionStatusBadge status={agent.version_status} /> : null}
        </span>
      ),
    },
    { id: "policy", header: t.instances.policy, width: 18, rank: 1, cell: (agent) => <EffectivePolicyCell agent={agent} /> },
  ];

  const [connecting, setConnecting] = useState(false);
  const total = query.data?.total ?? 0;
  const filtered = hasFilters(search);
  const emptyByDefault = query.isSuccess && total === 0 && !filtered && !search.ignored;
  // Only an application that never had an agent gets the setup panel: one whose agents are all ignored keeps its
  // toolbar, so the switch that shows them stays in reach.
  const withIgnored = useQuery({
    ...listAgentsOptions({ query: { application_id: app.id, environment_id: environmentId, ignored: true, limit: 1 } }),
    enabled: emptyByDefault,
  });
  const firstRun = emptyByDefault && withIgnored.data?.total === 0;
  const allIgnored = emptyByDefault && (withIgnored.data?.total ?? 0) > 0;

  return (
    <Page>
      <PageHeader
        title={t.nav.instances}
        description={t.instances.description}
        actions={
          firstRun ? null : (
            <Button onClick={() => setConnecting(true)}>
              <Plus />
              {t.connect.title}
            </Button>
          )
        }
      />
      {firstRun ? (
        <Panel title={t.connect.title}>
          <ConnectInstance app={app} />
        </Panel>
      ) : (
        <>
          <FilterBar
            search={<SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.instances.searchPlaceholder} />}
            status={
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
            }
            onClear={filtered ? () => setSearch(clearedFilters) : undefined}
            selection={
              deletes && ids.length > 0 ? (
                <>
                  <span className="text-sm text-fg-muted">{overflowed ? t.common.selectedAtMost(ids.length) : t.common.selected(ids.length)}</span>
                  <Button size="sm" variant="danger" onClick={removing.open}>
                    <Trash2 />
                    {t.instances.delete}
                  </Button>
                </>
              ) : null
            }
          >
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
          </FilterBar>
          {query.isLoadingError ? (
            <ErrorState error={query.error} onRetry={() => void query.refetch()} />
          ) : (
            <DataTable
              label={t.nav.instances}
              columns={columns}
              rows={query.data?.items}
              stale={query.isPlaceholderData}
              getRowId={(agent) => agent.id}
              loading={query.isPending || (emptyByDefault && withIgnored.isPending)}
              rowLink={(agent) => ({ to: ".", search: (previous) => ({ ...previous, agent: agent.id }) })}
              isRowActive={(agent) => agent.id === search.agent}
              selection={deletes ? selection : undefined}
              rowName={(agent) => t.instances.rowName(agent.display_name, fmt.dateTime(agent.registered_at))}
              empty={{
                icon: filtered ? Search : Server,
                title: filtered ? t.instances.filteredTitle : allIgnored ? t.instances.allIgnoredTitle : t.instances.emptyTitle,
                action: filtered ? (
                  <Button onClick={() => setSearch(clearedFilters)}>{t.common.clearFilters}</Button>
                ) : allIgnored ? (
                  <Button onClick={() => setSearch({ ignored: true })}>{t.instances.showIgnored}</Button>
                ) : undefined,
              }}
            />
          )}
          <Pager offset={offset} limit={limit} total={query.data?.total} onOffsetChange={(next) => setSearch({ offset: next || undefined })} />
        </>
      )}
      <Dialog open={connecting} onOpenChange={setConnecting}>
        <DialogContent className="max-w-2xl" title={t.connect.title}>
          <ConnectInstance app={app} />
        </DialogContent>
      </Dialog>
      <AgentSheet
        agentId={search.agent}
        onClose={() => navigate({ search: (previous) => ({ ...previous, agent: undefined }), replace: true, resetScroll: false })}
      />
      <ConfirmDialog
        open={removing.ids !== null}
        onOpenChange={(open) => !open && removing.close()}
        title={t.instances.deleteTitle(removing.shown.length)}
        description={t.instances.deleteBody}
        confirmLabel={t.instances.delete}
        onConfirm={() => (removing.ids ? remove.runAsync({ body: { ids: [...removing.ids] } }) : Promise.resolve())}
      />
    </Page>
  );
}
