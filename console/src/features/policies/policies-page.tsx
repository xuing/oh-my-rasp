import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { Archive, History, Plus, Search, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { listPoliciesOptions, listPolicyAssignmentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyScope, PolicySummary } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { Page, PageHeader, Panel } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { EmptyState, ErrorState, Skeleton } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { AssignDialog } from "./assign-dialog";
import { AssignmentHistory } from "./assignment-history";
import { CreatePolicyDialog } from "./create-policy-dialog";
import { OwnerLabel, rolloutText } from "./presentation";
import { FilterBar } from "@/ui/filter-bar";
import { cn } from "@/lib/cn";
import { linkClass } from "@/ui/text";

const route = getRouteApi("/_app/policies/");

const matches = (policy: PolicySummary, query: string) =>
  [policy.name, policy.description, policy.application_name ?? ""].some((text) => text.toLowerCase().includes(query));

export function PoliciesPage() {
  const { t, fmt } = useI18n();
  const { may } = useMe();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const setSearch = (patch: Partial<typeof search>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true, resetScroll: false });
  const archived = search.archived ?? false;
  const policies = useQuery(listPoliciesOptions({ query: { archived } }));
  const query = search.q?.trim().toLowerCase() ?? "";
  const rows = policies.data?.items.filter((policy) => !query || matches(policy, query));

  const columns: Column<PolicySummary>[] = [
    {
      id: "name",
      header: t.policies.name,
      primary: true,
      cell: (policy) => (
        <span className="grid min-w-0">
          <span className="flex min-w-0 items-center gap-2">
            <span className="truncate font-medium text-fg">{policy.name}</span>
            {policy.archived_at ? <Badge tone="outline">{t.policies.archivedBadge}</Badge> : null}
          </span>
          {policy.description ? <span className="truncate text-xs text-fg-subtle">{policy.description}</span> : null}
        </span>
      ),
    },
    { id: "owner", header: t.policies.owner, width: 12, rank: 3, cell: (policy) => <OwnerLabel policy={policy} /> },
    {
      id: "latest",
      header: t.policies.latest,
      width: 6,
      rank: 1,
      cell: (policy) =>
        policy.latest_version === undefined ? <span className="text-fg-subtle">—</span> : <span className="tnum">v{policy.latest_version}</span>,
    },
    {
      id: "assignments",
      header: t.policies.assignments,
      align: "right",
      width: 9,
      rank: 2,
      cell: (policy) => <span className={policy.assignment_count ? "tnum" : "text-fg-subtle tnum"}>{fmt.number(policy.assignment_count)}</span>,
    },
    {
      id: "updated",
      header: t.policies.updated,
      align: "right",
      width: timeWidth,
      rank: 3,
      cell: (policy) => <RelativeTime value={policy.updated_at} />,
    },
  ];

  return (
    <Page>
      <PageHeader
        title={t.nav.policies}
        description={t.policies.description}
        actions={
          may("createPolicy") ? (
            <Button variant="primary" onClick={() => setSearch({ create: true })}>
              <Plus />
              {t.policies.create}
            </Button>
          ) : null
        }
      />
      <InstallationDefault />
      <FilterBar
        search={<SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.policies.search} />}
        status={
          <Segmented
            label={t.common.filter}
            value={archived ? "archived" : "active"}
            onValueChange={(value) => setSearch({ archived: value === "archived" || undefined })}
            options={[
              { value: "active", label: t.policies.active },
              { value: "archived", label: t.policies.archived },
            ]}
          />
        }
      />
      {policies.isLoadingError ? (
        <ErrorState error={policies.error} onRetry={() => void policies.refetch()} />
      ) : policies.isSuccess && policies.data.items.length === 0 && !archived ? (
        <EmptyState
          icon={ShieldCheck}
          title={t.policies.emptyTitle}
          description={t.policies.emptyBody}
          action={
            may("createPolicy") ? (
              <Button variant="primary" onClick={() => setSearch({ create: true })}>
                <Plus />
                {t.policies.create}
              </Button>
            ) : undefined
          }
        />
      ) : (
        <DataTable
          label={t.nav.policies}
          columns={columns}
          rows={rows}
          loading={policies.isPending}
          getRowId={(policy) => policy.id}
          rowLink={(policy) => ({ to: "/policies/$policyId", params: { policyId: policy.id } })}
          empty={{ icon: archived && !query ? Archive : Search, title: archived && !query ? t.policies.noArchived : t.policies.noMatch }}
        />
      )}
      <CreatePolicyDialog open={search.create === true && may("createPolicy")} onOpenChange={(open) => setSearch({ create: open || undefined })} />
    </Page>
  );
}

const installation: PolicyScope = { kind: "installation" };

function InstallationDefault() {
  const { t } = useI18n();
  const { may } = useMe();
  const [assigning, setAssigning] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const assignments = useQuery(listPolicyAssignmentsOptions());
  const current = assignments.data?.items.find((assignment) => assignment.scope.kind === "installation");
  const target = current?.target;
  return (
    <Panel
      title={t.policies.installationDefault}
      description={t.policies.installationDefaultHint}
      actions={
        <>
          <Button size="sm" variant="ghost" onClick={() => setShowHistory((shown) => !shown)} aria-expanded={showHistory}>
            <History />
            {t.protection.history}
          </Button>
          {may("createPolicyAssignment") ? (
            <Button size="sm" onClick={() => setAssigning(true)}>
              {target ? t.policies.change : t.policies.assign}
            </Button>
          ) : null}
        </>
      }
    >
      {assignments.isPending ? (
        <Skeleton className="h-5 w-64" />
      ) : assignments.isLoadingError ? (
        <ErrorState error={assignments.error} onRetry={() => void assignments.refetch()} className="py-2" />
      ) : target && current ? (
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
          <Link to="/policies/$policyId" params={{ policyId: target.policy_id }} search={{ version: target.version }} className={cn("font-medium", linkClass)}>
            {target.policy_name} <span className="font-normal text-fg-muted">v{target.version}</span>
          </Link>
          <span className="text-fg-muted">{rolloutText(t, current)}</span>
        </p>
      ) : (
        <p className="text-sm text-fg-muted">{t.policies.installationNone}</p>
      )}
      {showHistory ? <AssignmentHistory scope={installation} label={t.policies.scopeInstallation} /> : null}
      <AssignDialog scope={installation} current={current} open={assigning} onOpenChange={setAssigning} />
    </Panel>
  );
}
