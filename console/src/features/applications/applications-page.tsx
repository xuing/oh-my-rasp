import { getRouteApi } from "@tanstack/react-router";
import { Boxes, Plus } from "lucide-react";
import type { Application, PolicyCoverage } from "@/api/gen/types.gen";
import { useApplications, useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { policiesOf } from "../policies/coverage";
import { useCoverage } from "../policies/running-policy";
import { AppMonogram } from "@/shell/app-switcher";
import { Badge, StatusDot } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { firstAppPage } from "@/shell/nav";
import { Page, PageHeader } from "@/ui/page";
import { RelativeTime } from "@/ui/time";
import { CreateApplicationDialog } from "./create-application-dialog";

const route = getRouteApi("/_app/applications");

export function ApplicationsPage() {
  const { t, fmt } = useI18n();
  const apps = useApplications();
  const me = useMe();
  const creates = me.may("createApplication");
  const entry = firstAppPage(me.may);
  const { create } = route.useSearch();
  const navigate = route.useNavigate();
  const setCreating = (open: boolean) => navigate({ search: { create: open || undefined }, replace: true });

  const coverage = useCoverage();
  const columns: Column<Application>[] = [
    {
      id: "name",
      header: t.applications.name,
      primary: true,
      cell: (app) => (
        <span className="flex min-w-0 items-center gap-3">
          <AppMonogram name={app.name} className="size-8 text-sm" />
          <span className="grid min-w-0">
            <span className="truncate font-medium text-fg">{app.name}</span>
            {app.description ? <span className="truncate text-xs text-fg-subtle">{app.description}</span> : null}
          </span>
        </span>
      ),
    },
    {
      id: "environments",
      header: t.applications.environments,
      width: 18,
      rank: 2,
      cell: (app) => (
        <span className="flex flex-wrap gap-1">
          {app.environments.map((environment) => (
            <Badge key={environment.id} tone="outline">
              {environment.name}
            </Badge>
          ))}
        </span>
      ),
    },
    {
      id: "instances",
      header: t.applications.instances,
      width: 8,
      rank: 1,
      cell: (app) => (
        <span className="flex items-center gap-2 whitespace-nowrap text-fg-muted tnum">
          <StatusDot tone={app.fleet.online > 0 ? "ok" : "off"} />
          {fmt.number(app.fleet.online)} / {fmt.number(app.fleet.total)}
        </span>
      ),
    },
    ...(coverage.data
      ? [
          {
            id: "policy",
            header: t.applications.policy,
            width: 17,
            rank: 1 as const,
            cell: (app: Application) => <AppPolicies environments={coverage.data.items.filter((environment) => environment.application_id === app.id)} />,
          },
        ]
      : []),
    {
      id: "created",
      header: t.applications.created,
      className: "text-fg-muted",
      width: timeWidth,
      rank: 3,
      cell: (app) => <RelativeTime value={app.created_at} />,
    },
  ];

  return (
    <Page>
      <PageHeader
        title={t.nav.applications}
        description={t.applications.description}
        actions={
          creates ? (
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus />
              {t.applications.create}
            </Button>
          ) : null
        }
      />
      <DataTable
        label={t.nav.applications}
        columns={columns}
        rows={apps}
        getRowId={(app) => app.id}
        rowLink={(app) => ({ to: entry, params: { appId: app.id } })}
        empty={{
          icon: Boxes,
          title: t.applications.emptyTitle,
          description: creates ? t.applications.emptyBody : t.applications.emptyReadOnly,
          action: creates ? (
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus />
              {t.applications.create}
            </Button>
          ) : undefined,
        }}
      />
      {creates ? <CreateApplicationDialog open={create === true} onOpenChange={setCreating} /> : null}
    </Page>
  );
}

/** What protects an application, and a warning when one of its environments runs nothing. */
function AppPolicies({ environments }: { environments: readonly PolicyCoverage[] }) {
  const { t } = useI18n();
  const { policies, uncovered } = policiesOf(environments);
  const [first, ...more] = policies;
  return (
    <span className="grid min-w-0 gap-0.5">
      {first ? (
        <span className="flex min-w-0 gap-1.5">
          <span className="truncate">{first.policy_name || first.policy_id}</span>
          <span className="shrink-0 text-fg-muted tnum">v{first.version}</span>
        </span>
      ) : null}
      {more.length > 0 ? <span className="text-xs text-fg-subtle">{t.applications.morePolicies(more.length)}</span> : null}
      {uncovered ? (
        <span className={first ? "text-xs text-warn-text" : "text-warn-text"}>{first ? t.applications.partlyUncovered : t.applications.noPolicy}</span>
      ) : null}
    </span>
  );
}
