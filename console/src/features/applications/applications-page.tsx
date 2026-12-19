import { getRouteApi, Link } from "@tanstack/react-router";
import { Boxes, Plus } from "lucide-react";
import type { Application } from "@/api/gen/types.gen";
import { useApplications, useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { AppMonogram } from "@/shell/app-switcher";
import { Badge, StatusDot } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { Page, PageHeader } from "@/ui/page";
import { EmptyState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { CreateApplicationDialog } from "./create-application-dialog";

const route = getRouteApi("/_app/applications");

export function ApplicationsPage() {
  const { t, fmt } = useI18n();
  const apps = useApplications();
  const canManage = useMe().can("applications:manage");
  const { create } = route.useSearch();
  const navigate = route.useNavigate();
  const setCreating = (open: boolean) => void navigate({ search: { create: open || undefined }, replace: true });

  const columns: Column<Application>[] = [
    {
      id: "name",
      header: t.applications.name,
      cell: (app) => (
        <Link
          to="/apps/$appId/overview"
          params={{ appId: app.id }}
          className="flex min-w-0 items-center gap-3 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
        >
          <AppMonogram name={app.name} className="size-8 text-sm" />
          <span className="grid min-w-0">
            <span className="truncate font-medium text-fg">{app.name}</span>
            {app.description ? <span className="truncate text-xs text-fg-subtle">{app.description}</span> : null}
          </span>
        </Link>
      ),
    },
    {
      id: "environments",
      header: t.applications.environments,
      hideBelow: "md",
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
      className: "w-40",
      cell: (app) => (
        <span className="flex items-center gap-2 whitespace-nowrap text-fg-muted tnum">
          <StatusDot tone={app.fleet.online > 0 ? "ok" : "off"} />
          {fmt.number(app.fleet.online)} / {fmt.number(app.fleet.total)}
        </span>
      ),
    },
    { id: "created", header: t.applications.created, className: "w-32 text-fg-muted", hideBelow: "lg", cell: (app) => <RelativeTime value={app.created_at} /> },
  ];

  return (
    <Page>
      <PageHeader
        title={t.nav.applications}
        description={t.applications.description}
        actions={
          canManage ? (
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
        onRowClick={(app) => void navigate({ to: "/apps/$appId/overview", params: { appId: app.id } })}
        empty={
          <EmptyState
            icon={Boxes}
            title={t.applications.emptyTitle}
            description={canManage ? t.applications.emptyBody : t.applications.emptyReadOnly}
            action={
              canManage ? (
                <Button variant="primary" onClick={() => setCreating(true)}>
                  <Plus />
                  {t.applications.create}
                </Button>
              ) : undefined
            }
          />
        }
      />
      {canManage ? <CreateApplicationDialog open={create === true} onOpenChange={setCreating} /> : null}
    </Page>
  );
}
