import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { Send } from "lucide-react";
import { listAlertDeliveriesInfiniteOptions, listAlertRulesOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { AlertDelivery } from "@/api/gen/types.gen";
import { zAlertDeliveryStatus } from "@/api/gen/zod.gen";
import { useApplications } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { useI18n } from "@/i18n";
import { LoadMore } from "@/ui/load-more";
import { type Column, DataTable } from "@/ui/data-table";
import { Segmented } from "@/ui/segmented";
import { ErrorState } from "@/ui/states";
import { Moment } from "@/ui/time";
import { detectionSite, SeverityBadge } from "../events/presentation";
import { DeliveryStatus, eventTypeLabel } from "./presentation";
import { targetHost } from "./target";
import type { AlertsSearch } from "./search";
import { FilterBar } from "@/ui/filter-bar";
import { PickFilter } from "@/ui/facet-filter";

const route = getRouteApi("/_app/alerts/");

export function DeliveriesView() {
  const { t, fmt } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const applications = useApplications();
  const setSearch = (patch: Partial<AlertsSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true, resetScroll: false });
  const rules = useQuery(listAlertRulesOptions());
  const filters = { application_id: search.scope, rule_id: search.rule, status: search.status };
  const list = useInfiniteQuery({
    ...listAlertDeliveriesInfiniteOptions({ query: filters }),
    ...cursorPaging(filters),
    refetchInterval: 30_000,
  });
  const rows = list.data?.pages.flatMap((page) => page.items);

  const columns: Column<AlertDelivery>[] = [
    { id: "queued", header: t.alerts.queuedAt, className: "text-fg-muted", width: 10, rank: 1, cell: (delivery) => <Moment value={delivery.created_at} /> },
    { id: "severity", header: t.alerts.severity, width: 6.5, rank: 1, cell: (delivery) => <SeverityBadge severity={delivery.severity} /> },
    { id: "event", header: t.alerts.event, primary: true, cell: (delivery) => <DeliveredEvent delivery={delivery} /> },
    {
      id: "rule",
      header: t.alerts.rule,
      width: 13,
      rank: 2,
      cell: (delivery) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate">
            {delivery.alert_rule_id ? delivery.alert_rule_name : <span className="font-normal text-fg-muted">{t.alerts.deletedRule}</span>}
          </span>
          <span className="truncate font-mono text-xs text-fg-subtle">{targetHost(t, delivery.target)}</span>
        </span>
      ),
    },
    {
      id: "status",
      header: t.alerts.status,
      width: 15,
      rank: 1,
      cell: (delivery) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="flex items-center gap-2">
            <DeliveryStatus status={delivery.status} />
            <span className="text-xs text-fg-muted tnum">{t.alerts.attempts(delivery.attempts, fmt.number(delivery.attempts))}</span>
          </span>
          {delivery.last_error ? (
            <span title={delivery.last_error} className="truncate text-xs text-danger-text">
              {delivery.last_error}
            </span>
          ) : delivery.last_error_withheld ? (
            <span className="text-xs text-fg-muted">{t.alerts.errorWithheld}</span>
          ) : delivery.status === "cancelled" ? (
            <span className="text-xs text-fg-muted">{t.alerts.cancelledReason}</span>
          ) : null}
        </span>
      ),
    },
  ];

  return (
    <>
      <FilterBar
        status={
          <Segmented
            label={t.alerts.status}
            value={search.status ?? "all"}
            onValueChange={(status) => setSearch({ status: status === "all" ? undefined : status })}
            options={[
              { value: "all", label: t.common.all },
              ...zAlertDeliveryStatus.options.map((status) => ({ value: status, label: t.alerts.statuses[status] })),
            ]}
          />
        }
        onClear={search.status || search.scope || search.rule ? () => setSearch({ status: undefined, scope: undefined, rule: undefined }) : undefined}
      >
        <PickFilter
          label={t.alerts.application}
          value={search.scope}
          onChange={(scope) => setSearch({ scope })}
          options={applications.map((app) => ({ value: app.id, label: app.name }))}
        />
        <PickFilter
          label={t.alerts.rule}
          value={search.rule}
          onChange={(rule) => setSearch({ rule })}
          options={(rules.data?.items ?? []).map((rule) => ({ value: rule.id, label: rule.name }))}
        />
      </FilterBar>
      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={t.alerts.deliveries}
          columns={columns}
          rows={rows}
          getRowId={(delivery) => delivery.id}
          loading={list.isPending}
          empty={{ icon: Send, title: t.alerts.deliveriesEmptyTitle, description: t.alerts.deliveriesEmptyBody }}
        />
      )}
      <LoadMore list={list} />
    </>
  );
}

/** What the webhook was called about, in the event's own words and opening it, and where it happened. */
function DeliveredEvent({ delivery }: { delivery: AlertDelivery }) {
  const { t } = useI18n();
  const words = delivery.event?.message || eventTypeLabel(t, delivery.event_type);
  return (
    <span className="grid min-w-0 gap-0.5">
      {delivery.application_id ? (
        <Link
          to="/apps/$appId/threats"
          params={{ appId: delivery.application_id }}
          search={{ event: delivery.event_id }}
          className="truncate font-medium text-fg hover:underline"
        >
          {words}
        </Link>
      ) : (
        <span className="truncate font-medium text-fg">{words}</span>
      )}
      <span className="truncate text-xs text-fg-subtle">
        {[delivery.application_name, delivery.event ? detectionSite(delivery.event) : undefined].filter(Boolean).join(" · ")}
      </span>
    </span>
  );
}
