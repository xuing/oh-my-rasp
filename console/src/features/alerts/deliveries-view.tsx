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
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { Segmented } from "@/ui/segmented";
import { ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { DeliveryStatus, eventTypeLabel } from "./presentation";
import { targetHost } from "./target";
import type { AlertsSearch } from "./search";
import { FilterBar } from "@/ui/filter-bar";
import { PickFilter } from "@/ui/facet-filter";
import { linkClass } from "@/ui/text";
import { cn } from "@/lib/cn";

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
    {
      id: "rule",
      header: t.alerts.rule,
      primary: true,
      cell: (delivery) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-medium text-fg">
            {delivery.alert_rule_id ? delivery.alert_rule_name : <span className="text-fg-muted">{t.alerts.deletedRule}</span>}
          </span>
          <span className="truncate font-mono text-xs text-fg-subtle">{targetHost(t, delivery.target)}</span>
        </span>
      ),
    },
    {
      id: "event",
      header: t.alerts.eventType,
      width: 11,
      rank: 2,
      cell: (delivery) => (
        <span className="flex items-center gap-2">
          <SeverityBadge severity={delivery.severity} />
          {delivery.application_id ? (
            <Link
              to="/apps/$appId/threats"
              params={{ appId: delivery.application_id }}
              search={{ event: delivery.event_id }}
              onClick={(event) => event.stopPropagation()}
              className={cn("truncate text-sm", linkClass)}
              aria-label={t.alerts.viewEvent}
            >
              {eventTypeLabel(t, delivery.event_type)}
            </Link>
          ) : (
            <span className="truncate text-sm">{eventTypeLabel(t, delivery.event_type)}</span>
          )}
        </span>
      ),
    },
    {
      id: "status",
      header: t.alerts.status,
      width: 16,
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
    {
      id: "queued",
      header: t.alerts.queuedAt,
      align: "right",
      width: timeWidth,
      rank: 2,
      cell: (delivery) => <RelativeTime value={delivery.created_at} className="text-fg-muted" />,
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
