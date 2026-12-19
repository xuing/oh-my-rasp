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
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { DeliveryStatus, eventTypeLabel } from "./presentation";
import { targetHost } from "./target";
import type { AlertsSearch } from "./search";

const route = getRouteApi("/_app/alerts/");
const anyValue = "*";

export function DeliveriesView() {
  const { t, fmt } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const applications = useApplications();
  const setSearch = (patch: Partial<AlertsSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });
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
      className: "w-44",
      hideBelow: "md",
      cell: (delivery) => (
        <span className="flex items-center gap-2">
          <SeverityBadge severity={delivery.severity} />
          {delivery.application_id ? (
            <Link
              to="/apps/$appId/threats"
              params={{ appId: delivery.application_id }}
              search={{ event: delivery.event_id }}
              onClick={(event) => event.stopPropagation()}
              className="truncate text-sm hover:text-accent-text hover:underline"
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
      className: "w-56",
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
      className: "w-28",
      align: "right",
      cell: (delivery) => <RelativeTime value={delivery.created_at} className="text-fg-muted" />,
    },
  ];

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          label={t.alerts.status}
          value={search.status ?? "all"}
          onValueChange={(status) => setSearch({ status: status === "all" ? undefined : status })}
          options={[
            { value: "all", label: t.common.all },
            ...zAlertDeliveryStatus.options.map((status) => ({ value: status, label: t.alerts.statuses[status] })),
          ]}
        />
        <Select
          aria-label={t.alerts.scope}
          value={search.scope ?? anyValue}
          onValueChange={(scope) => setSearch({ scope: scope === anyValue ? undefined : scope })}
          options={[{ value: anyValue, label: t.alerts.allScopes }, ...applications.map((app) => ({ value: app.id, label: app.name }))]}
          className="w-48"
        />
        <Select
          aria-label={t.alerts.rule}
          value={search.rule ?? anyValue}
          onValueChange={(rule) => setSearch({ rule: rule === anyValue ? undefined : rule })}
          options={[{ value: anyValue, label: t.alerts.allScopes }, ...(rules.data?.items ?? []).map((rule) => ({ value: rule.id, label: rule.name }))]}
          className="w-56"
        />
      </div>
      {list.isLoadingError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <DataTable
          label={t.alerts.deliveries}
          columns={columns}
          rows={rows}
          getRowId={(delivery) => delivery.id}
          loading={list.isPending}
          empty={<EmptyState icon={Send} title={t.alerts.deliveriesEmptyTitle} description={t.alerts.deliveriesEmptyBody} />}
        />
      )}
      <LoadMore list={list} />
    </>
  );
}
