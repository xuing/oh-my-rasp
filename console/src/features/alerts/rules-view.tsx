import { useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { AlertTriangle, BellRing } from "lucide-react";
import { toast } from "@/ui/toaster";
import { listAlertRulesOptions, updateAlertRuleMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { AlertRule } from "@/api/gen/types.gen";
import { useApplications, useMe } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { Switch, Tooltip } from "@/ui/controls";
import { type Column, DataTable } from "@/ui/data-table";
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { ConditionSummary, DeliveryStatus, eventTypeLabel, scopeLabel } from "./presentation";
import { targetHost } from "./target";
import { RuleSheet } from "./rule-sheet";
import { type AlertsSearch, installationScope } from "./search";

const route = getRouteApi("/_app/alerts/");
const allScopes = "*";

export function RulesView() {
  const { t } = useI18n();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const applications = useApplications();
  const { may } = useMe();
  const creating = search.create === true && may("createAlertRule");
  const setSearch = (patch: Partial<AlertsSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });
  const rules = useQuery(listAlertRulesOptions());
  const toggle = useAction(
    {
      ...updateAlertRuleMutation(),
      onSuccess: (rule) => {
        toast.success(rule.enabled ? t.alerts.enabledToast(rule.name) : t.alerts.pausedToast(rule.name));
      },
    },
    "toast",
  );

  const visible = (rules.data?.items ?? []).filter((rule) =>
    search.scope === undefined ? true : search.scope === installationScope ? !rule.application_id : rule.application_id === search.scope,
  );
  const selected = rules.data?.items.find((rule) => rule.id === search.rule);
  const columns: Column<AlertRule>[] = [
    {
      id: "rule",
      header: t.alerts.rule,
      cell: (rule) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="flex items-center gap-1.5 truncate font-medium text-fg">
            {rule.name}
            {rule.condition_error || rule.target_error ? (
              <Tooltip content={rule.condition_error ? t.alerts.conditionError : t.alerts.targetError}>
                <AlertTriangle
                  className="size-3.5 shrink-0 text-warn-text"
                  aria-label={rule.condition_error ? t.alerts.conditionError : t.alerts.targetError}
                />
              </Tooltip>
            ) : null}
          </span>
          <span className="truncate text-xs text-fg-subtle">
            {eventTypeLabel(t, rule.event_type)} · <ConditionSummary rule={rule} />
          </span>
        </span>
      ),
    },
    {
      id: "scope",
      header: t.alerts.scope,
      className: "w-40",
      hideBelow: "md",
      cell: (rule) => <span className="truncate">{scopeLabel(t, applications, rule)}</span>,
    },
    { id: "label", header: t.alerts.label, className: "w-28", hideBelow: "lg", cell: (rule) => <SeverityBadge severity={rule.severity} /> },
    {
      id: "target",
      header: t.alerts.target,
      className: "w-56",
      hideBelow: "lg",
      cell: (rule) => <span className="block truncate font-mono text-[13px] text-fg-muted">{targetHost(t, rule.target)}</span>,
    },
    {
      id: "last",
      header: t.alerts.lastDelivery,
      className: "w-40",
      hideBelow: "md",
      cell: (rule) =>
        rule.last_delivery ? (
          <span className="flex items-center gap-2">
            <DeliveryStatus status={rule.last_delivery.status} />
            <RelativeTime value={rule.last_delivery.at} className="text-xs text-fg-muted" />
          </span>
        ) : (
          <span className="text-fg-subtle">{t.alerts.never}</span>
        ),
    },
    {
      id: "enabled",
      header: t.alerts.enabled,
      className: "w-24",
      align: "right",
      cell: (rule) => (
        <Switch
          aria-label={`${t.alerts.enabled}: ${rule.name}`}
          checked={rule.enabled}
          disabled={!may("updateAlertRule") || toggle.isPending}
          onClick={(event) => event.stopPropagation()}
          onCheckedChange={(enabled) => toggle.run({ path: { alertRuleID: rule.id }, body: { enabled, expected_revision: rule.revision } })}
        />
      ),
    },
  ];

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Select
          aria-label={t.alerts.scope}
          value={search.scope ?? allScopes}
          onValueChange={(scope) => setSearch({ scope: scope === allScopes ? undefined : scope })}
          options={[
            { value: allScopes, label: t.alerts.allScopes },
            { value: installationScope, label: t.alerts.allApplications },
            ...applications.map((app) => ({ value: app.id, label: app.name })),
          ]}
          className="w-56"
        />
      </div>
      {rules.isLoadingError ? (
        <ErrorState error={rules.error} onRetry={() => void rules.refetch()} />
      ) : (
        <DataTable
          label={t.alerts.rules}
          columns={columns}
          rows={rules.data ? visible : undefined}
          getRowId={(rule) => rule.id}
          loading={rules.isPending}
          rowLink={(rule) => ({ to: ".", search: (previous) => ({ ...previous, rule: rule.id }) })}
          isRowActive={(rule) => rule.id === search.rule}
          empty={<EmptyState icon={BellRing} title={t.alerts.emptyTitle} description={t.alerts.emptyBody} />}
        />
      )}
      <RuleSheet
        open={Boolean(creating || selected)}
        rule={creating ? undefined : selected}
        fetchedAt={rules.dataUpdatedAt}
        onClose={() => setSearch({ rule: undefined, create: undefined })}
      />
    </>
  );
}
