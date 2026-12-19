import type { AlertDeliveryStatus, AlertEventType, AlertRule, Application } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Badge, type BadgeTone } from "@/ui/badge";

export const eventTypeLabel = (t: Catalog, type: AlertEventType) => (type === "dependency" ? t.alerts.dependencyEvent : t.events.type[type]);

export const scopeLabel = (t: Catalog, applications: readonly Application[], rule: Pick<AlertRule, "application_id">) =>
  rule.application_id ? (applications.find((app) => app.id === rule.application_id)?.name ?? rule.application_id) : t.alerts.organizationWide;

const deliveryTones: Record<AlertDeliveryStatus, BadgeTone> = { queued: "neutral", delivered: "accent", failed: "danger" };

export function DeliveryStatus({ status }: { status: AlertDeliveryStatus }) {
  const { t } = useI18n();
  return <Badge tone={deliveryTones[status]}>{t.alerts.statuses[status]}</Badge>;
}

/** The conditions as one line: "Severity is at least High · Hook is sql". */
export function ConditionSummary({ rule }: { rule: AlertRule }) {
  const { t } = useI18n();
  if (rule.condition_error) return <Badge tone="warn">{t.alerts.unreadable}</Badge>;
  if (rule.conditions.length === 0) return <span className="text-fg-subtle">{t.alerts.everyEvent}</span>;
  return (
    <span className="truncate">
      {rule.conditions
        .map(
          (condition) =>
            `${t.alerts.conditionField[condition.field]} ${t.alerts.operators[condition.operator]} ${conditionValueLabel(t, condition.field, condition.value)}`,
        )
        .join(" · ")}
    </span>
  );
}

export function conditionValueLabel(t: Catalog, field: AlertRule["conditions"][number]["field"], value: string) {
  if (field === "severity" && value in t.events.severity) return t.events.severity[value as keyof Catalog["events"]["severity"]];
  if (field === "type" && (value === "dependency" || value in t.events.type)) return eventTypeLabel(t, value as AlertEventType);
  return value;
}

/**
 * Only scheme and host: enough to recognise a target without printing a token kept in its path. Text that is not an
 * http(s) URL with a host is never printed, since nothing says which part of it is secret.
 */
export function targetHost(t: Catalog, target: string) {
  try {
    const url = new URL(target);
    if ((url.protocol === "http:" || url.protocol === "https:") && url.host) return `${url.protocol}//${url.host}`;
  } catch {
    // Falls through to the placeholder.
  }
  return t.alerts.targetUnreadable;
}
