import type { EventAction, EventSeverity, EventType, SecurityEvent } from "@/api/gen/types.gen";
import { zEventAction, zEventSeverity, zEventType } from "@/api/gen/zod.gen";
import { useI18n } from "@/i18n";
import { Badge, type BadgeTone } from "@/ui/badge";

export const eventTypes: readonly EventType[] = zEventType.options;
export const eventSeverities: readonly EventSeverity[] = zEventSeverity.options;
export const eventActions: readonly EventAction[] = zEventAction.options;

const severityTones: Record<EventSeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "neutral",
  unknown: "outline",
};

/** What happened to an attack, and what a rule makes happen: stopping one is the product doing its job, so it is green. */
export const outcomeTones = {
  blocked: "accent",
  block: "accent",
  monitored: "warn",
  logged: "neutral",
  log: "neutral",
  ignore: "outline",
  unknown: "outline",
} as const satisfies Record<EventAction | "block" | "log" | "ignore", BadgeTone>;

export function SeverityBadge({ severity }: { severity: EventSeverity }) {
  const { t } = useI18n();
  return <Badge tone={severityTones[severity]}>{t.events.severity[severity]}</Badge>;
}

export function ActionBadge({ action }: { action: EventAction | undefined }) {
  const { t } = useI18n();
  const value = action ?? "unknown";
  return <Badge tone={outcomeTones[value]}>{t.events.action[value]}</Badge>;
}

/** Hook and algorithm, the two coordinates that say where in the application a detection fired. */
export function detectionSite(event: Pick<SecurityEvent, "hook" | "algorithm">): string | undefined {
  return [event.hook, event.algorithm].filter(Boolean).join(" · ") || undefined;
}
