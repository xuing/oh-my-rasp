import type { PolicyAssignment, PolicyScopeView, PolicySummary } from "@/api/gen/types.gen";
import type { Catalog } from "@/i18n/catalog";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { eventSeverities, outcomeTones, SeverityBadge } from "../events/presentation";
import { type RuleChange, type RuleDiff, ruleActions } from "./rules";

/** What saving a draft changes, in one line ("2 added · 1 changed"); empty when it changes nothing. */
export function describeChanges(t: Catalog, diff: RuleDiff): string {
  const count = (kind: RuleChange["kind"]) => diff.changes.filter((change) => change.kind === kind).length;
  const [added, removed, changed] = [count("added"), count("removed"), count("changed")];
  return [
    added && t.policies.added(added),
    removed && t.policies.removed(removed),
    changed && t.policies.changed(changed),
    diff.reordered && t.policies.reordered,
  ]
    .filter(Boolean)
    .join(" · ");
}

export function RuleActionBadge({ action }: { action: string | undefined }) {
  const { t } = useI18n();
  const known = ruleActions.find((candidate) => candidate === action);
  if (!known) return <span className="text-fg-subtle">—</span>;
  return <Badge tone={outcomeTones[known]}>{t.policies.ruleAction[known]}</Badge>;
}

export function RuleSeverity({ severity }: { severity: string | undefined }) {
  const { t } = useI18n();
  const known = eventSeverities.find((candidate) => candidate === severity);
  return known ? <SeverityBadge severity={known} /> : <span className="text-xs text-fg-subtle">{t.policies.hookDefault}</span>;
}

export function OwnerLabel({ policy }: { policy: Pick<PolicySummary, "application_id" | "application_name"> }) {
  const { t } = useI18n();
  return policy.application_id ? (
    <span className="truncate">{policy.application_name ?? policy.application_id}</span>
  ) : (
    <span className="text-fg-muted">{t.policies.allApplications}</span>
  );
}

export function scopeName(t: Catalog, scope: PolicyScopeView): string {
  if (scope.kind === "installation") return t.policies.scopeInstallation;
  const application = scope.application_name ?? scope.application_id ?? "";
  return scope.kind === "application" ? application : `${application} · ${scope.environment_name ?? scope.environment_id ?? ""}`;
}

/** What an assignment rolls out: the whole scope, or a canary with the baseline everyone else keeps. */
export function rolloutText(t: Catalog, assignment: Pick<PolicyAssignment, "canary_percent" | "baseline">): string {
  const percent = assignment.canary_percent;
  if (percent === undefined || percent >= 100) return t.policies.rolloutAll;
  const canary = t.policies.rolloutCanary(percent);
  return assignment.baseline ? `${canary} · ${t.policies.othersRun(assignment.baseline.policy_name, assignment.baseline.version)}` : canary;
}
