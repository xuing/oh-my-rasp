import { useQuery } from "@tanstack/react-query";
import { getPolicyVersionOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { RuleInput } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Badge } from "@/ui/badge";
import { ErrorState, Skeleton } from "@/ui/states";
import { changedMembers, diffRules, hasChanges, type RuleDiff, ruleActions, ruleSeverities } from "./rules";

const tones = { added: "accent", removed: "danger", changed: "neutral" } as const;

/** The differences between two sets of rules, one rule per line, with the values that decide what happens spelled out. */
export function RuleChanges({ diff }: { diff: RuleDiff }) {
  const { t } = useI18n();
  if (!hasChanges(diff)) return <p className="text-sm text-fg-muted">{t.policies.sameRules}</p>;
  return (
    <ul aria-label={t.policies.ruleChanges} className="grid gap-1.5 text-sm">
      {diff.changes.map((change, index) => (
        <li key={index} className="grid grid-cols-[5rem_minmax(0,1fr)] items-baseline gap-x-2">
          <span>
            <Badge tone={tones[change.kind]}>{t.policies.changeKind[change.kind]}</Badge>
          </span>
          <span className="min-w-0 break-words">
            {change.kind === "changed" ? (
              <>
                {change.to.name} <span className="text-fg-muted">{describeRuleChange(t, change.from, change.to)}</span>
              </>
            ) : (
              change.rule.name
            )}
          </span>
        </li>
      ))}
      {diff.reordered ? <li className="text-fg-muted">{t.policies.reordered}</li> : null}
    </ul>
  );
}

function describeRuleChange(t: Catalog, from: RuleInput, to: RuleInput): string {
  const labels: Record<ReturnType<typeof changedMembers>[number], string> = {
    name: t.policies.name,
    type: t.policies.type,
    hook: t.policies.hook,
    algorithm: t.policies.algorithm,
    action: t.policies.action,
    severity: t.policies.severity,
    expression: t.policies.expression,
    when: t.policies.conditions,
    tags: t.policies.tags,
    outside_request: t.policies.outsideRequest,
    uriSource: t.policies.uriSource,
    description: t.policies.descriptionLabel,
  };
  const action = (rule: RuleInput) => t.policies.ruleAction[ruleActions.find((known) => known === rule.action) ?? "log"];
  const severity = (rule: RuleInput) => {
    const known = ruleSeverities.find((candidate) => candidate === rule.severity);
    return known ? t.events.severity[known] : t.policies.hookDefault;
  };
  return changedMembers(from, to)
    .map((member) => {
      if (member === "action") return t.policies.fromTo(labels.action, action(from), action(to));
      if (member === "severity") return t.policies.fromTo(labels.severity, severity(from), severity(to));
      return labels[member];
    })
    .join(" · ");
}

/** What one saved version of a policy changes against another. */
export function VersionChanges({ policyId, from, to }: { policyId: string; from: number; to: number }) {
  const before = useQuery(getPolicyVersionOptions({ path: { policyID: policyId, version: from } }));
  const after = useQuery(getPolicyVersionOptions({ path: { policyID: policyId, version: to } }));
  const failed = [before, after].find((query) => query.isLoadingError);
  if (failed) return <ErrorState error={failed.error} onRetry={() => void failed.refetch()} className="py-2" />;
  if (!before.data || !after.data) return <Skeleton className="h-16" />;
  return <RuleChanges diff={diffRules(before.data.rules, after.data.rules)} />;
}
