import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { listPolicyCoverageOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyRef, PolicyShare } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { linkClass } from "@/ui/text";

/** What each environment runs, as the server works it out for every instance. Nothing for who may not read policies. */
export function useCoverage(applicationId?: string) {
  const { may } = useMe();
  return useQuery({ ...listPolicyCoverageOptions({ query: { application_id: applicationId } }), enabled: may("listPolicyCoverage") });
}

/** A policy version by name, opening its rules, or with `find` those that name it. Version 0 is one the agent did not say. */
export function PolicyLink({ policy, find, className }: { policy: PolicyRef; find?: string | undefined; className?: string }) {
  return (
    <Link
      to="/policies/$policyId"
      params={{ policyId: policy.policy_id }}
      search={{ version: policy.version || undefined, q: find }}
      className={cn("font-medium", linkClass, className)}
    >
      {policy.policy_name || policy.policy_id}
      {policy.version ? ` v${policy.version}` : null}
    </Link>
  );
}

/** What runs in a place, one line per version: the answer to "what protects this now", next to what was asked for. */
export function RunningPolicy({ running, agents, label }: { running: readonly PolicyShare[]; agents: number; label?: string }) {
  const { t, fmt } = useI18n();
  if (agents === 0 && running.length === 0) return <p className="text-sm text-fg-muted">{t.policies.noInstancesHere}</p>;
  return (
    <ul aria-label={label ?? t.policies.runsNow} className="grid gap-1 text-sm">
      {running.map((share) => (
        <li key={share.policy ? `${share.policy.policy_id}:${share.policy.version}` : ""} className="flex flex-wrap items-baseline gap-x-2">
          {share.policy ? <PolicyLink policy={share.policy} /> : <span className="font-medium text-warn-text">{t.agents.policyStatus.unassigned}</span>}
          <span className="text-fg-muted tnum">
            {agents === 0 ? t.policies.noInstancesHere : t.policies.onInstances(fmt.number(share.agents), fmt.number(agents))}
          </span>
        </li>
      ))}
    </ul>
  );
}
