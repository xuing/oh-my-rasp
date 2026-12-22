import type { PolicyAssignment, PolicyCoverage, PolicyRef, PolicyShare } from "@/api/gen/types.gen";

export const samePolicy = (a: PolicyRef | undefined, b: PolicyRef | undefined) => a?.policy_id === b?.policy_id && a?.version === b?.version;

/** Several environments read as one place: how many instances run each version, the largest group first. */
export function together(environments: readonly PolicyCoverage[]): { agents: number; reportingOnly: number; running: PolicyShare[] } {
  const running: PolicyShare[] = [];
  for (const share of environments.flatMap((environment) => environment.running)) {
    const same = running.find((candidate) => samePolicy(candidate.policy, share.policy));
    if (same) same.agents += share.agents;
    else running.push({ ...share });
  }
  return {
    agents: environments.reduce((sum, environment) => sum + environment.agents, 0),
    reportingOnly: environments.reduce((sum, environment) => sum + environment.reporting_only, 0),
    running: running.toSorted((a, b) => b.agents - a.agents),
  };
}

/** What runs under an assignment, with the version it rolls out always named: a canary that reaches nobody says zero. */
export function runningUnder(assignment: PolicyAssignment, running: readonly PolicyShare[]): PolicyShare[] {
  const target = assignment.target;
  return target && !running.some((share) => samePolicy(share.policy, target)) ? [{ policy: target, agents: 0 }, ...running] : [...running];
}

/** Every policy version an application's environments run or are assigned, and whether one of them has none. */
export function policiesOf(environments: readonly PolicyCoverage[]): { policies: PolicyRef[]; uncovered: boolean } {
  const policies: PolicyRef[] = [];
  for (const { running, assignment } of environments) {
    const here = running.length > 0 ? running.map((share) => share.policy) : [assignment?.target];
    for (const policy of here) if (policy && !policies.some((known) => samePolicy(known, policy))) policies.push(policy);
  }
  return { policies, uncovered: environments.some((environment) => !environment.assignment?.target) };
}
