import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { History } from "lucide-react";
import { useState } from "react";
import { toast } from "@/ui/toaster";
import { listPolicyAssignmentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyAssignment, PolicyCoverage, PolicyScope, PolicyScopeView } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Panel } from "@/ui/page";
import { ErrorState, Skeleton, Notice } from "@/ui/states";
import { AssignDialog } from "../policies/assign-dialog";
import { type ChangeRequest, ChangeConfirmDialog } from "../policies/assignment-change";
import { AssignmentHistory } from "../policies/assignment-history";
import { runningUnder, together } from "../policies/coverage";
import { PolicyLink, RunningPolicy, useCoverage } from "../policies/running-policy";
import { rolloutText, scopeName } from "../policies/presentation";
import { cn } from "@/lib/cn";
import { linkClass } from "@/ui/text";

const sameScope = (a: PolicyScope, b: PolicyScope) =>
  a.kind === b.kind && (a.application_id ?? "") === (b.application_id ?? "") && (a.environment_id ?? "") === (b.environment_id ?? "");

/**
 * What a scope runs: its own assignment, or the nearest enclosing one (environment → application → installation).
 * A current row without a target means the scope was unassigned and inherits.
 */
function resolve(items: readonly PolicyAssignment[], scope: PolicyScope) {
  const chain: PolicyScope[] = [scope];
  if (scope.kind === "environment") chain.push({ kind: "application", application_id: scope.application_id });
  if (scope.kind !== "installation") chain.push({ kind: "installation" });
  const own = items.find((item) => sameScope(item.scope, scope));
  for (const candidate of chain) {
    const row = items.find((item) => sameScope(item.scope, candidate) && item.target);
    if (row) return { own: own?.target ? own : undefined, effective: row };
  }
  return { own: undefined, effective: undefined };
}

export function PolicyPanel({ scope }: { scope: PolicyScopeView }) {
  const { t, fmt } = useI18n();
  const assigns = useMe().may("createPolicyAssignment");
  const [assigning, setAssigning] = useState(false);
  const [change, setChange] = useState<(ChangeRequest & { toast: string }) | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const assignments = useQuery(listPolicyAssignmentsOptions({ query: { application_id: scope.application_id } }));
  const { kind, application_id, environment_id } = scope;
  const bare: PolicyScope = { kind, application_id, environment_id };
  const label = scopeName(t, scope);
  const { own, effective } = assignments.data ? resolve(assignments.data.items, bare) : { own: undefined, effective: undefined };
  const target = effective?.target;
  const coverage = useCoverage(application_id);
  const environments = coverage.data?.items.filter((environment) => !environment_id || environment.environment_id === environment_id) ?? [];
  // An environment with an assignment of its own is not under this scope's, so it is told apart instead of added up.
  const isException = (environment: PolicyCoverage) => kind === "application" && environment.assignment?.scope.kind === "environment";
  const under = together(environments.filter((environment) => !isException(environment)));
  const exceptions = environments.filter(isException);
  const { agents, reportingOnly } = together(environments);

  return (
    <Panel
      title={t.protection.policy}
      actions={
        <>
          <Button size="sm" variant="ghost" onClick={() => setShowHistory((shown) => !shown)} aria-expanded={showHistory}>
            <History />
            {t.protection.history}
          </Button>
          {assigns && own ? (
            <Button
              size="sm"
              onClick={() =>
                setChange({
                  draft: { scope: bare, action: "unassign" },
                  title: t.protection.unassignTitle(label),
                  description: t.protection.unassignBody,
                  confirmLabel: t.protection.unassign,
                  toast: t.protection.unassignedToast(label),
                })
              }
            >
              {t.protection.unassign}
            </Button>
          ) : null}
          {assigns ? (
            <Button size="sm" variant="primary" onClick={() => setAssigning(true)}>
              {own ? t.policies.change : t.policies.assign}
            </Button>
          ) : null}
        </>
      }
    >
      {assignments.isPending ? (
        <Skeleton className="h-10 w-80" />
      ) : assignments.isLoadingError ? (
        <ErrorState error={assignments.error} onRetry={() => void assignments.refetch()} className="py-2" />
      ) : target && effective ? (
        <div className="grid gap-3">
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {own ? (
              <Badge tone="accent">{t.protection.assignedHere}</Badge>
            ) : (
              <Badge tone="outline">{t.protection.inheritedFrom(scopeName(t, effective.scope))}</Badge>
            )}
            <span className="text-sm text-fg-muted">{rolloutText(t, effective)}</span>
          </p>
          {coverage.data ? (
            <RunningPolicy running={runningUnder(effective, under.running)} agents={under.agents} />
          ) : coverage.isLoading ? (
            <Skeleton className="h-5 w-64" />
          ) : (
            <PolicyLink policy={target} />
          )}
        </div>
      ) : (
        <p className="text-sm text-warn-text">{t.protection.nothingRuns}</p>
      )}
      {exceptions.length > 0 ? (
        <section className="mt-4 grid gap-2 border-t pt-3">
          <h3 className="text-sm font-semibold">{t.protection.exceptions}</h3>
          <ul className="grid gap-2">
            {exceptions.map((environment) => (
              <li key={environment.environment_id} className="grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[10rem_minmax(0,1fr)]">
                <Link to="." search={(previous) => ({ ...previous, env: environment.environment_id })} className={cn("truncate", linkClass)}>
                  {environment.assignment?.scope.environment_name ?? environment.environment_id}
                </Link>
                {environment.assignment ? (
                  <RunningPolicy running={runningUnder(environment.assignment, environment.running)} agents={environment.agents} />
                ) : null}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {reportingOnly > 0 ? (
        <Notice tone="warn" title={t.protection.reportingOnly(fmt.number(reportingOnly), fmt.number(agents))} className="mt-4">
          {t.protection.reportingOnlyBody}{" "}
          <Link to="/apps/$appId/instances" params={{ appId: application_id ?? "" }} search={{ env: environment_id }} className={linkClass}>
            {t.protection.showInstances}
          </Link>
        </Notice>
      ) : null}
      {showHistory ? <AssignmentHistory scope={bare} label={label} /> : null}
      <AssignDialog scopes={[scope]} start={target} canaryPercent={own?.canary_percent} open={assigning} onOpenChange={setAssigning} />
      <ChangeConfirmDialog request={change} onOpenChange={(open) => !open && setChange(null)} onDone={() => change && toast.success(change.toast)} />
    </Panel>
  );
}
