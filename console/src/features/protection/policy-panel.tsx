import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { History, RotateCcw } from "lucide-react";
import { useState } from "react";
import { toast } from "@/ui/toaster";
import { listPolicyAssignmentHistoryInfiniteOptions, listPolicyAssignmentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyAssignment, PolicyScope, PolicyScopeView } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { LoadMore } from "@/ui/load-more";
import { Panel } from "@/ui/page";
import { ErrorState, Skeleton } from "@/ui/states";
import { DateTime } from "@/ui/time";
import { AssignDialog } from "../policies/assign-dialog";
import { type ChangeRequest, ChangeConfirmDialog } from "../policies/assignment-change";
import { rolloutText, scopeName } from "../policies/presentation";

const sameScope = (a: PolicyScope, b: PolicyScope) =>
  a.kind === b.kind && (a.application_id ?? "") === (b.application_id ?? "") && (a.environment_id ?? "") === (b.environment_id ?? "");

/**
 * What a scope runs: its own assignment, or the nearest enclosing one (environment → application → organization).
 * A current row without a target means the scope was unassigned and inherits.
 */
function resolve(items: readonly PolicyAssignment[], scope: PolicyScope) {
  const chain: PolicyScope[] = [scope];
  if (scope.kind === "environment") chain.push({ kind: "application", application_id: scope.application_id });
  if (scope.kind !== "organization") chain.push({ kind: "organization" });
  const own = items.find((item) => sameScope(item.scope, scope));
  for (const candidate of chain) {
    const row = items.find((item) => sameScope(item.scope, candidate) && item.target);
    if (row) return { own: own?.target ? own : undefined, effective: row };
  }
  return { own: undefined, effective: undefined };
}

export function PolicyPanel({ scope }: { scope: PolicyScopeView }) {
  const { t } = useI18n();
  const { can } = useMe();
  const manage = can("policies:manage");
  const [assigning, setAssigning] = useState(false);
  const [change, setChange] = useState<(ChangeRequest & { toast: string }) | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const assignments = useQuery(listPolicyAssignmentsOptions({ query: { application_id: scope.application_id } }));
  const { kind, application_id, environment_id } = scope;
  const bare: PolicyScope = { kind, application_id, environment_id };
  const label = scopeName(t, scope);
  const { own, effective } = assignments.data ? resolve(assignments.data.items, bare) : { own: undefined, effective: undefined };
  const target = effective?.target;

  return (
    <Panel
      title={t.protection.policy}
      actions={
        <>
          <Button size="sm" variant="ghost" onClick={() => setShowHistory((shown) => !shown)} aria-expanded={showHistory}>
            <History />
            {t.protection.history}
          </Button>
          {manage && own ? (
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
          {manage ? (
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
        <div className="grid gap-1">
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <Link
              to="/policies/$policyId"
              params={{ policyId: target.policy_id }}
              search={{ version: target.version }}
              className="text-base font-medium hover:text-accent-text hover:underline"
            >
              {target.policy_name} <span className="font-normal text-fg-muted">v{target.version}</span>
            </Link>
            {own ? (
              <Badge tone="accent">{t.protection.assignedHere}</Badge>
            ) : (
              <Badge tone="outline">{t.protection.inheritedFrom(scopeName(t, effective.scope))}</Badge>
            )}
          </p>
          <p className="text-sm text-fg-muted">{rolloutText(t, effective)}</p>
        </div>
      ) : (
        <p className="text-sm text-warn-text">{t.protection.nothingRuns}</p>
      )}
      {showHistory ? (
        <AssignmentHistory
          scope={bare}
          onRestore={
            manage
              ? (row) =>
                  row.target &&
                  setChange({
                    draft: { scope: bare, action: "restore", assignment_id: row.id },
                    title: t.protection.restoreTitle(row.target.policy_name, row.target.version),
                    description: t.protection.restoreBody,
                    confirmLabel: t.protection.restore,
                    toast: t.protection.restoredToast(label),
                  })
              : undefined
          }
        />
      ) : null}
      <AssignDialog scope={scope} current={own} open={assigning} onOpenChange={setAssigning} />
      <ChangeConfirmDialog request={change} onOpenChange={(open) => !open && setChange(null)} onDone={() => change && toast.success(change.toast)} />
    </Panel>
  );
}

function AssignmentHistory({ scope, onRestore }: { scope: PolicyScope; onRestore?: (row: PolicyAssignment) => void }) {
  const { t, fmt } = useI18n();
  const query = { scope_kind: scope.kind, application_id: scope.application_id, environment_id: scope.environment_id, limit: 20 };
  const history = useInfiniteQuery({ ...listPolicyAssignmentHistoryInfiniteOptions({ query }), ...cursorPaging(query) });
  if (history.isPending) return <Skeleton className="mt-4 h-24" />;
  if (history.isLoadingError) return <ErrorState error={history.error} onRetry={() => void history.refetch()} className="py-2" />;
  const rows = history.data.pages.flatMap((page) => page.items);
  return (
    <div className="mt-4 border-t pt-3">
      {rows.length === 0 ? (
        <p className="text-sm text-fg-subtle">{t.protection.noHistory}</p>
      ) : (
        <ol aria-label={t.protection.history} className="grid gap-2">
          {rows.map((row) => (
            <li key={row.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
              <span className="min-w-0 font-medium">
                {row.target ? (
                  <>
                    {row.target.policy_name} <span className="font-normal text-fg-muted">v{row.target.version}</span>
                  </>
                ) : (
                  <span className="font-normal text-fg-muted">{t.protection.unassignedRow}</span>
                )}
              </span>
              {row.target ? <span className="text-fg-muted">{rolloutText(t, row)}</span> : null}
              <span className="text-xs text-fg-subtle">
                <DateTime value={row.created_at} />
                {row.superseded_at ? ` · ${t.protection.until(fmt.dateTime(row.superseded_at))}` : null}
              </span>
              {onRestore && row.superseded_at && row.target ? (
                <Button size="sm" variant="ghost" className="ml-auto" onClick={() => onRestore(row)}>
                  <RotateCcw />
                  {t.protection.restore}
                </Button>
              ) : null}
            </li>
          ))}
        </ol>
      )}
      <LoadMore list={history} className="mt-3" />
    </div>
  );
}
