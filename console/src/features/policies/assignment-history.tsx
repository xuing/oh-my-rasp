import { useInfiniteQuery } from "@tanstack/react-query";
import { RotateCcw } from "lucide-react";
import { useState } from "react";
import { listPolicyAssignmentHistoryInfiniteOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyScope } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { cursorPaging } from "@/api/paging";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { LoadMore } from "@/ui/load-more";
import { ErrorState, Skeleton } from "@/ui/states";
import { DateTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { type ChangeRequest, ChangeConfirmDialog } from "./assignment-change";
import { rolloutText } from "./presentation";

/**
 * A scope's assignments, newest first. Who may manage policies can restore any superseded one, after reading what
 * the restore would change. `label` names the scope in the confirmation toast.
 */
export function AssignmentHistory({ scope, label }: { scope: PolicyScope; label: string }) {
  const { t, fmt } = useI18n();
  const { may } = useMe();
  const [restoring, setRestoring] = useState<ChangeRequest | null>(null);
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
              {may("createPolicyAssignment") && row.superseded_at && row.target ? (
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  onClick={() =>
                    row.target &&
                    setRestoring({
                      draft: { scope, action: "restore", assignment_id: row.id },
                      title: t.protection.restoreTitle(row.target.policy_name, row.target.version),
                      description: t.protection.restoreBody,
                      confirmLabel: t.protection.restore,
                    })
                  }
                >
                  <RotateCcw />
                  {t.protection.restore}
                </Button>
              ) : null}
            </li>
          ))}
        </ol>
      )}
      <LoadMore list={history} className="mt-3" />
      <ChangeConfirmDialog
        request={restoring}
        onOpenChange={(open) => !open && setRestoring(null)}
        onDone={() => toast.success(t.protection.restoredToast(label))}
      />
    </div>
  );
}
