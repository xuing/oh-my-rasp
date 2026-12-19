import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { errorMessage, isStale } from "@/api/errors";
import { createPolicyAssignmentMutation } from "@/api/gen/@tanstack/react-query.gen";
import { previewPolicyAssignment } from "@/api/gen/sdk.gen";
import type { PolicyAssignment, PolicyAssignmentDraft, PolicyAssignmentPreview } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { postReadOptions } from "@/api/post-read";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { useDebounced } from "@/lib/use-debounced";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Spinner } from "@/ui/spinner";
import { Notice } from "@/ui/states";
import { policyQueries, scopeName } from "./presentation";

/**
 * One assignment change, previewed before it is made: the preview runs on the settled draft, and the change is
 * sent with the revision that preview was computed at, so the person confirms exactly the blast radius they saw.
 * A stale revision refreshes the preview and asks them to look again.
 */
export function useAssignmentChange(draft: PolicyAssignmentDraft | undefined, onDone: (assignment: PolicyAssignment) => void) {
  const queryClient = useQueryClient();
  const debounced = useDebounced(draft, 250);
  const preview = useQuery({
    ...postReadOptions("previewPolicyAssignment", previewPolicyAssignment, debounced.value ?? ({} as PolicyAssignmentDraft)),
    enabled: debounced.value !== undefined,
    placeholderData: keepPreviousData,
  });
  const [stale, setStale] = useState(false);
  const change = useAction({
    ...createPolicyAssignmentMutation(),
    onSuccess: (assignment) => {
      void invalidateOperations(queryClient, [...policyQueries, "previewPolicyAssignment"]);
      onDone(assignment);
    },
    onError: (error) => {
      if (!isStale(error)) return;
      setStale(true);
      void invalidateOperations(queryClient, ["previewPolicyAssignment", "listPolicyAssignments"]);
    },
  });
  const ready = draft !== undefined && debounced.settled && preview.isSuccess && !preview.isFetching && !preview.isPlaceholderData;
  const submit = () => {
    if (!ready || !draft || !preview.data) return;
    setStale(false);
    change.run({ body: { ...draft, expected_revision: preview.data.revision } });
  };
  return { preview, ready, submit, stale, change };
}

export function ChangePreview({ state }: { state: ReturnType<typeof useAssignmentChange> }) {
  const { t } = useI18n();
  const { preview, ready, stale, change } = state;
  return (
    <>
      {stale ? <Notice tone="warn">{t.policies.stale}</Notice> : null}
      {change.isError && !isStale(change.error) ? (
        <Notice tone="danger">{errorMessage(change.error, t, { conflict: t.policies.canaryConflict })}</Notice>
      ) : null}
      <section aria-live="polite" className="grid gap-2 rounded-lg border bg-surface-2 p-3 text-sm">
        {preview.isError ? (
          <p className="text-danger-text">{errorMessage(preview.error, t, { conflict: t.policies.canaryConflict })}</p>
        ) : !preview.data ? (
          <p className="flex items-center gap-2 text-fg-muted">
            <Spinner />
            {t.policies.previewing}
          </p>
        ) : (
          <PreviewSummary preview={preview.data} pending={!ready} />
        )}
      </section>
    </>
  );
}

function PreviewSummary({ preview, pending }: { preview: PolicyAssignmentPreview; pending: boolean }) {
  const { t, fmt } = useI18n();
  const instances = (n: number) => t.policies.instances(n, fmt.number(n));
  const canary = preview.target && preview.baseline && preview.canary_percent !== undefined && preview.canary_percent < 100;
  return (
    <div className={cn("transition-opacity", pending && "opacity-60")}>
      <p className="font-medium text-fg">{t.policies.decides(instances(preview.affected_agents))}</p>
      {canary && preview.target && preview.baseline ? (
        <ul className="mt-1 grid gap-0.5 text-fg-muted">
          <li>{t.policies.runTarget(instances(preview.target_agents), preview.target.policy_name, preview.target.version)}</li>
          <li>{t.policies.keepBaseline(instances(preview.baseline_agents), preview.baseline.policy_name, preview.baseline.version)}</li>
        </ul>
      ) : null}
      {preview.unprotected_agents ? <p className="mt-1 text-warn-text">{t.policies.unprotected(instances(preview.unprotected_agents))}</p> : null}
      {preview.overridden_scopes.length > 0 ? (
        <div className="mt-2">
          <p className="text-fg-muted">{t.policies.overridden}</p>
          <ul className="mt-1 flex flex-wrap gap-1.5">
            {preview.overridden_scopes.map((scope) => (
              <li key={`${scope.kind}:${scope.application_id ?? ""}:${scope.environment_id ?? ""}`} className="rounded border bg-surface px-1.5 py-0.5 text-xs">
                {scopeName(t, scope)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/** Unassign or restore: no choices to make, only the blast radius to read before confirming. */
export function ChangeConfirmDialog({
  draft,
  title,
  description,
  confirmLabel,
  onOpenChange,
  onDone,
}: {
  draft: PolicyAssignmentDraft | null;
  title: string;
  description: string;
  confirmLabel: string;
  onOpenChange: (open: boolean) => void;
  onDone: (assignment: PolicyAssignment) => void;
}) {
  return draft ? (
    <ChangeConfirm draft={draft} title={title} description={description} confirmLabel={confirmLabel} onOpenChange={onOpenChange} onDone={onDone} />
  ) : null;
}

function ChangeConfirm({
  draft,
  title,
  description,
  confirmLabel,
  onOpenChange,
  onDone,
}: {
  draft: PolicyAssignmentDraft;
  title: string;
  description: string;
  confirmLabel: string;
  onOpenChange: (open: boolean) => void;
  onDone: (assignment: PolicyAssignment) => void;
}) {
  const { t } = useI18n();
  const state = useAssignmentChange(draft, (assignment) => {
    onDone(assignment);
    onOpenChange(false);
  });
  return (
    <Dialog open onOpenChange={(open) => !state.change.isPending && onOpenChange(open)}>
      <DialogContent
        title={title}
        description={description}
        footer={
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={state.change.isPending}>
              {t.common.cancel}
            </Button>
            <Button variant="danger" onClick={state.submit} disabled={!state.ready} pending={state.change.isPending}>
              {confirmLabel}
            </Button>
          </>
        }
      >
        <div className="grid gap-3">
          <ChangePreview state={state} />
        </div>
      </DialogContent>
    </Dialog>
  );
}
