import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { useState } from "react";
import { errorMessage, isApiError, isStale } from "@/api/errors";
import { createPolicyAssignmentMutation } from "@/api/gen/@tanstack/react-query.gen";
import { previewPolicyAssignment } from "@/api/gen/sdk.gen";
import type { PolicyAssignment, PolicyAssignmentDraft, PolicyAssignmentPreview, PolicyChange, PolicyRef } from "@/api/gen/types.gen";
import { postReadOptions } from "@/api/post-read";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "@/ui/button";
import { useDebounced } from "@/lib/use-debounced";
import { SubjectDialog, DialogContent } from "@/ui/dialog";
import { Spinner } from "@/ui/spinner";
import { Notice } from "@/ui/states";
import { samePolicy } from "./coverage";
import { VersionChanges } from "./rule-changes";
import { scopeName } from "./presentation";
import { FormFooter } from "@/ui/form-footer";

/**
 * One assignment change, previewed before it is made: the preview runs on the settled draft, and the change is
 * sent with the revision that preview was computed at, so the person confirms exactly the blast radius they saw.
 * A stale revision refreshes the preview and asks them to look again.
 */
export function useAssignmentChange(draft: PolicyAssignmentDraft | undefined, onDone: (assignment: PolicyAssignment) => void) {
  const debounced = useDebounced(draft, 250);
  const preview = useQuery({
    ...postReadOptions("previewPolicyAssignment", previewPolicyAssignment, debounced.value ?? ({} as PolicyAssignmentDraft)),
    enabled: debounced.value !== undefined,
    placeholderData: keepPreviousData,
  });
  const [stale, setStale] = useState(false);
  const change = useAction(
    {
      ...createPolicyAssignmentMutation(),
      onSuccess: (assignment) => {
        onDone(assignment);
      },
      onError: (error) => {
        if (!isStale(error)) return;
        setStale(true);
      },
    },
    "inline",
  );
  const ready = draft !== undefined && debounced.settled && preview.isSuccess && !preview.isFetching && !preview.isPlaceholderData;
  const submit = () => {
    if (!ready || !draft || !preview.data) return;
    setStale(false);
    change.run({ body: { ...draft, expected_revision: preview.data.revision } });
  };
  return { preview, ready, submit, stale, change };
}

/** A version with rules that is still not allowed to run has one that reads the container's URI. */
const readsContainerUri = (error: unknown) => isApiError(error) && error.fields.some(({ path, code }) => code === "not_allowed" && path === "/version");

/** `onPercent` lets the preview offer the smallest canary that reaches anyone. */
export function ChangePreview({ state, onPercent }: { state: ReturnType<typeof useAssignmentChange>; onPercent?: (percent: number) => void }) {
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
          <p className="text-danger-text">
            {readsContainerUri(preview.error) ? t.policies.readsContainerUri : errorMessage(preview.error, t, { conflict: t.policies.canaryConflict })}
          </p>
        ) : !preview.data ? (
          <p className="flex items-center gap-2 text-fg-muted">
            <Spinner />
            {t.policies.previewing}
          </p>
        ) : (
          <PreviewSummary preview={preview.data} pending={!ready} onPercent={onPercent} />
        )}
      </section>
    </>
  );
}

/** What each instance runs now and what it would run, so the change is read before it is made. */
function PreviewSummary({
  preview,
  pending,
  onPercent,
}: {
  preview: PolicyAssignmentPreview;
  pending: boolean;
  onPercent: ((percent: number) => void) | undefined;
}) {
  const { t, fmt } = useI18n();
  const instances = (n: number) => t.policies.instances(n, fmt.number(n));
  const total = (changes: readonly PolicyChange[]) => changes.reduce((sum, change) => sum + change.agents, 0);
  const moved = preview.changes.filter((change) => !samePolicy(change.from, change.to));
  const kept = preview.changes.filter((change) => samePolicy(change.from, change.to));
  const percent = preview.canary_percent ?? 100;
  const smallest = preview.smallest_canary_percent;
  const reachesNone = percent < 100 && smallest !== undefined && percent < smallest;
  return (
    <div className={cn("grid gap-2 transition-opacity", pending && "opacity-60")}>
      {preview.affected_agents === 0 ? <p className="text-fg-muted">{t.policies.reachesNone}</p> : null}
      {moved.length > 0 ? (
        <div className="grid gap-1">
          <p className="font-medium text-fg">{t.policies.goFrom(total(moved), instances(total(moved)))}</p>
          <ul className="grid gap-1">
            {moved.map((change) => (
              <li key={`${refKey(change.from)}>${refKey(change.to)}`} className="flex flex-wrap items-center gap-x-2">
                {moved.length > 1 ? <span className="min-w-20 text-fg-muted tnum">{instances(change.agents)}</span> : null}
                <Version policy={change.from} />
                <ArrowRight aria-label="→" className="size-3.5 shrink-0 text-fg-subtle" />
                <Version policy={change.to} after />
              </li>
            ))}
          </ul>
          {moved.map(({ from, to }) =>
            from && to && from.policy_id === to.policy_id ? (
              <details key={`${refKey(from)}>${refKey(to)}`} className="mt-1">
                <summary className="w-fit cursor-pointer rounded text-fg-muted hover:text-fg">{t.policies.changesSince(from.version)}</summary>
                <div className="mt-2">
                  <VersionChanges policyId={to.policy_id} from={from.version} to={to.version} />
                </div>
              </details>
            ) : null,
          )}
        </div>
      ) : null}
      {kept.length > 0 ? (
        <div className="grid gap-1 text-fg-muted">
          <p>{t.policies.stayOn(total(kept), instances(total(kept)))}</p>
          <p className="flex flex-wrap gap-x-3">
            {kept.map((change) => (
              <Version key={refKey(change.from)} policy={change.from} />
            ))}
          </p>
        </div>
      ) : null}
      {reachesNone ? (
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-warn-text">{t.policies.canaryEmpty(fmt.percent(percent / 100, 0), fmt.percent(smallest / 100, 0))}</p>
          {onPercent && smallest < 100 ? (
            <Button size="sm" onClick={() => onPercent(smallest)}>
              {t.policies.usePercent(fmt.percent(smallest / 100, 0))}
            </Button>
          ) : null}
        </div>
      ) : null}
      {preview.overridden_scopes.length > 0 ? (
        <div>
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

const refKey = (policy: PolicyRef | undefined) => (policy ? `${policy.policy_id}:${policy.version}` : "");

function Version({ policy, after = false }: { policy: PolicyRef | undefined; after?: boolean }) {
  const { t } = useI18n();
  if (!policy) return <span className={after ? "font-medium text-warn-text" : "text-fg-muted"}>{t.policies.noPolicyNow}</span>;
  return (
    <span className={after ? "font-medium text-fg" : undefined}>
      {policy.policy_name || policy.policy_id} <span className="tnum">v{policy.version}</span>
    </span>
  );
}

/** An unassign or restore, with the words that describe it to the operator. */
export type ChangeRequest = { draft: PolicyAssignmentDraft; title: string; description: string; confirmLabel: string };

/** Unassign or restore: no choices to make, only the blast radius to read before confirming. */
export function ChangeConfirmDialog({
  request,
  onOpenChange,
  onDone,
}: {
  request: ChangeRequest | null;
  onOpenChange: (open: boolean) => void;
  onDone: (assignment: PolicyAssignment) => void;
}) {
  return (
    <SubjectDialog subject={request} onOpenChange={onOpenChange}>
      {(shown) => <ChangeConfirm {...shown} close={() => onOpenChange(false)} onDone={onDone} />}
    </SubjectDialog>
  );
}

function ChangeConfirm({
  draft,
  title,
  description,
  confirmLabel,
  close,
  onDone,
}: ChangeRequest & { close: () => void; onDone: (assignment: PolicyAssignment) => void }) {
  const state = useAssignmentChange(draft, (assignment) => {
    onDone(assignment);
    close();
  });
  return (
    <DialogContent
      title={title}
      description={description}
      busy={state.change.isPending}
      footer={
        <FormFooter submit={confirmLabel} onSubmit={state.submit} tone="danger" onCancel={close} pending={state.change.isPending} disabled={!state.ready} />
      }
    >
      <div className="grid gap-3">
        <ChangePreview state={state} />
      </div>
    </DialogContent>
  );
}
