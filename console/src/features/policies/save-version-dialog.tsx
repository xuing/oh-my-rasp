import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "@/ui/toaster";
import { errorMessage } from "@/api/errors";
import { createPolicyVersionMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Policy, RuleInput } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";
import { policyQueries } from "./presentation";
import type { RuleDiff } from "./rules";

const noteLimit = 200;

export function SaveVersionDialog({
  open,
  onOpenChange,
  policy,
  rules,
  diff,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  policy: Policy;
  rules: RuleInput[];
  diff: RuleDiff;
  onSaved: (version: number) => void;
}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const latest = policy.versions[0]?.version ?? 0;
  const save = useAction({
    ...createPolicyVersionMutation(),
    onSuccess: async (version) => {
      toast.success(version.version <= latest ? t.policies.sameAsLatest(version.version) : t.policies.saved(policy.name, version.version));
      await invalidateOperations(queryClient, policyQueries);
      setNote("");
      onOpenChange(false);
      onSaved(version.version);
    },
  });
  const summary = [
    diff.added && t.policies.added(diff.added),
    diff.removed && t.policies.removed(diff.removed),
    diff.changed && t.policies.changed(diff.changed),
    diff.reordered && t.policies.reordered,
  ]
    .filter(Boolean)
    .join(" · ");
  const tooLong = note.trim().length > noteLimit;

  return (
    <Dialog open={open} onOpenChange={(next) => !save.isPending && onOpenChange(next)}>
      <DialogContent
        title={t.policies.saveTitle}
        description={summary}
        footer={
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={save.isPending}>
              {t.common.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={tooLong}
              pending={save.isPending}
              onClick={() => save.run({ path: { policyID: policy.id }, body: { rules, note: note.trim() || undefined } })}
            >
              {t.policies.saveVersion}
            </Button>
          </>
        }
      >
        <div className="grid gap-4">
          <Field label={t.policies.note} error={tooLong ? t.validation.atMost(noteLimit) : undefined}>
            {(control) => (
              <Input {...control} value={note} onChange={(event) => setNote(event.target.value)} placeholder={t.policies.notePlaceholder} autoComplete="off" />
            )}
          </Field>
          <p className="text-sm text-fg-muted">{t.policies.saveBody}</p>
          {save.isError ? <Notice tone="danger">{errorMessage(save.error, t)}</Notice> : null}
        </div>
      </DialogContent>
    </Dialog>
  );
}
