import { useState } from "react";
import { toast } from "@/ui/toaster";
import { errorMessage, isStale } from "@/api/errors";
import { createPolicyVersionMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Policy, RuleInput } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";
import { describeChanges } from "./presentation";
import type { RuleDiff } from "./rules";

const noteLimit = 200;

/** `eligible` is the editor's live verdict: a check that turns up a problem after the dialog opened holds the save here too. */
type SaveProps = { policy: Policy; basedOnLatest: number; rules: RuleInput[]; diff: RuleDiff; eligible: boolean; onSaved: (version: number) => unknown };

export function SaveVersionDialog({ open, onOpenChange, ...save }: SaveProps & { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <SaveVersion {...save} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function SaveVersion({ policy, basedOnLatest, rules, diff, eligible, onSaved, close }: SaveProps & { close: () => void }) {
  const { t } = useI18n();
  const [note, setNote] = useState("");
  // Refused because another version was created after the draft began: the refetch every conflict makes brings it in,
  // this dialog names it, and saving again is made against the latest the person has now been shown.
  const [superseded, setSuperseded] = useState(false);
  const against = superseded ? (policy.latest_version ?? 0) : basedOnLatest;
  const latest = policy.versions[0]?.version ?? 0;
  const save = useAction(
    {
      ...createPolicyVersionMutation(),
      onSuccess: async (version) => {
        toast.success(version.version <= latest ? t.policies.sameAsLatest(version.version) : t.policies.saved(policy.name, version.version));
        close();
        return onSaved(version.version);
      },
      onError: (error) => {
        if (isStale(error)) setSuperseded(true);
      },
    },
    "inline",
  );
  const summary = describeChanges(t, diff);
  const tooLong = note.trim().length > noteLimit;

  return (
    <DialogContent
      title={t.policies.saveTitle}
      description={summary}
      busy={save.isPending}
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={save.isPending}>
            {t.common.cancel}
          </Button>
          <Button
            variant="primary"
            disabled={tooLong || !eligible}
            pending={save.isPending}
            onClick={() => eligible && save.run({ path: { policyID: policy.id }, body: { rules, note: note.trim() || undefined, based_on_latest: against } })}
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
        {!eligible && !save.isPending ? <Notice tone="warn">{t.policies.saveHeld}</Notice> : null}
        {save.isError && !isStale(save.error) ? (
          <Notice tone="danger">{errorMessage(save.error, t)}</Notice>
        ) : superseded ? (
          <Notice tone="warn">{t.policies.superseded(policy.latest_version ?? 0)}</Notice>
        ) : null}
      </div>
    </DialogContent>
  );
}
