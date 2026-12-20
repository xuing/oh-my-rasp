import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { updatePolicyMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Policy, PolicyPatch } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { useDiscardGuard } from "@/ui/discard-guard";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { nameSchema, textSchema } from "@/lib/text-schemas";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { FormError } from "@/ui/form-error";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/description": "description",
};

export function PolicyDetailsDialog({
  policy,
  fetchedAt,
  open,
  onOpenChange,
}: {
  policy: Policy;
  fetchedAt: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <PolicyDetails policy={policy} fetchedAt={fetchedAt} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function PolicyDetails({ policy, fetchedAt, close }: { policy: Policy; fetchedAt: number; close: () => void }) {
  const { t } = useI18n();
  const schema = useMemo(() => z.object({ name: nameSchema(t), description: textSchema(t, 500) }), [t]);
  type Values = z.input<typeof schema>;
  const server: Values = { name: policy.name, description: policy.description };
  const { form, changed, submit, saved } = useEditForm(server, zodResolver(schema), fetchedAt, policy.revision);
  const save = useAction(
    {
      ...updatePolicyMutation(),
      onSuccess: (updated) => {
        saved(updated);
        toast.success(t.policies.detailsSaved(updated.name));
        return guard.leave(close);
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const guard = useDiscardGuard(changed.size > 0, { busy: save.isPending });
  const onSubmit = submit((next, edits, revision) => {
    const body: Omit<PolicyPatch, "expected_revision"> = {};
    if (edits.has("name")) body.name = next.name;
    if (edits.has("description")) body.description = next.description;
    if (Object.keys(body).length === 0) return close();
    save.run({ path: { policyID: policy.id }, body: { ...body, expected_revision: revision } });
  });
  const { errors } = form.formState;

  return (
    <>
      <DialogContent
        title={t.policies.detailsTitle}
        busy={save.isPending}
        footer={
          <>
            <Button variant="ghost" onClick={() => guard.confirm(close)} disabled={save.isPending}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="policy-details" variant="primary" pending={save.isPending}>
              {t.common.saveChanges}
            </Button>
          </>
        }
      >
        <form id="policy-details" onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-4">
          <Field label={t.policies.name} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} autoComplete="off" />}
          </Field>
          <Field label={t.policies.descriptionLabel} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={3} />}
          </Field>
          <FormError form={form} />
        </form>
      </DialogContent>
      {guard.dialog}
    </>
  );
}
