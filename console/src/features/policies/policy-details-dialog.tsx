import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { updatePolicyMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Policy, PolicyPatch } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { nameSchema, textSchema } from "@/lib/text-schemas";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { policyQueries } from "./presentation";

export function PolicyDetailsDialog({ policy, open, onOpenChange }: { policy: Policy; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const schema = useMemo(() => z.object({ name: nameSchema(t), description: textSchema(t, 500) }), [t]);
  type Values = z.input<typeof schema>;
  const values: Values = { name: policy.name, description: policy.description };
  const form = useForm<Values, unknown, z.output<typeof schema>>({ resolver: zodResolver(schema), values });
  const save = useAction({
    ...updatePolicyMutation(),
    onSuccess: (updated) => {
      toast.success(t.policies.detailsSaved(updated.name));
      void invalidateOperations(queryClient, policyQueries);
      onOpenChange(false);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });
  const submit = form.handleSubmit((next) => {
    const body: PolicyPatch = {};
    if (next.name !== policy.name) body.name = next.name;
    if (next.description !== policy.description) body.description = next.description;
    if (Object.keys(body).length === 0) return onOpenChange(false);
    save.run({ path: { policyID: policy.id }, body });
  });
  const { errors } = form.formState;

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) form.reset(values);
        onOpenChange(next);
      }}
    >
      <DialogContent
        title={t.policies.detailsTitle}
        footer={
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="policy-details" variant="primary" pending={save.isPending}>
              {t.common.saveChanges}
            </Button>
          </>
        }
      >
        <form id="policy-details" onSubmit={(event) => void submit(event)} noValidate className="grid gap-4">
          <Field label={t.policies.name} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} autoComplete="off" />}
          </Field>
          <Field label={t.policies.descriptionLabel} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={3} />}
          </Field>
        </form>
      </DialogContent>
    </Dialog>
  );
}
