import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { updateApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Panel } from "@/ui/page";
import { Notice } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { applicationDescriptionSchema, applicationNameSchema } from "../applications/schemas";

export function GeneralPanel({ app, canManage }: { app: Application; canManage: boolean }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const schema = useMemo(() => z.object({ name: applicationNameSchema(t), description: applicationDescriptionSchema(t) }), [t]);
  const values = { name: app.name, description: app.description };
  const form = useForm<z.input<typeof schema>, unknown, z.output<typeof schema>>({ resolver: zodResolver(schema), values });
  const save = useAction({
    ...updateApplicationMutation(),
    onSuccess: () => {
      toast.success(t.appSettings.saved);
      void invalidateOperations(queryClient, ["listApplications", "getApplication"]);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });
  const submit = form.handleSubmit((next) => {
    const body = {
      ...(next.name !== app.name ? { name: next.name } : {}),
      ...(next.description !== app.description ? { description: next.description } : {}),
    };
    if (Object.keys(body).length > 0) save.run({ path: { appID: app.id }, body });
  });
  const { errors, isDirty } = form.formState;

  return (
    <Panel title={t.appSettings.general}>
      <form onSubmit={submit} noValidate className="grid max-w-xl gap-4">
        <Field label={t.applications.name} error={errors.name?.message}>
          {(control) => <Input {...control} {...form.register("name")} maxLength={80} readOnly={!canManage} />}
        </Field>
        <Field label={t.applications.descriptionLabel} aside={t.common.optional} error={errors.description?.message}>
          {(control) => <Textarea {...control} {...form.register("description")} rows={2} maxLength={500} readOnly={!canManage} />}
        </Field>
        {save.isError && Object.keys(errors).length === 0 ? <Notice tone="danger">{errorMessage(save.error, t)}</Notice> : null}
        {canManage ? (
          <div className="flex gap-2">
            <Button type="submit" variant="primary" disabled={!isDirty} pending={save.isPending}>
              {t.common.saveChanges}
            </Button>
            {isDirty ? <Button onClick={() => form.reset(values)}>{t.common.discard}</Button> : null}
          </div>
        ) : null}
      </form>
    </Panel>
  );
}
