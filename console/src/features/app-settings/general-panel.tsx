import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { z } from "zod";
import { updateApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, changedFields, useEditForm } from "@/lib/form";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Panel } from "@/ui/page";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Notice } from "@/ui/states";
import { applicationDescriptionSchema, applicationNameSchema } from "../applications/schemas";

export function GeneralPanel({ app, canManage }: { app: Application; canManage: boolean }) {
  const { t } = useI18n();
  const schema = useMemo(() => z.object({ name: applicationNameSchema(t), description: applicationDescriptionSchema(t) }), [t]);
  const server = { name: app.name, description: app.description };
  const { form, changed, incoming } = useEditForm(server, zodResolver(schema));
  const save = useAction(
    {
      ...updateApplicationMutation(),
      onSuccess: () => {
        toast.success(t.appSettings.saved);
      },
      onError: (error) => applyFieldErrors(form, error, t),
    },
    "inline",
  );
  const guard = useDiscardGuard(changed.size > 0, { busy: save.isPending });
  const submit = form.handleSubmit((next) => {
    const edits = changedFields(server, next);
    const body = {
      ...(edits.has("name") ? { name: next.name } : {}),
      ...(edits.has("description") ? { description: next.description } : {}),
    };
    if (Object.keys(body).length > 0) save.run({ path: { appID: app.id }, body });
    else form.reset(server);
  });
  const { errors } = form.formState;
  const dirty = changed.size > 0;

  return (
    <Panel title={t.appSettings.general}>
      <form onSubmit={submit} noValidate className="grid max-w-xl gap-4">
        {incoming ? <Notice tone="warn">{t.common.changedElsewhere}</Notice> : null}
        <Field label={t.applications.name} error={errors.name?.message}>
          {(control) => <Input {...control} {...form.register("name")} maxLength={80} readOnly={!canManage} />}
        </Field>
        <Field label={t.applications.descriptionLabel} aside={t.common.optional} error={errors.description?.message}>
          {(control) => <Textarea {...control} {...form.register("description")} rows={2} maxLength={500} readOnly={!canManage} />}
        </Field>
        <FormError errors={errors} />
        {canManage ? (
          <div className="flex gap-2">
            <Button type="submit" variant="primary" disabled={!dirty} pending={save.isPending}>
              {t.common.saveChanges}
            </Button>
            {dirty ? <Button onClick={() => guard.confirm(() => form.reset(server))}>{t.common.discard}</Button> : null}
          </div>
        ) : null}
      </form>
      {guard.dialog}
    </Panel>
  );
}
