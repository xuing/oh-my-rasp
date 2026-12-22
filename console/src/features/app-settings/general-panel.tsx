import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { z } from "zod";
import { updateApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application } from "@/api/gen/types.gen";
import { useApplicationsFetchedAt, useMe } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Panel } from "@/ui/page";
import { toast } from "@/ui/toaster";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Notice } from "@/ui/states";
import { applicationDescriptionSchema, applicationNameSchema } from "../applications/schemas";
import { PanelFormFooter } from "@/ui/form-footer";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/description": "description",
};

export function GeneralPanel({ app }: { app: Application }) {
  const { t } = useI18n();
  const editable = useMe().may("updateApplication");
  const schema = useMemo(() => z.object({ name: applicationNameSchema(t), description: applicationDescriptionSchema(t) }), [t]);
  const server = { name: app.name, description: app.description };
  const { form, changed, incoming, submit, saved, discard } = useEditForm(server, zodResolver(schema), useApplicationsFetchedAt(), app.revision);
  const save = useAction(
    {
      ...updateApplicationMutation(),
      onSuccess: (updated) => {
        saved(updated);
        toast.success(t.appSettings.saved);
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const guard = useDiscardGuard(changed.size > 0, { busy: save.isPending });
  const onSubmit = submit((next, edits, revision) => {
    const body = {
      ...(edits.has("name") ? { name: next.name } : {}),
      ...(edits.has("description") ? { description: next.description } : {}),
    };
    if (Object.keys(body).length > 0) save.run({ path: { appID: app.id }, body: { ...body, expected_revision: revision } });
  });
  const { errors } = form.formState;
  const dirty = changed.size > 0;

  return (
    <Panel title={t.appSettings.general}>
      <form onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-4">
        {incoming ? <Notice tone="warn">{t.common.changedElsewhere}</Notice> : null}
        <Field label={t.applications.name} error={errors.name?.message}>
          {(control) => <Input {...control} {...form.register("name")} maxLength={80} readOnly={!editable} />}
        </Field>
        <Field label={t.applications.descriptionLabel} optional error={errors.description?.message}>
          {(control) => <Textarea {...control} {...form.register("description")} rows={2} maxLength={500} readOnly={!editable} />}
        </Field>
        {editable ? <PanelFormFooter form={form} dirty={dirty} pending={save.isPending} onDiscard={() => guard.confirm(discard)} /> : null}
      </form>
      {guard.dialog}
    </Panel>
  );
}
