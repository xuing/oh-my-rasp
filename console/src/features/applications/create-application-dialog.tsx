import { zodResolver } from "@hookform/resolvers/zod";
import { useNavigate } from "@tanstack/react-router";
import { Plus, X } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { useFieldArray } from "react-hook-form";
import { z } from "zod";
import { createApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { ApplicationCreated } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, type ErrorPlaces, listError, useEditForm } from "@/lib/form";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Button, IconButton } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field, FieldProblem } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Select } from "@/ui/select";
import { FormError } from "@/ui/form-error";
import { applicationDescriptionSchema, applicationNameSchema, environmentKinds, environmentSchema } from "./schemas";
import { SecretReveal } from "./secret-reveal";
import { useMe } from "@/api/me";
import { firstAppPage } from "@/shell/nav";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/description": "description",
  "/environments": "environments.root",
  "/environments/#/name": "environments.#.name",
  "/environments/#/kind": "environments.#.kind",
};

export function CreateApplicationDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => unknown }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <CreateApplication close={() => onOpenChange(false)} />
    </Dialog>
  );
}

/** The form, then, once the application exists, its secret: the form and its unsaved-edits guard are gone by then. */
function CreateApplication({ close }: { close: () => unknown }) {
  const [created, setCreated] = useState<ApplicationCreated | null>(null);
  return created ? <CreatedApplication created={created} close={close} /> : <CreateApplicationForm onCreated={setCreated} close={close} />;
}

/** The secret is shown once: leaving any way but these two buttons asks first. */
function CreatedApplication({ created, close }: { created: ApplicationCreated; close: () => unknown }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const me = useMe();
  // A new application has no instance yet, and its Instances page is where one is installed, for a caller who may see it.
  const entry = me.can("agents:read") ? "/apps/$appId/instances" : firstAppPage(me.capabilities);
  const revealed = useDiscardGuard(true, {
    title: t.applications.secretLeaveTitle,
    description: t.applications.secretLeaveBody,
    confirmLabel: t.applications.secretLeave,
  });
  return (
    <>
      <DialogContent
        dismissible={false}
        className="max-w-2xl"
        title={t.applications.createdTitle(created.application.name)}
        footer={
          <>
            <Button onClick={() => void revealed.leave(close)}>{t.common.close}</Button>
            <Button
              variant="primary"
              onClick={() =>
                void revealed.leave(async () => {
                  await close();
                  await navigate({ to: entry, params: { appId: created.application.id } });
                })
              }
            >
              {t.applications.openApplication}
            </Button>
          </>
        }
      >
        <SecretReveal app={created.application} secret={created.secret} />
      </DialogContent>
      {revealed.dialog}
    </>
  );
}

function CreateApplicationForm({ onCreated, close }: { onCreated: (created: ApplicationCreated) => void; close: () => unknown }) {
  const { t } = useI18n();
  const schema = useMemo(
    () =>
      z.object({
        name: applicationNameSchema(t),
        description: applicationDescriptionSchema(t),
        environments: z
          .array(environmentSchema(t))
          .min(1)
          .max(10)
          .superRefine((environments, context) => {
            const seen = new Set<string>();
            environments.forEach((environment, index) => {
              if (seen.has(environment.name)) context.addIssue({ code: "custom", path: [index, "name"], message: t.applications.envNameDuplicate });
              seen.add(environment.name);
            });
          }),
      }),
    [t],
  );
  type Values = z.input<typeof schema>;
  const defaults: Values = { name: "", description: "", environments: [{ name: "production", kind: "production" }] };
  const { form, changed, submit, saved } = useEditForm(defaults, zodResolver(schema), 0);
  const environments = useFieldArray({ control: form.control, name: "environments" });
  const environmentsId = useId();
  const create = useAction(
    {
      ...createApplicationMutation(),
      onSuccess: (result) => {
        saved();
        onCreated(result);
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );

  const guard = useDiscardGuard(changed.size > 0, { busy: create.isPending });
  const onSubmit = submit((values) =>
    create.run({ body: { name: values.name, description: values.description || undefined, environments: values.environments } }),
  );
  const { errors } = form.formState;

  return (
    <>
      <DialogContent
        className="max-w-xl"
        title={t.applications.create}
        description={t.applications.createBody}
        busy={create.isPending}
        footer={
          <>
            <Button onClick={() => guard.confirm(close)} disabled={create.isPending}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="create-application" variant="primary" pending={create.isPending}>
              {t.common.create}
            </Button>
          </>
        }
      >
        <form id="create-application" onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-4">
          <Field label={t.applications.name} hint={t.applications.nameHint} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} maxLength={80} />}
          </Field>
          <Field label={t.applications.descriptionLabel} aside={t.common.optional} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={2} maxLength={500} />}
          </Field>
          <fieldset className="grid gap-2" aria-describedby={listError(errors.environments) ? environmentsId : undefined}>
            <legend className="mb-1.5 text-sm font-medium">{t.applications.environments}</legend>
            {environments.fields.map((field, index) => (
              <div key={field.id} className="grid grid-cols-[minmax(0,1fr)_10rem_auto] items-start gap-2">
                <Field
                  label={t.applications.environmentControl.name(index + 1)}
                  className="[&>label]:sr-only"
                  error={errors.environments?.[index]?.name?.message}
                >
                  {(control) => <Input {...control} {...form.register(`environments.${index}.name`)} spellCheck={false} autoCapitalize="none" />}
                </Field>
                <Field
                  label={t.applications.environmentControl.kind(index + 1)}
                  className="[&>label]:sr-only"
                  error={errors.environments?.[index]?.kind?.message}
                >
                  {(control) => (
                    <Select
                      {...control}
                      value={form.watch(`environments.${index}.kind`)}
                      onValueChange={(kind) => form.setValue(`environments.${index}.kind`, kind)}
                      options={environmentKinds.map((kind) => ({ value: kind, label: t.environmentKind[kind] }))}
                    />
                  )}
                </Field>
                <IconButton
                  size="icon"
                  label={t.applications.environmentControl.remove(index + 1)}
                  disabled={environments.fields.length === 1}
                  onClick={() => environments.remove(index)}
                >
                  <X />
                </IconButton>
              </div>
            ))}
            <p className="text-xs text-fg-subtle">{t.applications.envNameHint}</p>
            <FieldProblem id={environmentsId} error={{ message: listError(errors.environments) }} />
            {environments.fields.length < 10 ? (
              <Button variant="ghost" size="sm" className="w-fit" onClick={() => environments.append({ name: "", kind: "other" })}>
                <Plus />
                {t.applications.addEnvironment}
              </Button>
            ) : null}
          </fieldset>
          <FormError form={form} />
        </form>
      </DialogContent>
      {guard.dialog}
    </>
  );
}
