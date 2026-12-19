import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { Plus, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useFieldArray, useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { createApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { ApplicationCreated } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { applicationDescriptionSchema, applicationNameSchema, environmentKinds, environmentSchema } from "./schemas";
import { SecretReveal } from "./secret-reveal";

export function CreateApplicationDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [created, setCreated] = useState<ApplicationCreated | null>(null);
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
  const form = useForm<Values, unknown, z.output<typeof schema>>({ resolver: zodResolver(schema), defaultValues: defaults });
  const environments = useFieldArray({ control: form.control, name: "environments" });
  const create = useAction({
    ...createApplicationMutation(),
    onSuccess: (result) => {
      setCreated(result);
      void invalidateOperations(queryClient, ["listApplications"]);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });

  const close = (next: boolean) => {
    if (!next) {
      form.reset(defaults);
      create.reset();
      setCreated(null);
    }
    onOpenChange(next);
  };
  const submit = form.handleSubmit((values) =>
    create.run({ body: { name: values.name, description: values.description || undefined, environments: values.environments } }),
  );
  const { errors } = form.formState;

  if (created) {
    return (
      <Dialog open={open} onOpenChange={close}>
        <DialogContent
          dismissible={false}
          className="max-w-2xl"
          title={t.applications.createdTitle(created.application.name)}
          footer={
            <>
              <Button onClick={() => close(false)}>{t.common.close}</Button>
              <Button
                variant="primary"
                onClick={() => {
                  close(false);
                  void navigate({ to: "/apps/$appId/instances", params: { appId: created.application.id } });
                }}
              >
                {t.applications.openApplication}
              </Button>
            </>
          }
        >
          <SecretReveal app={created.application} secret={created.secret} />
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        className="max-w-xl"
        title={t.applications.create}
        description={t.applications.createBody}
        footer={
          <>
            <Button onClick={() => close(false)}>{t.common.cancel}</Button>
            <Button type="submit" form="create-application" variant="primary" pending={create.isPending}>
              {t.common.create}
            </Button>
          </>
        }
      >
        <form id="create-application" onSubmit={submit} noValidate className="grid gap-4">
          <Field label={t.applications.name} hint={t.applications.nameHint} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} maxLength={80} />}
          </Field>
          <Field label={t.applications.descriptionLabel} aside={t.common.optional} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={2} maxLength={500} />}
          </Field>
          <fieldset className="grid gap-2">
            <legend className="mb-1.5 text-sm font-medium">{t.applications.environments}</legend>
            {environments.fields.map((field, index) => (
              <div key={field.id} className="grid grid-cols-[minmax(0,1fr)_10rem_auto] items-start gap-2">
                <Field label={t.applications.envName} className="[&>label]:sr-only" error={errors.environments?.[index]?.name?.message}>
                  {(control) => <Input {...control} {...form.register(`environments.${index}.name`)} spellCheck={false} autoCapitalize="none" />}
                </Field>
                <Field label={t.applications.envKind} className="[&>label]:sr-only">
                  {(control) => (
                    <Select
                      {...control}
                      value={form.watch(`environments.${index}.kind`)}
                      onValueChange={(kind) => form.setValue(`environments.${index}.kind`, kind)}
                      options={environmentKinds.map((kind) => ({ value: kind, label: t.environmentKind[kind] }))}
                    />
                  )}
                </Field>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={t.applications.removeEnvironment}
                  disabled={environments.fields.length === 1}
                  onClick={() => environments.remove(index)}
                >
                  <X />
                </Button>
              </div>
            ))}
            <p className="text-xs text-fg-subtle">{t.applications.envNameHint}</p>
            {environments.fields.length < 10 ? (
              <Button variant="ghost" size="sm" className="w-fit" onClick={() => environments.append({ name: "", kind: "other" })}>
                <Plus />
                {t.applications.addEnvironment}
              </Button>
            ) : null}
          </fieldset>
          {create.isError && Object.keys(errors).length === 0 ? <Notice tone="danger">{errorMessage(create.error, t)}</Notice> : null}
        </form>
      </DialogContent>
    </Dialog>
  );
}
