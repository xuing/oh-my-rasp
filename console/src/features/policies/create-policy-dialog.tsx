import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useMemo } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { createPolicyMutation, getPolicyVersionOptions, listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import { useApplications } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { nameSchema, textSchema } from "@/lib/text-schemas";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { FormError } from "@/ui/form-error";
import { normalizeRule } from "./rules";

const organization = "*";

export function CreatePolicyDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const applications = useApplications();
  const policies = useQuery({ ...listPoliciesOptions(), enabled: open });
  const copyable = policies.data?.items.filter((policy) => policy.latest_version !== undefined) ?? [];
  const schema = useMemo(
    () =>
      z
        .object({
          name: nameSchema(t),
          description: textSchema(t, 500),
          owner: z.string(),
          start: z.enum(["defaults", "copy"]),
          copyFrom: z.string(),
        })
        .refine((values) => values.start === "defaults" || values.copyFrom !== "", { path: ["copyFrom"], message: t.errors.field.required }),
    [t],
  );
  type Values = z.input<typeof schema>;
  const defaults: Values = { name: "", description: "", owner: organization, start: "defaults", copyFrom: "" };
  const form = useForm<Values, unknown, z.output<typeof schema>>({ resolver: zodResolver(schema), defaultValues: defaults });
  const create = useAction(
    {
      ...createPolicyMutation(),
      onSuccess: (policy) => {
        toast.success(t.policies.created(policy.name));
        onOpenChange(false);
        void navigate({ to: "/policies/$policyId", params: { policyId: policy.id } });
      },
      onError: (error) => applyFieldErrors(form, error, t),
    },
    "inline",
  );
  const copying = useAction(
    {
      meta: { invalidates: false },
      mutationFn: async (policyId: string) => {
        const source = copyable.find((policy) => policy.id === policyId);
        if (source?.latest_version === undefined) return undefined;
        const version = await queryClient.fetchQuery(getPolicyVersionOptions({ path: { policyID: source.id, version: source.latest_version } }));
        return version.rules.map((rule) => {
          const { id: _id, ...copy } = normalizeRule(rule);
          return copy;
        });
      },
    },
    "inline",
  );

  const close = (next: boolean) => {
    if (!next) {
      form.reset(defaults);
      create.reset();
      copying.reset();
    }
    onOpenChange(next);
  };
  const submit = form.handleSubmit(async (values) => {
    const rules = values.start === "copy" ? await copying.mutateAsync(values.copyFrom).catch(() => undefined) : undefined;
    if (values.start === "copy" && !rules?.length) return;
    create.run({
      body: {
        name: values.name,
        description: values.description || undefined,
        application_id: values.owner === organization ? undefined : values.owner,
        rules,
      },
    });
  });
  const { errors } = form.formState;
  const start = form.watch("start");

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        title={t.policies.create}
        footer={
          <>
            <Button variant="ghost" onClick={() => close(false)}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="create-policy" variant="primary" pending={create.isPending || copying.isPending}>
              {t.policies.create}
            </Button>
          </>
        }
      >
        <form id="create-policy" onSubmit={(event) => void submit(event)} className="grid gap-4" noValidate>
          <Field label={t.policies.name} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} autoComplete="off" />}
          </Field>
          <Field label={t.policies.descriptionLabel} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={2} />}
          </Field>
          <Field label={t.policies.owner} hint={t.policies.ownerHint}>
            {(control) => (
              <Controller
                control={form.control}
                name="owner"
                render={({ field }) => (
                  <Select
                    {...control}
                    value={field.value}
                    onValueChange={field.onChange}
                    options={[{ value: organization, label: t.policies.organizationWide }, ...applications.map((app) => ({ value: app.id, label: app.name }))]}
                  />
                )}
              />
            )}
          </Field>
          <Field label={t.policies.startFrom}>
            {() => (
              <Controller
                control={form.control}
                name="start"
                render={({ field }) => (
                  <Segmented
                    label={t.policies.startFrom}
                    value={field.value}
                    onValueChange={field.onChange}
                    options={[
                      { value: "defaults", label: t.policies.startDefaults },
                      { value: "copy", label: t.policies.startCopy, disabled: copyable.length === 0 },
                    ]}
                  />
                )}
              />
            )}
          </Field>
          {start === "copy" ? (
            <Field label={t.policies.copyOf} hint={t.policies.copyHint} error={errors.copyFrom?.message}>
              {(control) => (
                <Controller
                  control={form.control}
                  name="copyFrom"
                  render={({ field }) => (
                    <Select
                      {...control}
                      value={field.value}
                      onValueChange={field.onChange}
                      placeholder={t.common.choose}
                      options={copyable.map((policy) => ({ value: policy.id, label: policy.name, hint: `v${policy.latest_version}` }))}
                    />
                  )}
                />
              )}
            </Field>
          ) : null}
          {copying.isError ? <Notice tone="danger">{errorMessage(copying.error, t)}</Notice> : null}
          <FormError errors={errors} />
        </form>
      </DialogContent>
    </Dialog>
  );
}
