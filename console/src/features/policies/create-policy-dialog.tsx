import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useMemo } from "react";
import { Controller } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { getPolicyVersionOptions, listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import { createPolicy } from "@/api/gen/sdk.gen";
import { useApplications } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { nameSchema, textSchema } from "@/lib/text-schemas";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { FormError } from "@/ui/form-error";
import { useDiscardGuard } from "@/ui/discard-guard";
import { normalizeRule } from "./rules";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/description": "description",
  "/application_id": "owner",
};

const organization = "*";

export function CreatePolicyDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <CreatePolicyForm close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function CreatePolicyForm({ close }: { close: () => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const applications = useApplications();
  const policies = useQuery(listPoliciesOptions());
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
  const { form, changed, submit, saved } = useEditForm(defaults, zodResolver(schema));
  // Copying reads the source's latest version and creates the policy as one action, so Cancel cannot fall between
  // the read and the create, and the dialog stays open until both are done.
  const create = useAction(
    {
      mutationFn: async (values: z.output<typeof schema>) => {
        const source = values.start === "copy" ? copyable.find((policy) => policy.id === values.copyFrom) : undefined;
        const version =
          source?.latest_version === undefined
            ? undefined
            : await queryClient.fetchQuery(getPolicyVersionOptions({ path: { policyID: source.id, version: source.latest_version } }));
        const { data } = await createPolicy({
          body: {
            name: values.name,
            description: values.description || undefined,
            application_id: values.owner === organization ? undefined : values.owner,
            rules: version?.rules.map((rule) => {
              const { id: _id, ...copy } = normalizeRule(rule);
              return copy;
            }),
          },
          throwOnError: true,
        });
        return data;
      },
      onSuccess: (policy) => {
        saved();
        toast.success(t.policies.created(policy.name));
        return guard.leave(() => {
          close();
          return navigate({ to: "/policies/$policyId", params: { policyId: policy.id } });
        });
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const guard = useDiscardGuard(changed.size > 0, { busy: create.isPending });
  const onSubmit = submit((values) => create.run(values));
  const { errors } = form.formState;
  const start = form.watch("start");

  return (
    <>
      <DialogContent
        title={t.policies.create}
        busy={create.isPending}
        footer={
          <>
            <Button variant="ghost" onClick={() => guard.confirm(close)} disabled={create.isPending}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="create-policy" variant="primary" pending={create.isPending}>
              {t.policies.create}
            </Button>
          </>
        }
      >
        <form id="create-policy" onSubmit={(event) => void onSubmit(event)} className="grid gap-4" noValidate>
          <Field label={t.policies.name} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} autoComplete="off" />}
          </Field>
          <Field label={t.policies.descriptionLabel} error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={2} />}
          </Field>
          <Field label={t.policies.owner} hint={t.policies.ownerHint} error={errors.owner?.message}>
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
          <FormError errors={errors} />
        </form>
      </DialogContent>
      {guard.dialog}
    </>
  );
}
