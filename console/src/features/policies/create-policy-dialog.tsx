import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo, useRef } from "react";
import { Controller } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { ApiError } from "@/api/errors";
import { listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import { createPolicy, getPolicyVersion } from "@/api/gen/sdk.gen";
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

const everyApplication = "*";
/** The copy's source was archived or deleted between the pick and the read. */
const sourceGone = new Error("the policy to copy is gone");

export function CreatePolicyDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <CreatePolicyForm close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function CreatePolicyForm({ close }: { close: () => void }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const applications = useApplications();
  const policies = useQuery(listPoliciesOptions());
  const copyable = policies.data?.items.filter((policy) => policy.latest_version !== undefined) ?? [];
  // A copy names a policy that can still be copied: one archived or deleted since it was picked is said on the
  // picker, never quietly replaced by the defaults.
  const sourceOf = (id: string) => copyable.find((policy) => policy.id === id);
  const sources = copyable.map((policy) => policy.id).join(" ");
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
        .refine((values) => values.start === "defaults" || values.copyFrom !== "", { path: ["copyFrom"], message: t.errors.field.required })
        .refine((values) => values.start === "defaults" || values.copyFrom === "" || sources.split(" ").includes(values.copyFrom), {
          path: ["copyFrom"],
          message: t.policies.copyGone,
        }),
    [t, sources],
  );
  type Values = z.input<typeof schema>;
  const defaults: Values = { name: "", description: "", owner: everyApplication, start: "defaults", copyFrom: "" };
  const { form, changed, submit, saved } = useEditForm(defaults, zodResolver(schema), 0);
  // Leaving the page mid-copy (the operator confirmed it) abandons the copy: a read still waiting is cancelled,
  // nothing is created once they have gone, and a create already sent does not pull them back to its policy.
  const abandoned = useRef<AbortSignal | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    abandoned.current = controller.signal;
    return () => controller.abort();
  }, []);
  // Copying reads the source's latest version and creates the policy as one action, so Cancel cannot fall between
  // the read and the create, and the dialog stays open until both are done.
  const create = useAction(
    {
      mutationFn: async ({ values, source }: { values: z.output<typeof schema>; source: { id: string; version: number } | undefined }) => {
        const signal = abandoned.current ?? undefined;
        const version = source
          ? await getPolicyVersion({ path: { policyID: source.id, version: source.version }, signal, throwOnError: true }).then(
              (read) => read.data,
              (error: unknown) => {
                throw error instanceof ApiError && error.code === "not_found" ? sourceGone : error;
              },
            )
          : undefined;
        signal?.throwIfAborted();
        const { data } = await createPolicy({
          body: {
            name: values.name,
            description: values.description || undefined,
            application_id: values.owner === everyApplication ? undefined : values.owner,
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
        toast.success(t.policies.created(policy.name));
        if (abandoned.current?.aborted) return;
        saved();
        return guard.leave(() => {
          close();
          return navigate({ to: "/policies/$policyId", params: { policyId: policy.id } });
        });
      },
      onError: (error) => {
        if (abandoned.current?.aborted) return;
        if (error === sourceGone) form.setError("copyFrom", { type: "server", message: t.policies.copyGone });
        else applyFieldErrors(form, error, t, errorPlaces);
      },
    },
    "inline",
  );
  const guard = useDiscardGuard(changed.size > 0, { busy: create.isPending });
  const onSubmit = submit((values) => {
    const source = values.start === "copy" ? sourceOf(values.copyFrom) : undefined;
    create.run({ values, source: source?.latest_version === undefined ? undefined : { id: source.id, version: source.latest_version } });
  });
  const [start, copyFrom] = form.watch(["start", "copyFrom"]);
  const gone = start === "copy" && copyFrom !== "" && policies.isSuccess && !sourceOf(copyFrom);
  const { errors } = form.formState;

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
                    options={[
                      { value: everyApplication, label: t.policies.allApplications },
                      ...applications.map((app) => ({ value: app.id, label: app.name })),
                    ]}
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
            <Field label={t.policies.copyOf} hint={t.policies.copyHint} error={errors.copyFrom?.message ?? (gone ? t.policies.copyGone : undefined)}>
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
          <FormError form={form} />
        </form>
      </DialogContent>
      {guard.dialog}
    </>
  );
}
