import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { actorName } from "@/api/actor";
import { errorMessage } from "@/api/errors";
import { updateSystemSettingsMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { SystemSettings, SystemSettingsPatch } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { applyFieldErrors } from "@/lib/form";
import { Button } from "@/ui/button";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Panel } from "@/ui/page";
import { toast } from "@/ui/toaster";

const versionPattern = /^v?\d+(\.\d+){0,2}([-+][0-9A-Za-z.-]+)?$/;

const isHttpUrl = (value: string) => {
  try {
    return ["http:", "https:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
};

/** An empty field clears the setting; anything else must be what the server accepts. */
function schemaFor(t: Catalog) {
  return z.object({
    public_url: z
      .string()
      .trim()
      .max(2048, t.validation.atMost(2048))
      .refine((value) => value === "" || isHttpUrl(value), t.errors.field.invalid_format),
    agent_minimum_version: z
      .string()
      .trim()
      .max(40, t.validation.atMost(40))
      .refine((value) => value === "" || versionPattern.test(value), t.errors.field.invalid_format),
  });
}

type FormValues = z.infer<ReturnType<typeof schemaFor>>;
type Key = keyof FormValues;
const keys: readonly Key[] = ["public_url", "agent_minimum_version"];

const toForm = (settings: SystemSettings): FormValues => ({
  public_url: settings.public_url ?? "",
  agent_minimum_version: settings.agent_minimum_version ?? "",
});

export function SettingsPanel({ settings }: { settings: SystemSettings }) {
  const { t, fmt } = useI18n();
  const queryClient = useQueryClient();
  const schema = useMemo(() => schemaFor(t), [t]);
  const form = useForm<FormValues>({ resolver: zodResolver(schema), defaultValues: toForm(settings) });
  const { errors, isDirty, dirtyFields } = form.formState;
  const save = useAction({
    ...updateSystemSettingsMutation(),
    onSuccess: (saved) => {
      toast.success(t.system.saved);
      form.reset(toForm(saved));
      void invalidateOperations(queryClient, ["getSystemSettings"]);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });
  const guard = useDiscardGuard(isDirty && !save.isPending);

  const submit = form.handleSubmit((values) => {
    const patch: SystemSettingsPatch = {};
    const clear: Key[] = [];
    for (const key of keys) {
      if (!dirtyFields[key]) continue;
      if (values[key]) patch[key] = values[key];
      else if (settings[key]) clear.push(key);
    }
    if (clear.length) patch.clear = clear;
    save.run({ body: patch });
  });

  const failed = save.isError && Object.keys(errors).length === 0;
  const by = settings.updated_by && actorName(settings.updated_by, "");
  return (
    <Panel title={t.system.settings} description={settings.updated_at && by ? t.system.lastSaved(fmt.dateTime(settings.updated_at), by) : undefined}>
      <form onSubmit={(event) => void submit(event)} noValidate className="grid gap-5">
        <Field label={t.system.publicUrl} hint={t.system.publicUrlHint} error={errors.public_url?.message}>
          {(props) => (
            <Input
              {...props}
              {...form.register("public_url")}
              type="url"
              inputMode="url"
              spellCheck={false}
              placeholder={t.system.notSet}
              className="font-mono text-[13px]"
            />
          )}
        </Field>
        <Field label={t.system.minimumVersion} hint={t.system.minimumVersionHint} error={errors.agent_minimum_version?.message}>
          {(props) => (
            <Input
              {...props}
              {...form.register("agent_minimum_version")}
              spellCheck={false}
              placeholder={t.system.notSet}
              className="font-mono text-[13px] sm:w-48"
            />
          )}
        </Field>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {failed ? <span className="mr-auto text-sm text-danger-text">{errorMessage(save.error, t)}</span> : null}
          <Button onClick={() => form.reset()} disabled={!isDirty || save.isPending} variant="ghost">
            {t.common.discard}
          </Button>
          <Button type="submit" variant="primary" disabled={!isDirty} pending={save.isPending}>
            {t.common.saveChanges}
          </Button>
        </div>
      </form>
      {guard.dialog}
    </Panel>
  );
}
