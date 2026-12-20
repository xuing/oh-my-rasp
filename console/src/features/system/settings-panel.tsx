import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { z } from "zod";
import { actorName } from "@/api/actor";
import { updateSystemSettingsMutation } from "@/api/gen/@tanstack/react-query.gen";
import { zSystemSettingsPatch } from "@/api/gen/zod.gen";
import type { SystemSettings, SystemSettingsPatch } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { Button } from "@/ui/button";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Panel } from "@/ui/page";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { Notice } from "@/ui/states";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/public_url": "public_url",
  "/agent_minimum_version": "agent_minimum_version",
};

// The contract's grammar for each field, so the form accepts exactly what the server does.
const accepted = {
  public_url: zSystemSettingsPatch.shape.public_url.unwrap(),
  agent_minimum_version: zSystemSettingsPatch.shape.agent_minimum_version.unwrap(),
};

/** An empty field clears the setting; anything else must be what the server accepts. */
function schemaFor(t: Catalog) {
  return z.object({
    public_url: z
      .string()
      .trim()
      .max(2048, t.validation.atMost(2048))
      .refine((value) => value === "" || accepted.public_url.safeParse(value).success, t.errors.field.invalid_format),
    agent_minimum_version: z
      .string()
      .trim()
      .max(40, t.validation.atMost(40))
      .refine((value) => value === "" || accepted.agent_minimum_version.safeParse(value).success, t.errors.field.invalid_format),
  });
}

type FormValues = z.infer<ReturnType<typeof schemaFor>>;
type Key = keyof FormValues;
const keys: readonly Key[] = ["public_url", "agent_minimum_version"];

const toForm = (settings: SystemSettings): FormValues => ({
  public_url: settings.public_url ?? "",
  agent_minimum_version: settings.agent_minimum_version ?? "",
});

export function SettingsPanel({ settings, fetchedAt }: { settings: SystemSettings; fetchedAt: number }) {
  const { t, fmt } = useI18n();
  const schema = useMemo(() => schemaFor(t), [t]);
  const server = toForm(settings);
  const { form, changed, incoming, submit, saved, discard } = useEditForm(server, zodResolver(schema), fetchedAt, settings.revision);
  const { errors } = form.formState;
  const dirty = changed.size > 0;
  const save = useAction(
    {
      ...updateSystemSettingsMutation(),
      onSuccess: (updated) => {
        saved(updated);
        toast.success(t.system.saved);
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const guard = useDiscardGuard(dirty, { busy: save.isPending });

  const onSubmit = submit((values, edits, revision) => {
    const patch: Omit<SystemSettingsPatch, "expected_revision"> = {};
    const clear: Key[] = [];
    for (const key of keys) {
      if (!edits.has(key)) continue;
      if (values[key]) patch[key] = values[key];
      else if (settings[key]) clear.push(key);
    }
    if (clear.length) patch.clear = clear;
    if (Object.keys(patch).length > 0) save.run({ body: { ...patch, expected_revision: revision } });
  });

  const by = settings.updated_by && actorName(settings.updated_by, "");
  return (
    <Panel title={t.system.settings} description={settings.updated_at && by ? t.system.lastSaved(fmt.dateTime(settings.updated_at), by) : undefined}>
      <form onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-5">
        {incoming ? <Notice tone="warn">{t.common.changedElsewhere}</Notice> : null}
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
          <FormError form={form} inline className="mr-auto" />
          <Button onClick={() => guard.confirm(discard)} disabled={!dirty || save.isPending} variant="ghost">
            {t.common.discard}
          </Button>
          <Button type="submit" variant="primary" disabled={!dirty} pending={save.isPending}>
            {t.common.saveChanges}
          </Button>
        </div>
      </form>
      {guard.dialog}
    </Panel>
  );
}
