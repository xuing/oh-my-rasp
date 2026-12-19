import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { getSystemSettingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Application } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Field } from "@/ui/field";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { CodeBlock } from "@/ui/text";

const shellWord = (value: string) => (/^[\w.:/@%+=-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);

/** The command that starts a daemon for this application, with the secret filled in when the caller has it. */
export function ConnectInstance({ app, secret }: { app: Application; secret?: string }) {
  const { t } = useI18n();
  const settings = useQuery(getSystemSettingsOptions());
  const [environmentId, setEnvironmentId] = useState(app.environments[0]?.id ?? "");
  const publicUrl = settings.data?.public_url;
  const command = [
    `OHMYRASP_APP_ID=${shellWord(app.id)} \\`,
    `OHMYRASP_APP_SECRET=${shellWord(secret ?? t.connect.secretPlaceholder)} \\`,
    `OHMYRASP_ENVIRONMENT_ID=${shellWord(environmentId)} \\`,
    `ohmyrasp-daemon --backend-url ${shellWord(publicUrl || window.location.origin)}`,
  ].join("\n");

  return (
    <div className="grid gap-3">
      {app.environments.length > 1 ? (
        <Field label={t.connect.environment} className="max-w-64">
          {(control) => (
            <Select
              {...control}
              value={environmentId}
              onValueChange={setEnvironmentId}
              options={app.environments.map((environment) => ({ value: environment.id, label: environment.name }))}
            />
          )}
        </Field>
      ) : null}
      <CodeBlock value={command} name={t.connect.command} />
      {settings.isSuccess && !publicUrl ? <Notice tone="warn">{t.connect.publicUrlMissing}</Notice> : null}
    </div>
  );
}
