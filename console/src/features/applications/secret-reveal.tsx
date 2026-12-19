import type { Application } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Field } from "@/ui/field";
import { Notice } from "@/ui/states";
import { CopyButton } from "@/ui/text";
import { ConnectInstance } from "./connect-instance";

/** A secret the server returns once: shown in full, copyable, with the command that uses it. */
export function SecretReveal({ app, secret }: { app: Application; secret: string }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-4">
      <Notice tone="warn">{t.applications.secretOnce}</Notice>
      <Field label={t.applications.secret}>
        {(control) => (
          <div className="flex items-center gap-1 rounded-md border border-border-strong bg-surface-2 py-1 pr-1 pl-3">
            <code id={control.id} className="min-w-0 flex-1 truncate font-mono text-[13px] select-all">
              {secret}
            </code>
            <CopyButton value={secret} />
          </div>
        )}
      </Field>
      <section className="grid gap-2">
        <h3 className="text-sm font-medium">{t.connect.title}</h3>
        <ConnectInstance app={app} secret={secret} />
      </section>
    </div>
  );
}
