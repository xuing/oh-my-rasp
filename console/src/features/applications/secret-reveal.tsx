import type { ReactNode } from "react";
import { useI18n } from "@/i18n";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";
import { CopyButton } from "@/ui/text";

/** A secret the server returns once: shown in full, copyable, with what to do with it next. */
export function SecretReveal({ secret, next, children }: { secret: string; next: string; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-4">
      <Notice tone="warn">{t.applications.secretOnce}</Notice>
      <Field label={t.applications.secret}>
        {(control) => (
          <div className="flex items-center gap-2">
            <Input
              {...control}
              readOnly
              value={secret}
              onFocus={(event) => event.currentTarget.select()}
              spellCheck={false}
              className="min-w-0 flex-1 font-mono text-[13px]"
            />
            <CopyButton value={secret} name={t.applications.secret} />
          </div>
        )}
      </Field>
      <section className="grid gap-2">
        <h3 className="text-sm font-semibold">{next}</h3>
        {children}
      </section>
    </div>
  );
}
