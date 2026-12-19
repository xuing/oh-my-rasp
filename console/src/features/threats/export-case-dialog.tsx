import { Download } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { exportEventCaseMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { EventCaseExportRequest, SecurityEvent } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { downloadText } from "@/lib/download";
import { Button } from "@/ui/button";
import { Switch } from "@/ui/controls";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Notice } from "@/ui/states";
import { CodeBlock } from "@/ui/text";
import { useAction } from "@/api/use-action";

type Kind = EventCaseExportRequest["kind"];

/** Turns an event into a sanitized case for the detection corpus: benign ones become false-positive regressions. */
export function ExportCaseDialog({ event, open, onOpenChange }: { event: SecurityEvent; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const [kind, setKind] = useState<Kind>(event.action === "blocked" ? "attack" : "benign");
  const [caseName, setCaseName] = useState("");
  const [includeToml, setIncludeToml] = useState(false);
  const build = useAction({ ...exportEventCaseMutation(), meta: { invalidates: false } }, "inline");
  const result = build.data;

  const close = (next: boolean) => {
    if (!next) build.reset();
    onOpenChange(next);
  };
  const run = () => {
    if (build.isPending) return;
    build.mutate({ path: { eventID: event.id }, body: { kind, case_name: caseName.trim() || undefined, include_toml: includeToml } });
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        className="max-w-2xl"
        title={t.threats.exportTitle}
        description={t.threats.exportBody}
        footer={
          result ? (
            <>
              <Button onClick={() => build.reset()}>{t.common.back}</Button>
              <Button variant="primary" onClick={() => downloadText(`${result.case_name}.json`, JSON.stringify(result.sanitized_case, null, 2))}>
                <Download />
                {t.threats.download}
              </Button>
            </>
          ) : (
            <>
              <Button onClick={() => close(false)}>{t.common.cancel}</Button>
              <Button variant="primary" onClick={run} pending={build.isPending}>
                {t.threats.exportRun}
              </Button>
            </>
          )
        }
      >
        {result ? (
          <div className="grid gap-4">
            <Notice tone="accent">
              {result.redacted_fields.length > 0 ? t.threats.redacted(result.redacted_fields.join(", ")) : t.threats.nothingRedacted}
            </Notice>
            <CodeBlock value={JSON.stringify(result.sanitized_case, null, 2)} className="max-h-72" />
            {result.toml_preview ? <CodeBlock value={result.toml_preview} className="max-h-48" /> : null}
          </div>
        ) : (
          <div className="grid gap-4">
            <Field label={t.threats.exportKind}>
              {() => (
                <Segmented
                  label={t.threats.exportKind}
                  value={kind}
                  onValueChange={setKind}
                  options={[
                    { value: "benign", label: t.threats.kindBenign },
                    { value: "attack", label: t.threats.kindAttack },
                  ]}
                />
              )}
            </Field>
            <Field label={t.threats.caseName} hint={t.threats.caseNameHint}>
              {(control) => <Input {...control} value={caseName} onChange={(change) => setCaseName(change.target.value)} spellCheck={false} />}
            </Field>
            <label className="flex items-center gap-3 text-sm">
              <Switch checked={includeToml} onCheckedChange={setIncludeToml} />
              {t.threats.includeToml}
            </label>
            {build.isError ? <Notice tone="danger">{errorMessage(build.error, t)}</Notice> : null}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
