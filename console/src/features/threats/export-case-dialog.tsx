import { Download } from "lucide-react";
import { useState } from "react";
import { ApiError, errorMessage, fieldMessage } from "@/api/errors";
import { exportEventCaseMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { EventCaseExportRequest, EventCaseExportResponse, SecurityEvent } from "@/api/gen/types.gen";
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

/**
 * Turns an event into a regression case for the detection corpus: benign ones become false-positive regressions. The
 * detector's inputs are copied as observed, so the dialog shows what to review before the case is shared.
 */
export function ExportCaseDialog({ event, open, onOpenChange }: { event: SecurityEvent; open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <ExportCase event={event} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function ExportCase({ event, close }: { event: SecurityEvent; close: () => void }) {
  const { t } = useI18n();
  const [kind, setKind] = useState<Kind>(event.action === "blocked" ? "attack" : "benign");
  const [caseName, setCaseName] = useState("");
  const [includeToml, setIncludeToml] = useState(false);
  const build = useAction({ ...exportEventCaseMutation(), meta: { invalidates: false } }, "inline");
  const result = build.data;
  const refusal = build.error instanceof ApiError ? build.error.fields.find((field) => field.path === "/case_name") : undefined;

  const run = () => build.run({ path: { eventID: event.id }, body: { kind, case_name: caseName.trim() || undefined, include_toml: includeToml } });

  return (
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
            <Button onClick={close}>{t.common.cancel}</Button>
            <Button variant="primary" onClick={run} pending={build.isPending}>
              {t.threats.exportRun}
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="grid gap-4">
          <CaseReview result={result} />
          <CodeBlock value={JSON.stringify(result.sanitized_case, null, 2)} name={t.threats.caseJson} className="max-h-72" />
          {result.toml_preview ? <CodeBlock value={result.toml_preview} name={t.threats.tomlPreview} className="max-h-48" /> : null}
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
          <Field label={t.threats.caseName} hint={t.threats.caseNameHint} error={refusal ? fieldMessage(t, refusal) : undefined}>
            {(control) => (
              <Input
                {...control}
                value={caseName}
                onChange={(change) => {
                  setCaseName(change.target.value);
                  if (build.isError) build.reset();
                }}
                spellCheck={false}
              />
            )}
          </Field>
          <label className="flex items-center gap-3 text-sm">
            <Switch checked={includeToml} onCheckedChange={setIncludeToml} />
            {t.threats.includeToml}
          </label>
          {build.isError && !refusal ? <Notice tone="danger">{errorMessage(build.error, t)}</Notice> : null}
        </div>
      )}
    </DialogContent>
  );
}

/** What the reviewer must look at before sharing: text the importer will refuse, inputs copied as observed, and what was left out. */
function CaseReview({ result }: { result: EventCaseExportResponse }) {
  const { t } = useI18n();
  const pointers = (list: readonly string[]) =>
    list.map((pointer) => (
      <code key={pointer} className="font-mono text-[13px]">
        {pointer}
      </code>
    ));
  return (
    <>
      {result.verbatim_findings.length > 0 ? (
        <Notice tone="danger" title={t.threats.findingsTitle}>
          <ul className="grid gap-1">
            {result.verbatim_findings.map((finding) => (
              <li key={`${finding.path} ${finding.pattern}`}>
                {t.threats.finding(t.threats.credentialPatterns[finding.pattern])} <code className="font-mono text-[13px]">{finding.path}</code>
              </li>
            ))}
          </ul>
        </Notice>
      ) : null}
      {result.verbatim_fields.length > 0 ? (
        <Notice tone="warn" title={t.threats.verbatimTitle}>
          <span className="flex flex-wrap gap-x-2 gap-y-1">{pointers(result.verbatim_fields)}</span>
        </Notice>
      ) : null}
      <p className="text-sm text-fg-muted">
        {result.redacted_fields.length > 0 ? (
          <span className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
            {t.threats.leftOut}
            {pointers(result.redacted_fields)}
          </span>
        ) : (
          t.threats.nothingLeftOut
        )}
      </p>
    </>
  );
}
