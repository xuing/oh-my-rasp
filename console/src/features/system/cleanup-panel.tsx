import { Eye, Trash2 } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { cleanupOperationalDataMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { CleanupReport } from "@/api/gen/types.gen";
import { useApplications } from "@/api/me";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Checkbox } from "@/ui/controls";
import { ConfirmDialog } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { DescriptionList, Panel } from "@/ui/page";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { useAction } from "@/api/use-action";
import { type CleanupChoice, cleanupClasses, cleanupRequest, confirmationPhrase, cutoffInstant, daysBefore, previewKey, totalRows } from "./cleanup";

type Preview = { key: string; report: CleanupReport };

export function CleanupPanel() {
  const { t, fmt } = useI18n();
  const applications = useApplications();
  const [choice, setChoice] = useState<CleanupChoice>(() => ({
    before: daysBefore(new Date(), 90),
    scope: "installation",
    applicationId: undefined,
    classes: cleanupClasses,
  }));
  // The preview on screen and the choice it ran for. Starting another drops it, so only a preview that finished for the
  // current choice can authorize a delete.
  const [result, setResult] = useState<Preview | null>(null);
  // The preview being confirmed: the delete runs only while it is still the one on screen.
  const [approved, setApproved] = useState<Preview | null>(null);
  const previewing = useAction(cleanupOperationalDataMutation(), "inline");
  const deleting = useAction(cleanupOperationalDataMutation(), "inline");
  const change = (patch: Partial<CleanupChoice>) => setChoice((previous) => ({ ...previous, ...patch }));

  const now = new Date();
  const key = previewKey(choice, now);
  const current = key !== undefined && result?.key === key ? result.report : undefined;
  const stale = result !== null && result.key !== key && result.report.dry_run;
  const badDay = choice.before !== "" && cutoffInstant(choice.before, now) === undefined;
  const deletable = current?.dry_run === true && totalRows(current.counts) > 0 && !previewing.isPending;
  const preview = () => {
    const body = cleanupRequest(choice, true, now);
    if (!body || !key) return;
    setResult(null);
    void previewing.runAsync({ body }).then(
      (report) => setResult({ key, report }),
      () => undefined,
    );
  };
  const apply = async () => {
    const body = cleanupRequest(choice, false, new Date());
    if (!body || approved === null || approved !== result || approved.key !== key) return;
    const report = await deleting.runAsync({ body });
    setResult({ key: approved.key, report });
    toast.success(t.system.deletedToast);
  };

  return (
    <Panel title={t.system.cleanup} description={t.system.cleanupHint}>
      <div className="grid gap-5">
        <div className="grid gap-4 sm:grid-cols-[auto_1fr]">
          <Field label={t.system.cutoff} error={badDay ? t.system.cutoffInvalid : undefined}>
            {(props) => (
              <Input
                {...props}
                type="date"
                value={choice.before}
                max={daysBefore(now, 0)}
                onChange={(event) => change({ before: event.target.value })}
                className="sm:w-44"
              />
            )}
          </Field>
          <div className="grid gap-1.5">
            <span className="text-sm font-medium">{t.system.scope}</span>
            <div className="flex flex-wrap items-center gap-2">
              <Segmented
                label={t.system.scope}
                value={choice.scope}
                onValueChange={(scope) => change({ scope })}
                options={[
                  { value: "installation", label: t.system.scopes.installation },
                  { value: "application", label: t.system.scopes.application },
                ]}
              />
              {choice.scope === "application" ? (
                <Select
                  aria-label={t.system.scopes.application}
                  value={choice.applicationId}
                  onValueChange={(applicationId) => change({ applicationId })}
                  placeholder={t.common.choose}
                  options={applications.map((app) => ({ value: app.id, label: app.name }))}
                  className="w-52"
                />
              ) : null}
            </div>
          </div>
        </div>
        <fieldset className="grid gap-2">
          <legend className="mb-1.5 text-sm font-medium">{t.system.data}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {cleanupClasses.map((name) => (
              <label key={name} className="flex cursor-pointer items-center gap-2 text-sm">
                <Checkbox
                  checked={choice.classes.includes(name)}
                  onCheckedChange={(checked) => change({ classes: checked ? [...choice.classes, name] : choice.classes.filter((other) => other !== name) })}
                />
                {t.system.classes[name]}
              </label>
            ))}
          </div>
        </fieldset>
        {stale ? <Notice tone="warn">{t.system.previewChanged}</Notice> : null}
        {current ? <CleanupResult report={current} /> : null}
        {previewing.isError ? <Notice tone="danger">{errorMessage(previewing.error, t)}</Notice> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={preview} disabled={key === undefined} pending={previewing.isPending}>
            <Eye />
            {t.system.preview}
          </Button>
          <Button variant="danger" onClick={() => setApproved(result)} disabled={!deletable}>
            <Trash2 />
            {t.system.applyDelete}
          </Button>
        </div>
      </div>
      <ConfirmDialog
        open={approved !== null}
        onOpenChange={(open) => !open && setApproved(null)}
        title={t.system.confirmTitle}
        description={approved ? t.system.confirmRows(totalRows(approved.report.counts), fmt.number(totalRows(approved.report.counts))) : t.system.confirmBody}
        confirmLabel={t.system.applyDelete}
        confirmPhrase={confirmationPhrase}
        onConfirm={apply}
      />
    </Panel>
  );
}

function CleanupResult({ report }: { report: CleanupReport }) {
  const { t, fmt } = useI18n();
  if (totalRows(report.counts) === 0) return <Notice>{t.system.nothing}</Notice>;
  const rows = [
    ...cleanupClasses.map((name) => ({ label: t.system.classes[name], value: report.counts[name] })),
    { label: t.system.cascaded, value: report.counts.cascaded_alert_deliveries },
  ].filter((row) => row.value > 0);
  return (
    <section className="grid gap-2 rounded-md border bg-surface-2 p-3">
      <h3 className="text-sm font-semibold">{report.dry_run ? t.system.wouldDelete : t.system.deleted}</h3>
      <DescriptionList items={rows.map((row) => ({ label: row.label, value: <span className="tnum">{fmt.number(row.value)}</span> }))} />
      <p className="text-xs text-fg-muted">{t.system.analytics[report.outcomes.analytics]}</p>
    </section>
  );
}
