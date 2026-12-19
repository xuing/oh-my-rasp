import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Eye, Trash2 } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { cleanupOperationalDataMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { CleanupReport } from "@/api/gen/types.gen";
import { invalidateOperations, type Operation } from "@/api/invalidate";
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
import { type CleanupChoice, cleanupClasses, cleanupRequest, complete, confirmationPhrase, daysBefore, previewKey, totalRows } from "./cleanup";

/** Every list that shows data a cleanup can delete. */
const cleanedQueries = [
  "listEvents",
  "getEventFacets",
  "getEvent",
  "getOverviewAnalytics",
  "getObservabilityAnalytics",
  "listDependencies",
  "getDependencySummary",
  "listBaselineFindings",
  "listAlertDeliveries",
  "listAlertRules",
] as const satisfies readonly Operation[];

export function CleanupPanel() {
  const { t, fmt } = useI18n();
  const queryClient = useQueryClient();
  const applications = useApplications();
  const [choice, setChoice] = useState<CleanupChoice>(() => ({
    before: daysBefore(new Date(), 90),
    scope: "organization",
    applicationId: undefined,
    classes: cleanupClasses,
  }));
  const [result, setResult] = useState<{ key: string; report: CleanupReport } | null>(null);
  const [confirming, setConfirming] = useState(false);
  const run = useMutation(cleanupOperationalDataMutation());
  const change = (patch: Partial<CleanupChoice>) => setChoice((previous) => ({ ...previous, ...patch }));

  const key = previewKey(choice);
  const current = result?.key === key ? result.report : undefined;
  const stale = result !== null && result.key !== key && result.report.dry_run;
  const preview = () => run.mutate({ body: cleanupRequest(choice, true) }, { onSuccess: (report) => setResult({ key, report }) });
  const apply = async () => {
    const report = await run.mutateAsync({ body: cleanupRequest(choice, false) });
    setResult({ key, report });
    toast.success(t.system.deletedToast);
    void invalidateOperations(queryClient, cleanedQueries);
  };

  return (
    <Panel title={t.system.cleanup} description={t.system.cleanupHint}>
      <div className="grid gap-5">
        <div className="grid gap-4 sm:grid-cols-[auto_1fr]">
          <Field label={t.system.cutoff}>
            {(props) => (
              <Input
                {...props}
                type="date"
                value={choice.before}
                max={daysBefore(new Date(), 0)}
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
                  { value: "organization", label: t.system.scopes.organization },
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
        {run.isError && !confirming ? <Notice tone="danger">{errorMessage(run.error, t)}</Notice> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={preview} disabled={!complete(choice)} pending={run.isPending && !confirming}>
            <Eye />
            {t.system.preview}
          </Button>
          <Button variant="danger" onClick={() => setConfirming(true)} disabled={!current?.dry_run || totalRows(current.counts) === 0}>
            <Trash2 />
            {t.system.applyDelete}
          </Button>
        </div>
      </div>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t.system.confirmTitle}
        description={current?.dry_run ? `${t.system.confirmBody} ${t.system.wouldDelete}: ${fmt.number(totalRows(current.counts))}` : t.system.confirmBody}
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
      <h3 className="text-sm font-medium">{report.dry_run ? t.system.wouldDelete : t.system.deleted}</h3>
      <DescriptionList items={rows.map((row) => ({ label: row.label, value: <span className="tnum">{fmt.number(row.value)}</span> }))} />
      <p className="text-xs text-fg-muted">{t.system.analytics[report.outcomes.analytics]}</p>
    </section>
  );
}
