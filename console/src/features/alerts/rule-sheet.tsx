import { zodResolver } from "@hookform/resolvers/zod";
import { Plus, Send, Trash2, X } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { type Control, Controller, useFieldArray, useWatch } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { createAlertRuleMutation, deleteAlertRuleMutation, testAlertTargetMutation, updateAlertRuleMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { AlertCondition, AlertRule, AlertRulePatch } from "@/api/gen/types.gen";
import { zAlertConditionField, zAlertEventType, zVulnerabilitySeverity } from "@/api/gen/zod.gen";
import { useApplications, useMe } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { applyFieldErrors, type ErrorPlaces, listError, useEditForm } from "@/lib/form";
import { nameSchema, textSchema } from "@/lib/text-schemas";
import { Button, IconButton } from "@/ui/button";
import { Switch } from "@/ui/controls";
import { ConfirmDialog } from "@/ui/dialog";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Field, FieldProblem, RowProblems, rowProblems } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Select } from "@/ui/select";
import { Sheet, SheetFooter, SheetBody } from "@/ui/sheet";
import { Notice } from "@/ui/states";
import { CodeBlock } from "@/ui/text";
import { FormError } from "@/ui/form-error";
import { useAlgorithms } from "../policies/algorithms";
import { blankCondition, eventTypes, operatorOptions, valuesFor, withField } from "./conditions";
import { conditionValueLabel, eventTypeLabel, scopeLabel } from "./presentation";
import { isTarget } from "./target";
import { useLastShown } from "@/ui/overlay";
import { FormFooter } from "@/ui/form-footer";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/description": "description",
  "/application_id": "scope",
  "/event_type": "event_type",
  "/severity": "severity",
  "/target": "target",
  "/conditions": "conditions.root",
  "/conditions/#/field": "conditions.#.field",
  "/conditions/#/operator": "conditions.#.operator",
  "/conditions/#/value": "conditions.#.value",
};

const everyApplication = "*";

function schemaFor(t: Catalog) {
  return z.object({
    name: nameSchema(t, 120),
    description: textSchema(t, 500),
    scope: z.string(),
    enabled: z.boolean(),
    event_type: zAlertEventType,
    severity: zVulnerabilitySeverity,
    conditions: z
      .array(
        z.object({
          field: zAlertConditionField,
          operator: z.custom<AlertCondition["operator"]>(),
          value: z
            .string()
            .refine((value) => value.trim() !== "", t.errors.field.required)
            .max(200, t.validation.atMost(200))
            .refine((value) => !value.includes("&&"), t.errors.field.invalid_format),
        }),
      )
      .max(16, t.validation.atMost(16)),
    target: z.string().trim().min(1, t.errors.field.required).max(2048, t.validation.atMost(2048)).refine(isTarget, t.errors.field.invalid_format),
  });
}

type FormValues = z.infer<ReturnType<typeof schemaFor>>;

function toForm(rule: AlertRule | undefined, defaultScope: string): FormValues {
  return {
    name: rule?.name ?? "",
    description: rule?.description ?? "",
    scope: rule ? (rule.application_id ?? everyApplication) : defaultScope,
    enabled: rule?.enabled ?? true,
    event_type: rule?.event_type ?? "attack",
    severity: rule?.severity ?? "high",
    conditions: rule && !rule.condition_error ? rule.conditions : rule ? [] : [blankCondition("severity")],
    target: rule && !rule.target_error ? rule.target : "",
  };
}

/** Create a rule, or read and edit one. Readers see the same form, disabled. */
export function RuleSheet({ open, rule, fetchedAt, onClose }: { open: boolean; rule: AlertRule | undefined; fetchedAt: number; onClose: () => Promise<void> }) {
  const { t } = useI18n();
  const shown = useLastShown(open ? { rule } : null);
  return (
    <Sheet
      open={open}
      onOpenChange={(next) => !next && onClose()}
      title={shown?.rule?.name ?? t.alerts.newRule}
      description={shown?.rule ? t.alerts.editRule : undefined}
    >
      {shown ? <RuleForm key={shown.rule?.id ?? "new"} rule={shown.rule} fetchedAt={shown.rule ? fetchedAt : 0} onClose={onClose} /> : null}
    </Sheet>
  );
}

function RuleForm({ rule, fetchedAt, onClose }: { rule: AlertRule | undefined; fetchedAt: number; onClose: () => Promise<void> }) {
  const { t, fmt } = useI18n();
  const { user, may } = useMe();
  const applications = useApplications();
  const editable = may(rule ? "updateAlertRule" : "createAlertRule");
  const everyApp = user.access.mode === "all";
  const schema = useMemo(() => schemaFor(t), [t]);
  const server = toForm(rule, everyApp ? everyApplication : (applications[0]?.id ?? everyApplication));
  const { form, changed, incoming, submit, saved } = useEditForm(server, zodResolver(schema), fetchedAt, rule?.revision);
  const { errors } = form.formState;
  const [replacing, setReplacing] = useState(false);
  const unreadable = Boolean(rule?.condition_error) && !replacing;
  const conditions = useFieldArray({ control: form.control, name: "conditions" });
  const [target, scope] = useWatch({ control: form.control, name: ["target", "scope"] });
  const [deleting, setDeleting] = useState(false);
  const enabledId = useId();
  const conditionsId = useId();

  // In the write's own onSuccess, so the sheet is gone before the refetch, and past the guard: a delete is what the
  // operator asked for even with edits unsaved.
  const finish = (message: string) => {
    toast.success(message);
    return guard.leave(onClose);
  };
  const create = useAction(
    {
      ...createAlertRuleMutation(),
      onSuccess: (created) => finish(t.alerts.created(created.name)),
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const update = useAction(
    {
      ...updateAlertRuleMutation(),
      onSuccess: (updated) => {
        saved(updated);
        return finish(t.alerts.saved(updated.name));
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const remove = useAction({ ...deleteAlertRuleMutation(), onSuccess: () => rule && finish(t.alerts.deleted(rule.name)) }, "inline");
  const test = useAction({ ...testAlertTargetMutation(), meta: { invalidates: false } }, "inline");
  // A test's outcome speaks for the target and scope it was sent with; after either changes it is no longer shown.
  const tested = { target: target.trim(), application_id: scope === everyApplication ? undefined : scope };
  const testedNow = test.variables !== undefined && JSON.stringify(test.variables.body) === JSON.stringify(tested);
  const saving = create.isPending || update.isPending;
  // One write at a time, with nothing editable meanwhile: a save's answer closes the sheet, which would take an edit made
  // while it was out with it.
  const busy = saving || remove.isPending;
  const guard = useDiscardGuard(changed.size > 0 || replacing, { busy: saving });

  const onSubmit = submit((values, edits, revision) => {
    const { scope: chosen, description, ...rest } = values;
    if (!rule) {
      create.run({ body: { ...rest, description: description || undefined, application_id: chosen === everyApplication ? undefined : chosen } });
      return;
    }
    const patch: Omit<AlertRulePatch, "expected_revision"> = {};
    if (edits.has("name")) patch.name = values.name;
    if (edits.has("description")) patch.description = values.description;
    if (edits.has("enabled")) patch.enabled = values.enabled;
    if (edits.has("event_type")) patch.event_type = values.event_type;
    if (edits.has("severity")) patch.severity = values.severity;
    if (edits.has("conditions") || replacing) patch.conditions = values.conditions;
    if (edits.has("target")) patch.target = values.target;
    if (Object.keys(patch).length === 0) return onClose();
    update.run({ path: { alertRuleID: rule.id }, body: { ...patch, expected_revision: revision } });
  });

  const scopeOptions = [
    ...(everyApp ? [{ value: everyApplication, label: t.alerts.allApplications }] : []),
    ...applications.map((app) => ({ value: app.id, label: app.name })),
  ];

  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="flex flex-1 flex-col">
      <fieldset disabled={!editable || busy} className="contents">
        <SheetBody className="gap-5">
          {incoming ? <Notice tone="warn">{t.common.changedElsewhere}</Notice> : null}
          {unreadable ? (
            <Notice tone="warn" title={t.alerts.conditionError}>
              {rule?.raw_condition ? <CodeBlock value={rule.raw_condition} name={t.alerts.storedCondition} className="mt-2" /> : null}
              <Button
                size="sm"
                className="mt-3"
                onClick={() => {
                  // One condition with no value: Save asks for one, so the rule gets a condition the operator chose or,
                  // by removing the row, none, never one guessed for them.
                  conditions.replace([{ ...blankCondition("severity"), value: "" }]);
                  setReplacing(true);
                }}
              >
                {t.alerts.replaceConditions}
              </Button>
            </Notice>
          ) : null}
          {rule?.target_error ? <Notice tone="warn">{t.alerts.targetError}</Notice> : null}
          <Field label={t.alerts.nameLabel} error={errors.name?.message}>
            {(props) => <Input {...props} {...form.register("name")} autoComplete="off" />}
          </Field>
          <Field label={t.alerts.descriptionLabel} optional error={errors.description?.message}>
            {(props) => <Textarea {...props} {...form.register("description")} rows={2} />}
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.alerts.scope} error={errors.scope?.message}>
              {(props) =>
                rule ? (
                  <p id={props.id} className="py-2 text-sm">
                    {scopeLabel(t, applications, rule)}
                  </p>
                ) : (
                  <Controller
                    control={form.control}
                    name="scope"
                    render={({ field }) => <Select {...props} value={field.value} onValueChange={field.onChange} options={scopeOptions} />}
                  />
                )
              }
            </Field>
            <Field label={t.alerts.eventType} error={errors.event_type?.message}>
              {(props) => (
                <Controller
                  control={form.control}
                  name="event_type"
                  render={({ field }) => (
                    <Select
                      {...props}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={eventTypes.map((type) => ({ value: type, label: eventTypeLabel(t, type) }))}
                    />
                  )}
                />
              )}
            </Field>
          </div>
          <fieldset className="grid gap-2" hidden={unreadable} aria-describedby={listError(errors.conditions) ? conditionsId : undefined}>
            <legend className="text-sm font-medium">{t.alerts.conditions}</legend>
            <p className="text-xs text-fg-subtle">{conditions.fields.length ? t.alerts.conditionsHint : t.alerts.everyEvent}</p>
            <ul className="grid gap-2">
              {conditions.fields.map((item, index) => (
                <ConditionRow
                  key={item.id}
                  index={index}
                  control={form.control}
                  errors={errors.conditions?.[index]}
                  onRemove={() => conditions.remove(index)}
                  onField={(field) => conditions.update(index, withField(form.getValues(`conditions.${index}`), field))}
                />
              ))}
            </ul>
            <FieldProblem id={conditionsId} error={{ message: listError(errors.conditions) }} />
            <Button
              size="sm"
              variant="ghost"
              className="justify-self-start"
              onClick={() => conditions.append(blankCondition("hook"))}
              disabled={conditions.fields.length >= 16}
            >
              <Plus />
              {t.alerts.addCondition}
            </Button>
          </fieldset>
          <Field label={t.alerts.label} hint={t.alerts.labelHint} error={errors.severity?.message}>
            {(props) => (
              <Controller
                control={form.control}
                name="severity"
                render={({ field }) => (
                  <Select
                    {...props}
                    value={field.value}
                    onValueChange={field.onChange}
                    options={zVulnerabilitySeverity.options.map((severity) => ({ value: severity, label: t.events.severity[severity] }))}
                    className="sm:w-48"
                  />
                )}
              />
            )}
          </Field>
          <Field label={t.alerts.target} hint={t.alerts.targetHint} error={errors.target?.message}>
            {(props) => (
              <div className="flex gap-2">
                <Input {...props} {...form.register("target")} type="url" inputMode="url" spellCheck={false} className="min-w-0 flex-1 font-mono text-[13px]" />
                <Button onClick={() => test.run({ body: tested })} disabled={!isTarget(target.trim())} pending={test.isPending}>
                  <Send />
                  {t.alerts.sendTest}
                </Button>
              </div>
            )}
          </Field>
          {test.data && testedNow ? (
            <Notice tone={test.data.delivered ? "accent" : "danger"}>
              {test.data.delivered
                ? t.alerts.testDelivered(String(test.data.status_code ?? "—"), `${fmt.number(test.data.duration_ms)} ms`)
                : t.alerts.testFailed(test.data.error ?? (test.data.status_code ? `HTTP ${test.data.status_code}` : "—"))}
            </Notice>
          ) : test.isError && testedNow ? (
            <Notice tone="danger">{errorMessage(test.error, t)}</Notice>
          ) : null}
          <Controller
            control={form.control}
            name="enabled"
            render={({ field }) => (
              <div className="flex items-center gap-3">
                <Switch id={enabledId} checked={field.value} onCheckedChange={field.onChange} />
                <label htmlFor={enabledId} className="text-sm font-medium">
                  {field.value ? t.alerts.enabled : t.alerts.paused}
                </label>
              </div>
            )}
          />
        </SheetBody>
      </fieldset>
      {editable ? (
        <SheetFooter>
          <FormFooter
            submit={rule ? t.common.saveChanges : t.alerts.createAction}
            onCancel={() => guard.confirm(onClose)}
            pending={saving}
            busy={busy}
            disabled={Boolean(rule) && changed.size === 0 && !replacing}
            others={
              rule && may("deleteAlertRule") ? (
                <Button variant="danger-ghost" disabled={busy} onClick={() => setDeleting(true)}>
                  <Trash2 />
                  {t.alerts.deleteRule}
                </Button>
              ) : null
            }
            message={<FormError form={form} inline />}
          />
        </SheetFooter>
      ) : null}
      {guard.dialog}
      {rule ? (
        <ConfirmDialog
          open={deleting}
          onOpenChange={setDeleting}
          title={t.alerts.deleteTitle(rule.name)}
          description={t.alerts.deleteBody}
          confirmLabel={t.alerts.deleteRule}
          onConfirm={() => remove.runAsync({ path: { alertRuleID: rule.id } })}
        />
      ) : null}
    </form>
  );
}

function ConditionRow({
  index,
  control,
  errors,
  onRemove,
  onField,
}: {
  index: number;
  control: Control<FormValues>;
  errors: Partial<Record<"field" | "operator" | "value", { message?: string }>> | undefined;
  onRemove: () => void;
  onField: (field: AlertCondition["field"]) => void;
}) {
  const { t } = useI18n();
  const { shown, describe } = rowProblems(useId(), errors, ["field", "operator", "value"]);
  const condition = useWatch({ control, name: `conditions.${index}` });
  const values = valuesFor[condition.field];
  const hooks = useAlgorithms();
  const names =
    condition.field === "hook"
      ? hooks.map((entry) => ({ value: entry.hook, label: undefined }))
      : condition.field === "algorithm"
        ? hooks.flatMap((entry) => entry.algorithms.map((algorithm) => ({ value: algorithm.id, label: algorithm.title })))
        : [];
  const namesId = useId();
  const exact = condition.operator === "equals" || condition.operator === "not_equals";
  const unknown = exact && condition.value !== "" && names.length > 0 && !names.some((name) => name.value === condition.value);
  return (
    <li className="grid gap-1">
      <div className="grid grid-cols-[1fr_1fr_auto] items-start gap-2 max-sm:[&>:nth-child(3)]:col-span-2 sm:grid-cols-[9rem_10rem_minmax(0,1fr)_auto]">
        <Select
          aria-label={t.alerts.conditionControl.field(index + 1)}
          {...describe("field")}
          value={condition.field}
          onValueChange={onField}
          options={zAlertConditionField.options.map((field) => ({ value: field, label: t.alerts.conditionField[field] }))}
        />
        <Controller
          control={control}
          name={`conditions.${index}.operator`}
          render={({ field }) => (
            <Select
              aria-label={t.alerts.conditionControl.operator(index + 1)}
              {...describe("operator")}
              value={field.value}
              onValueChange={field.onChange}
              options={operatorOptions(condition).map((operator) => ({ value: operator, label: t.alerts.operators[operator] }))}
            />
          )}
        />
        <Controller
          control={control}
          name={`conditions.${index}.value`}
          render={({ field }) =>
            values ? (
              <Select
                aria-label={t.alerts.conditionControl.value(index + 1)}
                {...describe("value")}
                value={field.value}
                onValueChange={field.onChange}
                placeholder={t.common.choose}
                options={values.map((value) => ({ value, label: conditionValueLabel(t, condition.field, value) }))}
              />
            ) : (
              <Input
                aria-label={t.alerts.conditionControl.value(index + 1)}
                {...describe("value")}
                {...field}
                list={names.length > 0 ? namesId : undefined}
                autoComplete="off"
                spellCheck={false}
                className="font-mono text-[13px]"
              />
            )
          }
        />
        <IconButton size="icon" onClick={onRemove} label={t.alerts.conditionControl.remove(index + 1)}>
          <X />
        </IconButton>
      </div>
      <RowProblems shown={shown} />
      {names.length > 0 ? (
        <datalist id={namesId}>
          {names.map(({ value, label }) => (
            <option key={value} value={value} label={label} />
          ))}
        </datalist>
      ) : null}
      <p role="status" className="text-xs text-warn-text empty:hidden">
        {unknown ? (condition.field === "hook" ? t.alerts.unknownHook : t.alerts.unknownAlgorithm) : null}
      </p>
    </li>
  );
}
