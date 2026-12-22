import { zodResolver } from "@hookform/resolvers/zod";
import { Plus, X } from "lucide-react";
import { useEffect, useId, useMemo } from "react";
import { Controller, type FieldPath, useFieldArray, useWatch } from "react-hook-form";
import { z } from "zod";
import type { RuleInput } from "@/api/gen/types.gen";
import { zRuleUriSource } from "@/api/gen/zod.gen";
import { useMe } from "@/api/me";
import { fieldMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Button, IconButton } from "@/ui/button";
import { Switch } from "@/ui/controls";
import { FormError } from "@/ui/form-error";
import { Field, FieldProblem, RowProblems, rowProblems } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { DescriptionList } from "@/ui/page";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Sheet, SheetSection, SheetFooter, SheetBody } from "@/ui/sheet";
import { CodeBlock } from "@/ui/text";
import { findAlgorithm, useAlgorithms } from "./algorithms";
import { RuleActionBadge, RuleSeverity } from "./presentation";
import { RuleTest } from "./rule-test";
import { maxPredicates, predicateFields, predicateOps, type RuleProblem, ruleActions, ruleSeverities, splitPredicateField } from "./rules";
import { type ErrorPlaces, listError, placeOf, useEditForm } from "@/lib/form";
import { useDiscardGuard } from "@/ui/discard-guard";
import { useLastShown } from "@/ui/overlay";
import { FormFooter } from "@/ui/form-footer";

/**
 * Where the rule form shows each problem inside a rule (a pointer below `/rules/N`), among the controls it renders:
 * conditions only for a declarative rule. Any other is said above the form.
 */
const errorPlaces = (values: { type: string }): ErrorPlaces => ({
  "/name": "name",
  "/type": "type",
  "/hook": "hook",
  "/algorithm": "algorithm",
  "/action": "action",
  "/severity": "severity",
  "/expression": "expression",
  ...(values.type === "declarative"
    ? { "/when": "when.root", "/when/#/field": "when.#.base", "/when/#/op": "when.#.op", "/when/#/value": "when.#.value" }
    : {}),
  "/tags": "tags",
  "/tags/#": "tags",
  "/outside_request": "outside_request",
  "/uriSource": "uriSource",
  "/description": "description",
});

const hookDefault = "default";
const namedFields = new Set<string>(["request.header.", "request.param."]);

const formSchema = (t: Catalog) =>
  z
    .object({
      name: z.string().trim().min(1, t.validation.nameRequired).max(200, t.validation.atMost(200)),
      description: z.string().trim().max(500, t.validation.atMost(500)),
      type: z.enum(["builtin", "declarative"]),
      hook: z.string().min(1, t.errors.field.required),
      algorithm: z.string(),
      action: z.enum(ruleActions),
      severity: z.string(),
      expression: z.string().trim().max(4000, t.validation.atMost(4000)),
      when: z.array(z.object({ base: z.string(), name: z.string().trim(), op: z.string(), value: z.string() })).max(maxPredicates),
      tags: z.string(),
      outside_request: z.boolean(),
      uriSource: zRuleUriSource,
    })
    .superRefine((rule, context) => {
      // A built-in rule keeps the conditions typed while it was declarative, for switching back, but neither checks
      // nor sends them.
      const conditions = rule.type === "declarative" ? rule.when : [];
      if (rule.type === "declarative" && !rule.expression && conditions.length === 0)
        context.addIssue({ code: "custom", path: ["expression"], message: t.errors.field.required });
      if (rule.type === "declarative" && rule.action === "ignore")
        context.addIssue({ code: "custom", path: ["action"], message: t.policies.declarativeNoIgnore });
      conditions.forEach((predicate, index) => {
        if (namedFields.has(predicate.base) && !predicate.name)
          context.addIssue({ code: "custom", path: ["when", index, "name"], message: t.errors.field.required });
        if (!predicate.value) context.addIssue({ code: "custom", path: ["when", index, "value"], message: t.errors.field.required });
      });
    });

type RuleForm = z.input<ReturnType<typeof formSchema>>;

function toForm(rule: RuleInput | undefined): RuleForm {
  return {
    name: rule?.name ?? "",
    description: rule?.description ?? "",
    type: rule?.type === "declarative" || (rule?.when?.length ?? 0) > 0 ? "declarative" : "builtin",
    hook: rule?.hook ?? "",
    algorithm: rule?.algorithm ?? "",
    action: rule?.action ?? "log",
    severity: rule?.severity || hookDefault,
    expression: rule?.expression ?? "",
    when: (rule?.when ?? []).map(({ field, op, value }) => ({ ...splitPredicateField(field), op, value })),
    tags: rule?.tags?.join(", ") ?? "",
    outside_request: rule?.outside_request ?? false,
    uriSource: rule?.uriSource ?? "wrapper",
  };
}

function fromForm(form: RuleForm, id: string | undefined): RuleInput {
  const declarative = form.type === "declarative";
  return {
    ...(id ? { id } : {}),
    name: form.name,
    hook: form.hook,
    type: form.type,
    ...(form.expression ? { expression: form.expression } : {}),
    action: form.action,
    ...(form.algorithm ? { algorithm: form.algorithm } : {}),
    ...(form.severity !== hookDefault ? { severity: form.severity } : {}),
    ...(form.description ? { description: form.description } : {}),
    ...(declarative && form.when.length
      ? {
          when: form.when.map((predicate) => ({
            field: namedFields.has(predicate.base) ? predicate.base + predicate.name : predicate.base === "other" ? predicate.name : predicate.base,
            op: predicate.op,
            value: predicate.value,
          })),
        }
      : {}),
    tags: form.tags
      .split(",")
      .map((tag) => tag.trim())
      .filter(Boolean),
    ...(form.outside_request ? { outside_request: true } : {}),
    ...(form.uriSource === "container" ? { uriSource: form.uriSource } : {}),
  };
}

export type RuleSheetMode = { kind: "view"; rule: RuleInput } | { kind: "edit"; rule: RuleInput; problems: RuleProblem[] } | { kind: "new" };

export function RuleSheet({ mode, onClose, onApply }: { mode: RuleSheetMode | null; onClose: () => void; onApply: (rule: RuleInput) => void }) {
  const { t } = useI18n();
  const shown = useLastShown(mode);
  const title = shown?.kind === "new" ? t.policies.newRule : shown?.kind === "edit" ? t.policies.editRule : t.policies.viewRule;
  return (
    <Sheet
      open={mode !== null}
      onOpenChange={(open) => !open && onClose()}
      title={shown?.kind === "view" ? shown.rule.name : title}
      description={shown?.kind === "view" ? title : undefined}
    >
      {shown === undefined ? null : shown.kind === "view" ? (
        <RuleView rule={shown.rule} />
      ) : (
        <RuleEditor key={shown.kind === "edit" ? (shown.rule.id ?? shown.rule.name) : "new"} mode={shown} onCancel={onClose} onApply={onApply} />
      )}
    </Sheet>
  );
}

function RuleView({ rule }: { rule: RuleInput }) {
  const { t } = useI18n();
  const tests = useMe().may("testPolicyRule");
  const algorithm = findAlgorithm(useAlgorithms(), rule.hook, rule.algorithm);
  const about = rule.description || algorithm?.description;
  return (
    <SheetBody>
      {about ? <p className="text-sm">{about}</p> : null}
      <DescriptionList
        items={[
          { label: t.policies.action, value: <RuleActionBadge action={rule.action} /> },
          { label: t.policies.severity, value: <RuleSeverity severity={rule.severity} /> },
          { label: t.policies.type, value: t.policies.ruleType[rule.type ?? "builtin"] },
          { label: t.policies.hook, value: <code className="font-mono text-[13px]">{rule.hook}</code> },
          { label: t.policies.algorithm, value: rule.algorithm ? <code className="font-mono text-[13px]">{rule.algorithm}</code> : t.policies.anyAlgorithm },
          ...(rule.outside_request ? [{ label: t.policies.outsideRequest, value: t.common.yes }] : []),
          ...(rule.uriSource === "container" ? [{ label: t.policies.uriSource, value: t.policies.uriSources.container }] : []),
          ...(rule.tags?.length ? [{ label: t.policies.tags, value: rule.tags.join(", ") }] : []),
        ]}
      />
      {rule.expression ? (
        <SheetSection title={t.policies.expression}>
          <CodeBlock value={rule.expression} name={t.policies.expression} />
        </SheetSection>
      ) : null}
      {rule.when?.length ? (
        <SheetSection title={t.policies.conditions}>
          <ul className="grid gap-1.5 text-sm">
            {rule.when.map((predicate, index) => (
              <li key={index} className="rounded-md border bg-surface-2 px-3 py-2">
                <PredicateText field={predicate.field} op={predicate.op} value={predicate.value} />
              </li>
            ))}
          </ul>
        </SheetSection>
      ) : null}
      {tests ? <RuleTest rule={rule} /> : null}
    </SheetBody>
  );
}

/** A condition as one sentence in the reader's word order: "Header user-agent contains sqlmap", "引数に「x」を含む". */
function PredicateText({ field, op, value }: { field: string; op: string; value: string }) {
  const { t } = useI18n();
  const { base, name } = splitPredicateField(field);
  const subject = base === "other" ? name : name ? `${t.policies.predicateField[base]} ${name}` : t.policies.predicateField[base];
  const known = predicateOps.find((candidate) => candidate === op);
  return <span className="break-words">{known ? t.policies.predicateText[known](subject, value) : `${subject} ${op} ${value}`}</span>;
}

function RuleEditor({
  mode,
  onCancel,
  onApply,
}: {
  mode: Extract<RuleSheetMode, { kind: "edit" | "new" }>;
  onCancel: () => void;
  onApply: (rule: RuleInput) => void;
}) {
  const { t } = useI18n();
  const tests = useMe().may("testPolicyRule");
  const hooks = useAlgorithms();
  const schema = useMemo(() => formSchema(t), [t]);
  const original = mode.kind === "edit" ? mode.rule : undefined;
  const { form, changed } = useEditForm(toForm(original), zodResolver(schema), 0);
  const guard = useDiscardGuard(changed.size > 0);
  const when = useFieldArray({ control: form.control, name: "when" });
  const conditionsId = useId();
  const values = useWatch({ control: form.control }) as RuleForm;
  const hookOptions = hooks.map((entry) => entry.hook);
  if (values.hook && !hookOptions.includes(values.hook)) hookOptions.push(values.hook);
  const algorithms = hooks.find((entry) => entry.hook === values.hook)?.algorithms ?? [];
  const algorithm = findAlgorithm(hooks, values.hook, values.algorithm);
  const algorithmOptions = [
    { value: "*", label: t.policies.anyAlgorithm },
    ...algorithms.map(({ id, title }) => ({ value: id, label: title, hint: id })),
    ...(values.algorithm && !algorithm ? [{ value: values.algorithm, label: values.algorithm }] : []),
  ];
  const declarative = values.type === "declarative";

  // The draft's last validation, placed like a refused save: beside the control that shows it, or above the form.
  const problems = JSON.stringify(mode.kind === "edit" ? mode.problems.map(({ pointer, problem }) => [pointer, problem.code]) : []);
  useEffect(() => {
    const values = form.getValues();
    for (const [pointer, code] of JSON.parse(problems) as [string, string][]) {
      const message = fieldMessage(t, { code });
      const name = placeOf(errorPlaces(values), pointer, values);
      if (name) form.setError(name as FieldPath<RuleForm>, { type: "server", message });
      else form.setError("root.server", { type: "server", message: pointer ? `${pointer.slice(1)}: ${message}` : message });
    }
  }, [problems, form, t]);

  const submit = form.handleSubmit((valid) => onApply(fromForm(valid as RuleForm, original?.id)));
  const { errors } = form.formState;
  const whenErrors = errors.when;

  return (
    <>
      <form id="rule-form" onSubmit={(event) => void submit(event)} noValidate>
        <SheetBody className="gap-5">
          <FormError form={form} />
          <Field label={t.policies.type} error={errors.type?.message}>
            {(control) => (
              <Controller
                control={form.control}
                name="type"
                render={({ field }) => (
                  <Segmented
                    label={t.policies.type}
                    aria-describedby={control["aria-describedby"]}
                    aria-invalid={control["aria-invalid"]}
                    value={field.value}
                    onValueChange={(next) => {
                      field.onChange(next);
                      if (next === "declarative" && form.getValues("action") === "ignore") form.setValue("action", "log");
                    }}
                    options={[
                      { value: "builtin", label: t.policies.ruleType.builtin },
                      { value: "declarative", label: t.policies.ruleType.declarative },
                    ]}
                  />
                )}
              />
            )}
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.policies.hook} error={errors.hook?.message}>
              {(control) => (
                <Controller
                  control={form.control}
                  name="hook"
                  render={({ field }) => (
                    <Select
                      {...control}
                      value={field.value}
                      placeholder={t.common.choose}
                      onValueChange={(next) => {
                        field.onChange(next);
                        form.setValue("algorithm", "");
                      }}
                      options={hookOptions.map((hook) => ({ value: hook, label: hook }))}
                    />
                  )}
                />
              )}
            </Field>
            <Field
              label={t.policies.detects}
              hint={algorithm?.description ?? (values.hook && !values.algorithm && !values.expression && !declarative ? t.policies.matchesAll : undefined)}
              error={errors.algorithm?.message}
            >
              {(control) => (
                <Controller
                  control={form.control}
                  name="algorithm"
                  render={({ field }) => (
                    <Select
                      {...control}
                      value={field.value || "*"}
                      disabled={!values.hook}
                      onValueChange={(next) => {
                        const name = form.getValues("name");
                        // A rule nobody has named yet takes the name of what it detects.
                        if (!name || name === algorithm?.title)
                          form.setValue("name", algorithms.find((candidate) => candidate.id === next)?.title ?? "", { shouldDirty: true });
                        field.onChange(next === "*" ? "" : next);
                      }}
                      options={algorithmOptions}
                    />
                  )}
                />
              )}
            </Field>
          </div>
          <Field label={t.policies.name} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} autoComplete="off" />}
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.policies.action} error={errors.action?.message}>
              {() => (
                <Controller
                  control={form.control}
                  name="action"
                  render={({ field }) => (
                    <Segmented
                      label={t.policies.action}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={ruleActions.map((action) => ({
                        value: action,
                        label: t.policies.ruleAction[action],
                        disabled: declarative && action === "ignore",
                      }))}
                    />
                  )}
                />
              )}
            </Field>
            <Field label={t.policies.severity} error={errors.severity?.message}>
              {(control) => (
                <Controller
                  control={form.control}
                  name="severity"
                  render={({ field }) => (
                    <Select
                      {...control}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={[
                        { value: hookDefault, label: t.policies.hookDefault },
                        ...ruleSeverities.map((severity) => ({ value: severity, label: t.events.severity[severity] })),
                      ]}
                    />
                  )}
                />
              )}
            </Field>
          </div>
          <Field
            label={t.policies.expression}
            optional={!declarative}
            hint={declarative ? t.policies.expressionHintDeclarative : t.policies.expressionHint}
            error={errors.expression?.message}
          >
            {(control) => <Textarea {...control} {...form.register("expression")} rows={3} spellCheck={false} className="font-mono text-[13px]" />}
          </Field>
          {declarative ? (
            <fieldset className="grid gap-2" aria-describedby={listError(whenErrors) ? conditionsId : undefined}>
              <legend className="text-sm font-medium">{t.policies.conditions}</legend>
              <p className="text-xs text-fg-muted">{t.policies.conditionsHint(maxPredicates)}</p>
              {when.fields.map((predicate, index) => {
                const base = values.when[index]?.base ?? "arg";
                const { shown, describe } = rowProblems(`${conditionsId}-${index}`, whenErrors?.[index], ["base", "name", "op", "value"]);
                return (
                  <div key={predicate.id} className="grid items-start gap-2 rounded-lg border bg-surface-2 p-2 sm:grid-cols-[11rem_1fr_9rem_1fr_auto]">
                    <Controller
                      control={form.control}
                      name={`when.${index}.base`}
                      render={({ field }) => (
                        <Select
                          aria-label={t.policies.conditionControl.field(index + 1)}
                          {...describe("base")}
                          value={field.value}
                          onValueChange={field.onChange}
                          options={[...predicateFields, "other" as const].map((candidate) => ({
                            value: candidate,
                            label: t.policies.predicateField[candidate],
                          }))}
                        />
                      )}
                    />
                    {namedFields.has(base) || base === "other" ? (
                      <Input
                        aria-label={t.policies.conditionControl.name(index + 1)}
                        {...describe("name")}
                        placeholder={t.policies.fieldName}
                        {...form.register(`when.${index}.name`)}
                      />
                    ) : (
                      <span aria-hidden />
                    )}
                    <Controller
                      control={form.control}
                      name={`when.${index}.op`}
                      render={({ field }) => (
                        <Select
                          aria-label={t.policies.conditionControl.operator(index + 1)}
                          {...describe("op")}
                          value={field.value}
                          onValueChange={field.onChange}
                          options={predicateOps.map((op) => ({ value: op, label: t.policies.predicateOp[op] }))}
                        />
                      )}
                    />
                    <Input
                      aria-label={t.policies.conditionControl.value(index + 1)}
                      {...describe("value")}
                      placeholder={t.policies.value}
                      spellCheck={false}
                      {...form.register(`when.${index}.value`)}
                    />
                    <IconButton label={t.policies.conditionControl.remove(index + 1)} onClick={() => when.remove(index)}>
                      <X />
                    </IconButton>
                    <RowProblems shown={shown} className="sm:col-span-5" />
                  </div>
                );
              })}
              <FieldProblem id={conditionsId} error={{ message: listError(whenErrors) }} />
              <div>
                <Button
                  type="button"
                  size="sm"
                  disabled={when.fields.length >= maxPredicates}
                  onClick={() => when.append({ base: "arg", name: "", op: "contains", value: "" })}
                >
                  <Plus />
                  {t.policies.addCondition}
                </Button>
              </div>
            </fieldset>
          ) : null}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.policies.tags} optional hint={t.policies.tagsHint} error={errors.tags?.message}>
              {(control) => <Input {...control} {...form.register("tags")} autoComplete="off" />}
            </Field>
            <Field label={t.policies.outsideRequest} hint={t.policies.outsideRequestHint} error={errors.outside_request?.message}>
              {(control) => (
                <Controller
                  control={form.control}
                  name="outside_request"
                  render={({ field }) => <Switch {...control} checked={field.value} onCheckedChange={field.onChange} />}
                />
              )}
            </Field>
          </div>
          {/* No instance can be given a rule that reads the container's URI yet, so only a rule that already does shows the choice. */}
          {original?.uriSource === "container" ? (
            <Field
              label={t.policies.uriSource}
              hint={values.uriSource === "container" ? t.policies.uriSourceNotAssignable : undefined}
              error={errors.uriSource?.message}
            >
              {(control) => (
                <Controller
                  control={form.control}
                  name="uriSource"
                  render={({ field }) => (
                    <Select
                      {...control}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={zRuleUriSource.options.map((source) => ({ value: source, label: t.policies.uriSources[source] }))}
                    />
                  )}
                />
              )}
            </Field>
          ) : null}
          <Field label={t.policies.descriptionLabel} optional error={errors.description?.message}>
            {(control) => <Textarea {...control} {...form.register("description")} rows={2} />}
          </Field>
        </SheetBody>
      </form>
      {tests && values.hook ? (
        <SheetBody className="border-t">
          <RuleTest rule={fromForm(values, original?.id)} />
        </SheetBody>
      ) : null}
      <SheetFooter>
        <FormFooter form="rule-form" submit={original ? t.policies.applyEdit : t.policies.addRule} onCancel={() => guard.confirm(onCancel)} />
      </SheetFooter>
      {guard.dialog}
    </>
  );
}
