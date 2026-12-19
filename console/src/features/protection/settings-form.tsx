import { zodResolver } from "@hookform/resolvers/zod";
import { type ReactNode, useEffect, useEffectEvent, useId, useMemo, useState } from "react";
import { type Control, Controller, get, useController, useForm, useFormState, useWatch } from "react-hook-form";
import { toast } from "@/ui/toaster";
import { z } from "zod";
import { isStale } from "@/api/errors";
import { updateApplicationSettings, updateEnvironmentSettings } from "@/api/gen/sdk.gen";
import type { DecisionModelInput, ScopeSettings, ScopeSettingsPatch, SettingSource } from "@/api/gen/types.gen";
import { zAllowlistEntry, zDecisionModelInput, zHardeningMode, zOutsideRequestAction } from "@/api/gen/zod.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Checkbox, Switch } from "@/ui/controls";
import { useDiscardGuard } from "@/ui/discard-guard";
import { type ControlProps, Field, FieldProblem } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Panel } from "@/ui/page";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { errorPlacesFor, type Own, type ScopeLevel, type SettingsChange, type SettingsState, toPatch, toState } from "./settings-model";
import { applyFieldErrors } from "@/lib/form";
import { FormError } from "@/ui/form-error";

const maxLines = 128;
const { provider, fail_mode: failMode, trigger_mode: triggerMode } = zDecisionModelInput.shape;

type DecisionText = Omit<DecisionModelInput, "block_threshold" | "log_threshold" | "timeout_ms" | "uri_allowlist" | "uri_excludelist"> & {
  block_threshold: string;
  log_threshold: string;
  timeout_ms: string;
  uri_allowlist: string;
  uri_excludelist: string;
};
type FormValues = Omit<SettingsState<DecisionText>, "allowlist_entries"> & { allowlist_entries: Own<string> };
type FormOutput = SettingsChange;
type OwnField = Exclude<keyof FormValues, "decision">;

const joinLines = (lines: readonly string[]) => lines.join("\n");
const splitLines = (text: string) =>
  text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

function toValues(state: SettingsState<DecisionModelInput>): FormValues {
  const decision = state.decision.value;
  return {
    ...state,
    allowlist_entries: { ...state.allowlist_entries, value: joinLines(state.allowlist_entries.value) },
    decision: {
      here: state.decision.here,
      value: {
        ...decision,
        block_threshold: String(decision.block_threshold),
        log_threshold: String(decision.log_threshold),
        timeout_ms: String(decision.timeout_ms),
        uri_allowlist: joinLines(decision.uri_allowlist),
        uri_excludelist: joinLines(decision.uri_excludelist),
      },
    },
  };
}

function schemaFor(t: Catalog) {
  const range = t.errors.field.out_of_range;
  const lines = (entry: z.ZodType<string>) =>
    z
      .string()
      .transform(splitLines)
      .superRefine((list, context) => {
        if (list.length > maxLines) context.addIssue({ code: "custom", message: t.protection.tooMany(maxLines) });
        const bad = list.findIndex((line) => !entry.safeParse(line).success);
        if (bad >= 0) context.addIssue({ code: "custom", message: t.protection.entryInvalid(bad + 1) });
      });
  const number = (valid: (value: number) => boolean) => z.string().trim().min(1, range).transform(Number).refine(valid, range);
  const own = <T extends z.ZodType>(value: T) => z.object({ value, here: z.boolean() });
  const decision = z
    .object({
      enabled: z.boolean(),
      provider,
      endpoint: z.string().trim().max(2048, t.validation.atMost(2048)),
      model: z.string().trim().max(200, t.validation.atMost(200)),
      block_threshold: number((value) => value > 0 && value <= 1),
      log_threshold: number((value) => value >= 0 && value <= 1),
      timeout_ms: number((value) => Number.isInteger(value) && value >= 100 && value <= 15000),
      fail_mode: failMode,
      trigger_mode: triggerMode,
      require_suspicious: z.boolean(),
      enabled_hooks: z.array(z.string()),
      uri_allowlist: lines(z.string().max(256)),
      uri_excludelist: lines(z.string().max(256)),
    })
    .superRefine((value, context) => {
      if (value.log_threshold > value.block_threshold) context.addIssue({ code: "custom", path: ["log_threshold"], message: range });
      if (value.endpoint && !value.endpoint.startsWith("https://"))
        context.addIssue({ code: "custom", path: ["endpoint"], message: t.errors.field.invalid_format });
    });
  return z.object({
    mode: own(zHardeningMode),
    block_reflection_abuse: own(z.boolean()),
    block_process_execution: own(z.boolean()),
    outside_request: own(zOutsideRequestAction),
    allowlist_enabled: own(z.boolean()),
    allowlist_entries: own(lines(zAllowlistEntry)),
    decision: z.object({ here: z.boolean(), value: z.custom<DecisionText>() }).transform(({ here, value }, context): FormOutput["decision"] => {
      if (!here) return { here };
      const parsed = decision.safeParse(value);
      if (parsed.success) return { here, value: parsed.data };
      for (const issue of parsed.error.issues) context.addIssue({ code: "custom", message: issue.message, path: ["value", ...issue.path] });
      return z.NEVER;
    }),
  });
}

/** What every inheritable field needs to say where its value comes from and to stop setting it here. */
type Scope = {
  control: Control<FormValues, unknown, FormOutput>;
  original: FormValues;
  sourceLabel: (source: SettingSource) => string;
  inheritLabel: string;
};

/**
 * The scope's protection settings as one form with one save. Every field shows where its value comes from; changing
 * it sets it here, and "inherit" stops setting it here. The patch carries the revision the form was loaded at.
 */
export function SettingsForm({
  settings,
  level,
  sourceNames,
  readOnly,
}: {
  settings: ScopeSettings;
  level: ScopeLevel;
  sourceNames: Record<ScopeLevel, string>;
  readOnly: boolean;
}) {
  const { t } = useI18n();
  const schema = useMemo(() => schemaFor(t), [t]);
  const [base, setBase] = useState(settings);
  const [stale, setStale] = useState(false);
  const form = useForm<FormValues, unknown, FormOutput>({ resolver: zodResolver(schema), defaultValues: toValues(toState(settings, level)) });
  const { isDirty } = form.formState;
  const original = useMemo(() => toValues(toState(base, level)), [base, level]);

  const load = (next: ScopeSettings) => {
    setBase(next);
    setStale(false);
    form.reset(toValues(toState(next, level)));
  };
  const onRevision = useEffectEvent((next: ScopeSettings) => {
    if (next.revision === base.revision) return;
    if (isDirty) setStale(true);
    else load(next);
  });
  useEffect(() => onRevision(settings), [settings]);

  const save = useAction(
    {
      mutationFn: async (patch: ScopeSettingsPatch) => {
        const path = { appID: settings.application_id };
        const result = settings.environment_id
          ? await updateEnvironmentSettings({ path: { ...path, envID: settings.environment_id }, body: patch, throwOnError: true })
          : await updateApplicationSettings({ path, body: patch, throwOnError: true });
        return result.data;
      },
      onSuccess: (next) => {
        load(next);
        toast.success(t.protection.saved);
      },
      onError: (error) => {
        if (isStale(error)) {
          setStale(true);
          return;
        }
        applyFieldErrors(form, error, t, errorPlacesFor(form.getValues()));
      },
    },
    "inline",
  );

  const submit = form.handleSubmit((state) => {
    const patch = toPatch(base, level, state);
    if (patch) save.run(patch);
    else form.reset(original);
  });
  const guard = useDiscardGuard(isDirty, { busy: save.isPending });
  const scope: Scope = {
    control: form.control,
    original,
    sourceLabel: (source) => (source === "default" ? t.protection.sourceDefault : t.protection.sourceFrom(sourceNames[source])),
    inheritLabel: level === "application" ? t.protection.useDefault : t.protection.inherit,
  };
  const sources: Record<OwnField, SettingSource> = {
    ...base.hardening.sources,
    allowlist_enabled: base.allowlist.sources.enabled,
    allowlist_entries: base.allowlist.sources.entries,
  };

  return (
    <form onSubmit={(event) => void submit(event)} noValidate>
      {/* Frozen while a save is out: its answer reloads the form, which would take an edit made meanwhile with it. */}
      <fieldset disabled={readOnly || save.isPending} className="grid min-w-0 gap-4">
        {stale ? (
          <Notice
            tone="warn"
            action={
              <Button size="sm" onClick={() => load(settings)}>
                {t.protection.reload}
              </Button>
            }
          >
            {t.protection.stale}
          </Notice>
        ) : null}
        <Panel title={t.protection.hardening} description={t.protection.hardeningHint}>
          <div className="grid divide-y">
            <OwnSetting scope={scope} name="mode" source={sources.mode} label={t.protection.mode} hint={t.protection.modeHint}>
              {({ value, onChange }) => (
                <Segmented
                  label={t.protection.mode}
                  value={value}
                  onValueChange={onChange}
                  options={zHardeningMode.options.map((mode) => ({ value: mode, label: t.protection.modes[mode] }))}
                />
              )}
            </OwnSetting>
            <OwnSetting scope={scope} name="block_reflection_abuse" source={sources.block_reflection_abuse} label={t.protection.reflection}>
              {({ value, onChange, control }) => <Switch {...control} checked={value} onCheckedChange={onChange} />}
            </OwnSetting>
            <OwnSetting scope={scope} name="block_process_execution" source={sources.block_process_execution} label={t.protection.process}>
              {({ value, onChange, control }) => <Switch {...control} checked={value} onCheckedChange={onChange} />}
            </OwnSetting>
            <OwnSetting
              scope={scope}
              name="outside_request"
              source={sources.outside_request}
              label={t.protection.outsideRequest}
              hint={t.protection.outsideRequestHint}
            >
              {({ value, onChange }) => (
                <Segmented
                  label={t.protection.outsideRequest}
                  value={value}
                  onValueChange={onChange}
                  options={zOutsideRequestAction.options.map((action) => ({ value: action, label: t.protection.outside[action] }))}
                />
              )}
            </OwnSetting>
          </div>
        </Panel>
        <Panel title={t.protection.allowlist} description={t.protection.allowlistHint}>
          <div className="grid divide-y">
            <OwnSetting scope={scope} name="allowlist_enabled" source={sources.allowlist_enabled} label={t.protection.allowlistEnabled}>
              {({ value, onChange, control }) => <Switch {...control} checked={value} onCheckedChange={onChange} />}
            </OwnSetting>
            <OwnSetting
              scope={scope}
              name="allowlist_entries"
              source={sources.allowlist_entries}
              label={t.protection.entries}
              hint={t.protection.entriesHint}
              stacked
            >
              {({ value, onChange, control }) => (
                <Textarea
                  {...control}
                  value={value}
                  onChange={(event) => onChange(event.target.value)}
                  rows={5}
                  spellCheck={false}
                  className="font-mono text-[13px]"
                />
              )}
            </OwnSetting>
          </div>
        </Panel>
        <DecisionPanel
          scope={scope}
          setting={base.decision_model}
          sourceNames={sourceNames}
          onHere={(here) => form.setValue("decision.here", here, { shouldDirty: true })}
        />
        {isDirty || save.isPending ? (
          <div className="sticky bottom-4 z-10 flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-surface px-4 py-3 shadow-pop">
            <span className="text-sm font-medium">{t.protection.unsaved}</span>
            <span className="flex flex-wrap items-center gap-2">
              <FormError form={form} inline />
              <Button variant="ghost" disabled={save.isPending} onClick={() => guard.confirm(() => form.reset(original))}>
                {t.common.discard}
              </Button>
              <Button type="submit" variant="primary" pending={save.isPending} disabled={stale}>
                {t.common.saveChanges}
              </Button>
            </span>
          </div>
        ) : null}
      </fieldset>
      {guard.dialog}
    </form>
  );
}

/** One inheritable field: its control, where its value comes from, and the way back to inheriting. */
function OwnSetting<N extends OwnField>({
  scope,
  name,
  source,
  label,
  hint,
  stacked = false,
  children,
}: {
  scope: Scope;
  name: N;
  source: SettingSource;
  label: string;
  hint?: string;
  stacked?: boolean;
  children: (props: { value: FormValues[N]["value"]; onChange: (value: FormValues[N]["value"]) => void; control: ControlProps }) => ReactNode;
}) {
  const { t } = useI18n();
  const id = useId();
  const { field } = useController({ control: scope.control, name });
  const { errors } = useFormState({ control: scope.control, name });
  const own = field.value as FormValues[N];
  const error = (get(errors, `${name}.value`) as { message?: string } | undefined)?.message;
  const wasHere = scope.original[name].here;
  const onChange = (value: FormValues[N]["value"]) => field.onChange({ value, here: true });
  const tag = own.here ? (
    <span className="flex items-center gap-1.5">
      <Badge tone="accent">{t.protection.sourceHere}</Badge>
      <button
        type="button"
        onClick={() => field.onChange({ ...own, here: false })}
        className="text-xs text-fg-muted underline-offset-2 hover:text-fg hover:underline"
      >
        {scope.inheritLabel}
      </button>
    </span>
  ) : (
    <Badge tone={wasHere ? "warn" : "outline"}>{wasHere ? t.protection.willInherit : scope.sourceLabel(source)}</Badge>
  );

  if (stacked)
    return (
      <div className="py-3 last:pb-0">
        <Field label={label} hint={hint} error={error} aside={tag}>
          {(control) => children({ value: own.value, onChange, control })}
        </Field>
      </div>
    );
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;
  return (
    <div className="grid gap-x-6 gap-y-2 py-3 first:pt-0 last:pb-0 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center">
      <div className="grid justify-items-start gap-1">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        {hint ? (
          <span id={hintId} className="text-xs text-fg-muted">
            {hint}
          </span>
        ) : null}
        {tag}
        {errorId ? <FieldProblem id={errorId} error={{ message: error }} /> : null}
      </div>
      <div className="justify-self-start sm:justify-self-end">
        {children({ value: own.value, onChange, control: { id, "aria-describedby": describedBy, "aria-invalid": error ? true : undefined } })}
      </div>
    </div>
  );
}

function DecisionPanel({
  scope,
  setting,
  sourceNames,
  onHere,
}: {
  scope: Scope;
  setting: ScopeSettings["decision_model"];
  sourceNames: Record<ScopeLevel, string>;
  onHere: (here: boolean) => void;
}) {
  const { t } = useI18n();
  const { control } = scope;
  const enabledId = useId();
  const suspiciousId = useId();
  const here = useWatch({ control, name: "decision.here" });
  const { errors } = useFormState({ control, name: "decision" });
  const problem = (member: keyof DecisionText) => (get(errors, `decision.value.${member}`) as { message?: string } | undefined)?.message;
  // For the controls that are not a labelled <Field>: the switches and the hook checkboxes.
  const problemsId = useId();
  const described = (member: keyof DecisionText) => (problem(member) ? { "aria-invalid": true as const, "aria-describedby": `${problemsId}-${member}` } : {});
  const problemLine = (member: keyof DecisionText) => <FieldProblem id={`${problemsId}-${member}`} error={{ message: problem(member) }} />;
  const wasHere = scope.original.decision.here;
  const inherited =
    setting.configured && setting.source !== "default"
      ? t.protection.decisionInherited(
          sourceNames[setting.source],
          // A stored model may name a provider this console does not know; it is shown as stored.
          setting.value.enabled
            ? `${(t.protection.providers as Record<string, string>)[setting.value.provider] ?? setting.value.provider} · ${setting.value.model}`
            : null,
        )
      : t.protection.decisionUnset;

  return (
    <Panel
      title={t.protection.decision}
      description={t.protection.decisionHint}
      actions={
        here ? (
          <Button size="sm" variant="ghost" onClick={() => onHere(false)}>
            {scope.inheritLabel}
          </Button>
        ) : (
          <Button size="sm" onClick={() => onHere(true)}>
            {t.protection.configureHere}
          </Button>
        )
      }
    >
      {!here ? (
        wasHere ? (
          <Badge tone="warn">{t.protection.willInherit}</Badge>
        ) : (
          <p className="text-sm text-fg-muted">{inherited}</p>
        )
      ) : (
        <div className="grid gap-4">
          <Controller
            control={control}
            name="decision.value.enabled"
            render={({ field }) => (
              <div className="grid gap-1">
                <div className="flex items-center gap-3">
                  <Switch id={enabledId} checked={field.value} onCheckedChange={field.onChange} {...described("enabled")} />
                  <label htmlFor={enabledId} className="text-sm font-medium">
                    {t.protection.decisionEnabled}
                  </label>
                </div>
                {problemLine("enabled")}
              </div>
            )}
          />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.protection.provider} error={problem("provider")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.provider"
                  render={({ field }) => (
                    <Select
                      {...props}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={provider.options.map((option) => ({ value: option, label: t.protection.providers[option] }))}
                    />
                  )}
                />
              )}
            </Field>
            <Field label={t.protection.model} error={problem("model")}>
              {(props) => (
                <Controller control={control} name="decision.value.model" render={({ field }) => <Input {...props} {...field} spellCheck={false} />} />
              )}
            </Field>
            <Field label={t.protection.endpoint} hint={t.protection.endpointHint} error={problem("endpoint")} className="sm:col-span-2">
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.endpoint"
                  render={({ field }) => <Input {...props} {...field} type="url" spellCheck={false} />}
                />
              )}
            </Field>
            <Field label={t.protection.blockThreshold} hint={t.protection.thresholdHint} error={problem("block_threshold")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.block_threshold"
                  render={({ field }) => <Input {...props} {...field} inputMode="decimal" className="tnum" />}
                />
              )}
            </Field>
            <Field label={t.protection.logThreshold} error={problem("log_threshold")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.log_threshold"
                  render={({ field }) => <Input {...props} {...field} inputMode="decimal" className="tnum" />}
                />
              )}
            </Field>
            <Field label={t.protection.timeout} error={problem("timeout_ms")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.timeout_ms"
                  render={({ field }) => <Input {...props} {...field} inputMode="numeric" className="tnum" />}
                />
              )}
            </Field>
            <Field label={t.protection.failMode} error={problem("fail_mode")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.fail_mode"
                  render={({ field }) => (
                    <Select
                      {...props}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={failMode.options.map((mode) => ({ value: mode, label: t.protection.fail[mode] }))}
                    />
                  )}
                />
              )}
            </Field>
            <Field label={t.protection.trigger} error={problem("trigger_mode")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.trigger_mode"
                  render={({ field }) => (
                    <Select
                      {...props}
                      value={field.value}
                      onValueChange={field.onChange}
                      options={triggerMode.options.map((mode) => ({ value: mode, label: t.protection.triggers[mode] }))}
                    />
                  )}
                />
              )}
            </Field>
            <Controller
              control={control}
              name="decision.value.require_suspicious"
              render={({ field }) => (
                <div className="grid gap-1 self-end pb-2">
                  <div className="flex items-center gap-3">
                    <Switch id={suspiciousId} checked={field.value} onCheckedChange={field.onChange} {...described("require_suspicious")} />
                    <label htmlFor={suspiciousId} className="text-sm">
                      {t.protection.requireSuspicious}
                    </label>
                  </div>
                  {problemLine("require_suspicious")}
                </div>
              )}
            />
          </div>
          <fieldset className="grid gap-2" {...described("enabled_hooks")}>
            <legend className="mb-2 text-sm font-medium">{t.protection.hooks}</legend>
            <Controller
              control={control}
              name="decision.value.enabled_hooks"
              render={({ field: { value: hooks = [], onChange } }) => (
                <div className="flex flex-wrap gap-x-5 gap-y-2">
                  {setting.allowed_hooks.map((hook) => (
                    <HookOption
                      key={hook}
                      hook={hook}
                      checked={hooks.includes(hook)}
                      onChange={(checked) => onChange(checked ? [...hooks, hook] : hooks.filter((candidate) => candidate !== hook))}
                    />
                  ))}
                </div>
              )}
            />
            {problemLine("enabled_hooks")}
          </fieldset>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t.protection.uriAllowlist} hint={t.protection.listHint} error={problem("uri_allowlist")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.uri_allowlist"
                  render={({ field }) => <Textarea {...props} {...field} rows={4} spellCheck={false} className="font-mono text-[13px]" />}
                />
              )}
            </Field>
            <Field label={t.protection.uriExcludelist} hint={t.protection.listHint} error={problem("uri_excludelist")}>
              {(props) => (
                <Controller
                  control={control}
                  name="decision.value.uri_excludelist"
                  render={({ field }) => <Textarea {...props} {...field} rows={4} spellCheck={false} className="font-mono text-[13px]" />}
                />
              )}
            </Field>
          </div>
        </div>
      )}
    </Panel>
  );
}

function HookOption({ hook, checked, onChange }: { hook: string; checked: boolean; onChange: (checked: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-center gap-2">
      <Checkbox id={id} checked={checked} onCheckedChange={(next) => onChange(next === true)} />
      <label htmlFor={id} className="font-mono text-[13px]">
        {hook}
      </label>
    </div>
  );
}
