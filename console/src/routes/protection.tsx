import { useEffect, useState } from "react";
import { ShieldHalf, ListChecks, BellRing, PackageSearch, Sparkles, Check } from "lucide-react";
import { api } from "../lib/api";
import { useAppScope } from "../lib/app-context";
import { focusStoredSection } from "../lib/focus";
import { useApplicationSettings, useInvalidator, useMutation } from "../lib/queries";
import { PageHeader, RequireApplication, Grid } from "../components/page";
import { Panel, QueryState, Field, TextInput, SelectInput, Button, Badge } from "../components/ui";
import { isPrivileged } from "../lib/session";
import { useT } from "../i18n";

type Json = Record<string, unknown>;
type TFn = (key: string, vars?: Record<string, string | number>) => string;

export function ProtectionPage() {
  const t = useT();
  useEffect(focusStoredSection, []);
  return (
    <>
      <PageHeader
        eyebrow={t("Configuration")}
        title={t("Protection Config")}
        description={t("Per-application protection posture. These settings are scoped to this application — changing them does not affect other applications.")}
      />
      <RequireApplication>{(appId) => <ProtectionBody appId={appId} />}</RequireApplication>
    </>
  );
}

function ProtectionBody({ appId }: { appId: string }) {
  const t = useT();
  const scope = useAppScope();
  const settings = useApplicationSettings(appId, scope.environmentId);
  const invalidate = useInvalidator();
  const privileged = isPrivileged();

  const byKey = (key: string): Json => settings.data?.find((s) => s.key === key)?.value ?? {};
  // Only an environment's setting can inherit; the application's own card has nothing to inherit from.
  const outsideInherited = Boolean(scope.environmentId) && Boolean(settings.data?.find((s) => s.key === "protection.hardening")?.inherited?.includes("outside_request"));
  const decisionSetting = settings.data?.find((s) => s.key === "protection.decision_model");
  const decisionInherited = decisionSetting?.inherited ?? [];
  const decisionUsingHostDefault = scope.environmentId
    ? decisionInherited.includes("host_default")
    : decisionSetting?.updated_by === "system";
  const decisionHasOverride = Boolean(decisionSetting) && decisionInherited.length === 0 && decisionSetting?.updated_by !== "system";

  const save = useMutation({
    mutationFn: (v: { key: string; value: Json }) => api.updateApplicationSetting(appId, v.key, v.value, scope.environmentId),
    onSuccess: () => invalidate("app-settings")
  });
  const resetSetting = useMutation({
    mutationFn: (key: string) => api.deleteApplicationSetting(appId, key, scope.environmentId),
    onSuccess: () => invalidate("app-settings")
  });
  const triggerSave = (key: string, value: Json) => {
    resetSetting.reset();
    save.mutate({ key, value });
  };
  const triggerReset = (key: string) => {
    save.reset();
    resetSetting.mutate(key);
  };
  const saveErrorMessage =
    save.isError && save.error instanceof Error
      ? save.error.message
      : save.isError
        ? String(save.error)
        : resetSetting.isError && resetSetting.error instanceof Error
          ? resetSetting.error.message
          : resetSetting.isError
            ? String(resetSetting.error)
            : null;
  const saveErrorKey = save.isError ? save.variables?.key : resetSetting.isError ? resetSetting.variables : null;

  return (
    <QueryState isLoading={settings.isLoading} isError={settings.isError} error={settings.error}>
      {saveErrorMessage && saveErrorKey !== "protection.decision_model" && (
        <p role="alert" className="mb-4 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-[12px] text-rose-300">
          {saveErrorMessage}
        </p>
      )}
      <Grid className="lg:grid-cols-2">
        <HardeningCard t={t} value={byKey("protection.hardening")} environment={Boolean(scope.environmentId)} outsideInherited={outsideInherited} disabled={!privileged} onSave={(value) => triggerSave("protection.hardening", value)} saving={save.isPending} />
        <AllowlistCard t={t} value={byKey("protection.allowlist")} disabled={!privileged} onSave={(value) => triggerSave("protection.allowlist", value)} saving={save.isPending} />
        <AlarmCard t={t} value={byKey("alerts.delivery")} disabled={!privileged} onSave={(value) => triggerSave("alerts.delivery", value)} saving={save.isPending} />
        <DependencyCard t={t} value={byKey("dependency.vulnerability_policy")} disabled={!privileged} onSave={(value) => triggerSave("dependency.vulnerability_policy", value)} saving={save.isPending} />
        <DecisionModelCard
          t={t}
          value={byKey("protection.decision_model")}
          environment={Boolean(scope.environmentId)}
          inherited={decisionInherited}
          usingHostDefault={decisionUsingHostDefault}
          hasOverride={decisionHasOverride}
          disabled={!privileged}
          onSave={(value) => triggerSave("protection.decision_model", value)}
          onReset={() => triggerReset("protection.decision_model")}
          saving={save.isPending}
          resetting={resetSetting.isPending}
          errorMessage={saveErrorKey === "protection.decision_model" ? saveErrorMessage : null}
        />
      </Grid>
      <p className="mt-4 text-[12px] text-faint">
        {scope.environmentId ? t("Settings are scoped to the selected environment.") : t("Settings are scoped to the selected application.")}
      </p>
      {!privileged && (
        <p className="mt-4 text-[12px] text-faint">{t("You have read-only access. Administrators and security engineers can edit protection configuration.")}</p>
      )}
    </QueryState>
  );
}

function CardShell({
  t,
  icon,
  eyebrow,
  title,
  section,
  children,
  onSave,
  saving,
  disabled,
  dirty
}: {
  t: TFn;
  icon: React.ReactNode;
  eyebrow: string;
  title: string;
  section: string;
  children: React.ReactNode;
  onSave: () => void;
  saving: boolean;
  disabled: boolean;
  dirty: boolean;
}) {
  return (
    <Panel
      className="scroll-mt-20 outline-hidden"
      title={title}
      data-section={section}
      tabIndex={-1}
      eyebrow={
        <span className="flex items-center gap-1.5">
          {icon} {eyebrow}
        </span>
      }
      actions={
        <Button variant={dirty ? "primary" : "subtle"} size="sm" onClick={onSave} disabled={disabled || saving || !dirty}>
          {saving ? t("Saving…") : dirty ? <><Check className="h-3.5 w-3.5" /> {t("Save")}</> : t("Saved")}
        </Button>
      }
    >
      <div className="space-y-4">{children}</div>
    </Panel>
  );
}

function Toggle({ label, checked, onChange, disabled }: { label: string; checked: boolean; onChange: (v: boolean) => void; disabled: boolean }) {
  return (
    <label className="flex cursor-pointer items-center justify-between gap-4 rounded-md border border-hairline bg-obsidian px-3 py-2.5">
      <span className="text-[13px] text-muted">{label}</span>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative h-5 w-9 shrink-0 rounded-full transition-colors ${checked ? "bg-signal" : "bg-hairline-bright"} disabled:opacity-40`}
      >
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-obsidian transition-all ${checked ? "left-[18px]" : "left-0.5"}`} />
      </button>
    </label>
  );
}

// The select value that hands outside_request back to the application: saved as null, which the API
// treats as "no member in this environment's row".
const INHERIT = "inherit";

function HardeningCard({ t, value, environment, outsideInherited, onSave, saving, disabled }: { t: TFn; value: Json; environment: boolean; outsideInherited: boolean; onSave: (v: Json) => void; saving: boolean; disabled: boolean }) {
  // An environment whose row has no outside_request shows the application's value as inherited, and
  // keeps it inherited on save unless the user picks block or log.
  const savedOutside = outsideInherited ? INHERIT : ((value.outside_request as string) ?? "block");
  const [mode, setMode] = useState((value.mode as string) ?? "monitor");
  const [reflection, setReflection] = useState((value.block_reflection_abuse as boolean) ?? true);
  const [process, setProcess] = useState((value.block_process_execution as boolean) ?? true);
  const [outside, setOutside] = useState(savedOutside);
  useEffect(() => {
    setMode((value.mode as string) ?? "monitor");
    setReflection((value.block_reflection_abuse as boolean) ?? true);
    setProcess((value.block_process_execution as boolean) ?? true);
    setOutside(savedOutside);
  }, [value, savedOutside]);
  const dirty =
    mode !== ((value.mode as string) ?? "monitor") ||
    reflection !== ((value.block_reflection_abuse as boolean) ?? true) ||
    process !== ((value.block_process_execution as boolean) ?? true) ||
    outside !== savedOutside;
  const inheritedValue = (value.outside_request as string) ?? "block";

  return (
    <CardShell t={t} icon={<ShieldHalf className="h-3.5 w-3.5" />} eyebrow={t("Runtime")} title={t("Hardening")} section="hardening" disabled={disabled} saving={saving} dirty={dirty} onSave={() => onSave({ mode, block_reflection_abuse: reflection, block_process_execution: process, outside_request: outside === INHERIT ? null : outside })}>
      <Field label={t("Mode")}>
        <SelectInput value={mode} disabled={disabled} onChange={(e) => setMode(e.target.value)}>
          <option value="monitor">{t("Monitor — log only")}</option>
          <option value="enforce">{t("Enforce — block")}</option>
        </SelectInput>
      </Field>
      <Field label={t("Outside an HTTP request")} hint={t("Findings with no HTTP request behind them: scheduled jobs, message consumers, background threads, start-up code. Every agent line applies it. Log only does not stop findings whose argument is the exploit itself (a remote JNDI name, a gadget class in a stream). A cloud provider's own credential client reading the instance metadata address is logged, not blocked, when no request is behind it. A host can also choose log on its own console; blocking needs both.")}>
        <SelectInput value={outside} disabled={disabled} onChange={(e) => setOutside(e.target.value)}>
          {environment && <option value={INHERIT}>{t("Inherit from the application")}</option>}
          <option value="block">{t("Block — as inside a request")}</option>
          <option value="log">{t("Log only — record and let it run")}</option>
        </SelectInput>
      </Field>
      {outsideInherited && outside === INHERIT && (
        <p className="text-[12px] text-faint">{t("Inherited from the application: {value}. A change to the application setting applies here.", { value: inheritedValue === "log" ? t("Log only — record and let it run") : t("Block — as inside a request") })}</p>
      )}
      <Toggle label={t("Block reflection abuse")} checked={reflection} onChange={setReflection} disabled={disabled} />
      <Toggle label={t("Block process execution")} checked={process} onChange={setProcess} disabled={disabled} />
    </CardShell>
  );
}

function AllowlistCard({ t, value, onSave, saving, disabled }: { t: TFn; value: Json; onSave: (v: Json) => void; saving: boolean; disabled: boolean }) {
  const initialEntries = ((value.entries as string[]) ?? []).join("\n");
  const [enabled, setEnabled] = useState((value.enabled as boolean) ?? false);
  const [mode, setMode] = useState((value.mode as string) ?? "monitor");
  const [entries, setEntries] = useState(initialEntries);
  useEffect(() => {
    setEnabled((value.enabled as boolean) ?? false);
    setMode((value.mode as string) ?? "monitor");
    setEntries(((value.entries as string[]) ?? []).join("\n"));
  }, [value]);
  const parsed = entries.split("\n").map((s) => s.trim()).filter(Boolean);
  const dirty = enabled !== ((value.enabled as boolean) ?? false) || mode !== ((value.mode as string) ?? "monitor") || entries !== initialEntries;

  return (
    <CardShell t={t} icon={<ListChecks className="h-3.5 w-3.5" />} eyebrow={t("Bypass")} title={t("Allowlist")} section="allowlist" disabled={disabled} saving={saving} dirty={dirty} onSave={() => onSave({ enabled, mode, entries: parsed })}>
      <Toggle label={t("Allowlist enabled")} checked={enabled} onChange={setEnabled} disabled={disabled} />
      <Field label={t("Mode")}>
        <SelectInput value={mode} disabled={disabled} onChange={(e) => setMode(e.target.value)}>
          <option value="monitor">{t("Monitor")}</option>
          <option value="enforce">{t("Enforce")}</option>
        </SelectInput>
      </Field>
      <Field label={t("Entries")} hint={t("{count} pattern(s) · one per line", { count: parsed.length })}>
        <textarea
          value={entries}
          disabled={disabled}
          onChange={(e) => setEntries(e.target.value)}
          rows={4}
          placeholder="/health&#10;/internal/*"
          className="readout w-full rounded-md border border-hairline bg-obsidian px-3 py-2 text-[12px] text-ink placeholder:text-faint focus:border-signal/50 focus:outline-hidden focus:ring-2 focus:ring-signal/30"
        />
      </Field>
    </CardShell>
  );
}

function AlarmCard({ t, value, onSave, saving, disabled }: { t: TFn; value: Json; onSave: (v: Json) => void; saving: boolean; disabled: boolean }) {
  const initial = String((value.interval_seconds as number) ?? 300);
  const [interval, setInterval] = useState(initial);
  useEffect(() => setInterval(String((value.interval_seconds as number) ?? 300)), [value]);
  const dirty = interval !== initial;
  return (
    <CardShell t={t} icon={<BellRing className="h-3.5 w-3.5" />} eyebrow={t("Notification")} title={t("Alerting")} section="alerts" disabled={disabled} saving={saving} dirty={dirty} onSave={() => onSave({ interval_seconds: Number(interval) || 300 })}>
      <Field label={t("Delivery interval (seconds)")} hint={t("Minimum gap between alert deliveries for this application")}>
        <TextInput type="number" min={0} value={interval} disabled={disabled} onChange={(e) => setInterval(e.target.value)} />
      </Field>
      <p className="text-[12px] text-faint">{t("Alert rules and delivery history are managed under Access & Audit.")}</p>
    </CardShell>
  );
}

function DependencyCard({ t, value, onSave, saving, disabled }: { t: TFn; value: Json; onSave: (v: Json) => void; saving: boolean; disabled: boolean }) {
  const [sev, setSev] = useState((value.fail_on_severity as string) ?? "critical");
  const [exploited, setExploited] = useState((value.block_known_exploited as boolean) ?? true);
  useEffect(() => {
    setSev((value.fail_on_severity as string) ?? "critical");
    setExploited((value.block_known_exploited as boolean) ?? true);
  }, [value]);
  const dirty = sev !== ((value.fail_on_severity as string) ?? "critical") || exploited !== ((value.block_known_exploited as boolean) ?? true);
  return (
    <CardShell t={t} icon={<PackageSearch className="h-3.5 w-3.5" />} eyebrow={t("Supply chain")} title={t("Dependency policy")} section="dependency" disabled={disabled} saving={saving} dirty={dirty} onSave={() => onSave({ fail_on_severity: sev, block_known_exploited: exploited })}>
      <Field label={t("Fail on severity")}>
        <SelectInput value={sev} disabled={disabled} onChange={(e) => setSev(e.target.value)}>
          <option value="critical">{t("Critical")}</option>
          <option value="high">{t("High and above")}</option>
          <option value="medium">{t("Medium and above")}</option>
        </SelectInput>
      </Field>
      <Toggle label={t("Block known-exploited (KEV)")} checked={exploited} onChange={setExploited} disabled={disabled} />
      <div>
        <Badge tone="info">{t("scoped to this application")}</Badge>
      </div>
    </CardShell>
  );
}

const SEMANTIC_HOOKS = [
  "command",
  "deserialization",
  "expression",
  "fileupload",
  "jndi",
  "readfile",
  "request",
  "sql",
  "ssrf",
  "writefile",
  "xxe"
] as const;

const DEFAULT_JEV_ENDPOINT = "https://api.typesafe.ai/v1/systemone";
const DEFAULT_JEV_MODEL = "jev-latest";
const DEFAULT_OPENAI_DECISIONS_ENDPOINT = "https://api.openai.com/v1/decisions";
const DEFAULT_OPENAI_DECISIONS_MODEL = "gpt-6-luna";

function validateCloudDecisionEndpoint(raw: string): "invalid_url" | "disallowed_host" | null {
  if (!raw) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return "invalid_url";
  }
  if (parsed.protocol !== "https:" || !parsed.hostname) {
    return "invalid_url";
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || raw.includes("?") || raw.includes("#")) {
    return "invalid_url";
  }
  const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain") ||
    host.endsWith(".home.arpa") ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)
  ) {
    return "disallowed_host";
  }
  return null;
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function hasInvalidUriPatterns(text: string): boolean {
  const entries = text
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  if (entries.length > 128) return true;
  const encoder = new TextEncoder();
  return entries.some((entry) => encoder.encode(entry).length > 256 || hasControlChar(entry));
}

function DecisionModelCard({
  t,
  value,
  environment,
  inherited,
  usingHostDefault,
  hasOverride,
  onSave,
  onReset,
  saving,
  resetting,
  errorMessage,
  disabled
}: {
  t: TFn;
  value: Json;
  environment: boolean;
  inherited: string[];
  usingHostDefault: boolean;
  hasOverride: boolean;
  onSave: (v: Json) => void;
  onReset: () => void;
  saving: boolean;
  resetting: boolean;
  errorMessage: string | null;
  disabled: boolean;
}) {
  const savedEnabled = Boolean(value.enabled ?? false);
  const savedProvider = (value.provider as string) ?? "jev";
  const savedEndpoint = (value.endpoint as string) ?? (savedProvider === "jev" ? DEFAULT_JEV_ENDPOINT : "");
  const savedModel = (value.model as string) ?? (savedProvider === "jev" ? DEFAULT_JEV_MODEL : "");
  const savedBlockThreshold = String(value.block_threshold ?? 0.85);
  const savedLogThreshold = String(value.log_threshold ?? 0.5);
  const savedTimeoutMs = String(value.timeout_ms ?? 1500);
  const savedFailMode = (value.fail_mode as string) ?? "open";
  const savedTriggerMode = (value.trigger_mode as string) ?? "suspicious_miss";
  const savedRequireSuspicious = (value.require_suspicious as boolean) ?? true;
  const savedHooks = Array.isArray(value.enabled_hooks) ? (value.enabled_hooks as string[]) : [...SEMANTIC_HOOKS];
  const savedUriAllow = Array.isArray(value.uri_allowlist) ? (value.uri_allowlist as string[]).join("\n") : "";
  const savedUriExclude = Array.isArray(value.uri_excludelist) ? (value.uri_excludelist as string[]).join("\n") : "";

  const [enabled, setEnabled] = useState(savedEnabled);
  const [provider, setProvider] = useState(savedProvider);
  const [endpoint, setEndpoint] = useState(savedEndpoint);
  const [model, setModel] = useState(savedModel);
  const [blockThreshold, setBlockThreshold] = useState(savedBlockThreshold);
  const [logThreshold, setLogThreshold] = useState(savedLogThreshold);
  const [timeoutMs, setTimeoutMs] = useState(savedTimeoutMs);
  const [failMode, setFailMode] = useState(savedFailMode);
  const [triggerMode, setTriggerMode] = useState(savedTriggerMode);
  const [requireSuspicious, setRequireSuspicious] = useState(savedRequireSuspicious);
  const [hooks, setHooks] = useState<string[]>(savedHooks);
  const [uriAllow, setUriAllow] = useState(savedUriAllow);
  const [uriExclude, setUriExclude] = useState(savedUriExclude);

  useEffect(() => {
    const nextProvider = (value.provider as string) ?? "jev";
    setEnabled(Boolean(value.enabled ?? false));
    setProvider(nextProvider);
    setEndpoint((value.endpoint as string) ?? (nextProvider === "jev" ? DEFAULT_JEV_ENDPOINT : ""));
    setModel((value.model as string) ?? (nextProvider === "jev" ? DEFAULT_JEV_MODEL : ""));
    setBlockThreshold(String(value.block_threshold ?? 0.85));
    setLogThreshold(String(value.log_threshold ?? 0.5));
    setTimeoutMs(String(value.timeout_ms ?? 1500));
    setFailMode((value.fail_mode as string) ?? "open");
    setTriggerMode((value.trigger_mode as string) ?? "suspicious_miss");
    setRequireSuspicious((value.require_suspicious as boolean) ?? true);
    setHooks(Array.isArray(value.enabled_hooks) ? (value.enabled_hooks as string[]) : [...SEMANTIC_HOOKS]);
    setUriAllow(Array.isArray(value.uri_allowlist) ? (value.uri_allowlist as string[]).join("\n") : "");
    setUriExclude(Array.isArray(value.uri_excludelist) ? (value.uri_excludelist as string[]).join("\n") : "");
  }, [value]);

  const blockNum = Number(blockThreshold);
  const logNum = Number(logThreshold);
  const timeoutNum = Number(timeoutMs);
  const trimmedEndpoint = endpoint.trim();
  const invalidThresholds =
    !Number.isFinite(blockNum) ||
    !Number.isFinite(logNum) ||
    blockNum <= 0 ||
    blockNum > 1 ||
    logNum < 0 ||
    logNum > blockNum;
  const invalidTimeout = !Number.isFinite(timeoutNum) || timeoutNum < 100 || timeoutNum > 15000;
  const missingEndpoint =
    enabled && trimmedEndpoint.length === 0 && provider !== "jev" && provider !== "openai_decisions";
  const endpointValidationError = validateCloudDecisionEndpoint(trimmedEndpoint);
  const invalidPatterns = hasInvalidUriPatterns(uriAllow) || hasInvalidUriPatterns(uriExclude);
  const invalidEndpoint = missingEndpoint || endpointValidationError !== null;
  const emptyHooksWarning = enabled && hooks.length === 0;

  const hooksKey = (list: string[]) => [...list].sort().join(",");
  const dirty =
    enabled !== savedEnabled ||
    provider !== savedProvider ||
    endpoint !== savedEndpoint ||
    model !== savedModel ||
    blockThreshold !== savedBlockThreshold ||
    logThreshold !== savedLogThreshold ||
    timeoutMs !== savedTimeoutMs ||
    failMode !== savedFailMode ||
    triggerMode !== savedTriggerMode ||
    requireSuspicious !== savedRequireSuspicious ||
    hooksKey(hooks) !== hooksKey(savedHooks) ||
    uriAllow !== savedUriAllow ||
    uriExclude !== savedUriExclude;

  const toggleHook = (hook: string) => {
    setHooks((prev) => (prev.includes(hook) ? prev.filter((h) => h !== hook) : [...prev, hook]));
  };

  const handleProviderChange = (nextProvider: string) => {
    setProvider(nextProvider);
    if (nextProvider === "jev") {
      if (!endpoint.trim() || endpoint.trim() === DEFAULT_OPENAI_DECISIONS_ENDPOINT) setEndpoint(DEFAULT_JEV_ENDPOINT);
      if (!model.trim() || model.trim() === DEFAULT_OPENAI_DECISIONS_MODEL) setModel(DEFAULT_JEV_MODEL);
    } else if (nextProvider === "openai_decisions") {
      if (!endpoint.trim() || endpoint.trim() === DEFAULT_JEV_ENDPOINT) setEndpoint(DEFAULT_OPENAI_DECISIONS_ENDPOINT);
      if (!model.trim() || model.trim() === DEFAULT_JEV_MODEL) setModel(DEFAULT_OPENAI_DECISIONS_MODEL);
    }
  };

  const handleSave = () => {
    const payload: Json = {
      enabled,
      provider,
      endpoint: trimmedEndpoint,
      model: model.trim(),
      block_threshold: blockNum,
      log_threshold: logNum,
      timeout_ms: Math.round(timeoutNum),
      fail_mode: failMode,
      trigger_mode: triggerMode,
      require_suspicious: requireSuspicious,
      enabled_hooks: hooks,
      uri_allowlist: uriAllow.split("\n").map((s) => s.trim()).filter(Boolean),
      uri_excludelist: uriExclude.split("\n").map((s) => s.trim()).filter(Boolean)
    };
    onSave(payload);
  };

  return (
    <div className="lg:col-span-2">
      <CardShell
        t={t}
        icon={<Sparkles className="h-3.5 w-3.5" />}
        eyebrow={t("Semantic")}
        title={t("Semantic Decision Model")}
        section="decision-model"
        disabled={disabled || invalidThresholds || invalidTimeout || invalidEndpoint || invalidPatterns}
        saving={saving}
        dirty={dirty}
        onSave={handleSave}
      >
        {errorMessage && (
          <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-[12px] text-rose-300">
            {errorMessage}
          </p>
        )}
        <p className="text-[12px] text-faint">
          {t("Optional daemon-brokered semantic model (e.g. TypeSafe AI Jev). The host daemon owns external network calls and credentials; the Java agent only queries the daemon's local evaluate-only loopback endpoint.")}
        </p>

        <div className="grid gap-4 sm:grid-cols-2">
          <Toggle label={t("Enable semantic decision model")} checked={enabled} onChange={setEnabled} disabled={disabled} />
          <Toggle label={t("Require suspicious pre-filter")} checked={requireSuspicious} onChange={setRequireSuspicious} disabled={disabled} />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("Provider")}>
            <SelectInput value={provider} disabled={disabled} onChange={(e) => handleProviderChange(e.target.value)}>
              <option value="jev">{t("Jev (TypeSafe AI System One)")}</option>
              <option value="openai_decisions">{t("OpenAI Decisions API (gpt-6-luna)")}</option>
              <option value="generic_http">{t("Generic HTTP Scorer")}</option>
              <option value="openai_compatible">{t("OpenAI Compatible")}</option>
            </SelectInput>
          </Field>
          <Field label={t("Model")}>
            <TextInput value={model} disabled={disabled} placeholder="jev-latest" onChange={(e) => setModel(e.target.value)} />
          </Field>
        </div>

        <Field
          label={t("Upstream endpoint")}
          hint={t("Public https:// URL required for cloud policies (configure local http:// scorers directly on the host daemon)")}
        >
          <TextInput value={endpoint} disabled={disabled} placeholder={DEFAULT_JEV_ENDPOINT} onChange={(e) => setEndpoint(e.target.value)} />
        </Field>
        {endpointValidationError === "invalid_url" && (
          <p className="text-[12px] text-rose-400">{t("Cloud endpoints must use a public https:// URL without embedded credentials, query parameters, or fragments.")}</p>
        )}
        {endpointValidationError === "disallowed_host" && (
          <p className="text-[12px] text-rose-400">{t("Cloud endpoints cannot target loopback, local, or private hosts.")}</p>
        )}

        <p className="rounded-md border border-hairline bg-obsidian px-3 py-2 text-[12px] text-muted">
          {t("Upstream API keys stay local to each host daemon (configure OHMYRASP_DECISION_MODEL_API_KEY, [decision_model] api_key, or POST /api/decision/config on the daemon). Cloud policies never distribute raw provider API keys.")}
        </p>

        <div className="grid gap-4 sm:grid-cols-4">
          <Field label={t("Block threshold")} hint={t("Block when p >= value (default 0.85)")}>
            <TextInput type="number" step="0.01" min={0.01} max={1} value={blockThreshold} disabled={disabled} onChange={(e) => setBlockThreshold(e.target.value)} />
          </Field>
          <Field label={t("Advisory log threshold")} hint={t("Log when p >= value (default 0.50)")}>
            <TextInput type="number" step="0.01" min={0} max={1} value={logThreshold} disabled={disabled} onChange={(e) => setLogThreshold(e.target.value)} />
          </Field>
          <Field label={t("Timeout (ms)")} hint={t("100–15000 ms (default 1500)")}>
            <TextInput type="number" step="50" min={100} max={15000} value={timeoutMs} disabled={disabled} onChange={(e) => setTimeoutMs(e.target.value)} />
          </Field>
          <Field label={t("Fail mode")}>
            <SelectInput value={failMode} disabled={disabled} onChange={(e) => setFailMode(e.target.value)}>
              <option value="open">{t("Fail open — allow on error")}</option>
              <option value="closed">{t("Fail closed — block on error")}</option>
            </SelectInput>
          </Field>
        </div>

        {invalidThresholds && (
          <p className="text-[12px] text-rose-400">{t("Thresholds must satisfy 0.00 <= log_threshold <= block_threshold <= 1.00 and block_threshold > 0.")}</p>
        )}
        {invalidTimeout && (
          <p className="text-[12px] text-rose-400">{t("Timeout must be between 100 and 15000 ms.")}</p>
        )}

        <Field label={t("Trigger mode")}>
          <SelectInput value={triggerMode} disabled={disabled} onChange={(e) => setTriggerMode(e.target.value)}>
            <option value="suspicious_miss">{t("Suspicious miss — ask model when static rules miss")}</option>
            <option value="adjudicate_findings">{t("Adjudicate findings — second opinion on static hits")}</option>
            <option value="both">{t("Both — suspicious misses and static finding adjudication")}</option>
          </SelectInput>
        </Field>

        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12px] font-medium text-muted">
              {t("Enabled hook entry points ({count}/{total})", { count: hooks.length, total: SEMANTIC_HOOKS.length })}
            </span>
            <div className="flex items-center gap-2">
              <Button type="button" variant="subtle" size="sm" disabled={disabled} onClick={() => setHooks([...SEMANTIC_HOOKS])}>
                {t("Select all")}
              </Button>
              <Button type="button" variant="subtle" size="sm" disabled={disabled} onClick={() => setHooks([])}>
                {t("Clear")}
              </Button>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {SEMANTIC_HOOKS.map((hook) => {
              const active = hooks.includes(hook);
              return (
                <button
                  key={hook}
                  type="button"
                  disabled={disabled}
                  onClick={() => toggleHook(hook)}
                  className={`rounded-md border px-2.5 py-1 text-[12px] font-mono transition-colors ${
                    active
                      ? "border-signal/60 bg-signal/15 text-ink"
                      : "border-hairline bg-obsidian text-faint hover:text-muted"
                  } disabled:opacity-40`}
                >
                  {hook}
                </button>
              );
            })}
          </div>
          {emptyHooksWarning && (
            <p className="text-[12px] text-amber-400">
              {t("No hooks selected — semantic probing stays inactive until at least one hook entry point is enabled.")}
            </p>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("URI allowlist")} hint={t("Optional include prefixes/globs · empty means all non-excluded URIs")}>
            <textarea
              value={uriAllow}
              disabled={disabled}
              onChange={(e) => setUriAllow(e.target.value)}
              rows={3}
              placeholder="/api/*&#10;/admin/*"
              className="readout w-full rounded-md border border-hairline bg-obsidian px-3 py-2 text-[12px] text-ink placeholder:text-faint focus:border-signal/50 focus:outline-hidden focus:ring-2 focus:ring-signal/30"
            />
          </Field>
          <Field label={t("URI exclude list")} hint={t("Prefixes/globs that always bypass semantic probing")}>
            <textarea
              value={uriExclude}
              disabled={disabled}
              onChange={(e) => setUriExclude(e.target.value)}
              rows={3}
              placeholder="/healthz&#10;/static/*"
              className="readout w-full rounded-md border border-hairline bg-obsidian px-3 py-2 text-[12px] text-ink placeholder:text-faint focus:border-signal/50 focus:outline-hidden focus:ring-2 focus:ring-signal/30"
            />
          </Field>
        </div>

        {invalidPatterns && (
          <p className="text-[12px] text-rose-400">{t("URI patterns support up to 128 entries, each at most 256 bytes without control characters.")}</p>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={enabled && hooks.length > 0 ? "signal" : "neutral"}>
              {enabled ? t("Semantic probing enabled") : t("Disabled by default")}
            </Badge>
            <Badge tone="info">{t("Host-daemon credentials")}</Badge>
            {inherited.includes("application") && <Badge tone="neutral">{t("Inherited from application")}</Badge>}
            {usingHostDefault && <Badge tone="neutral">{t("Using host daemon defaults")}</Badge>}
          </div>
          {hasOverride && (
            <Button type="button" variant="subtle" size="sm" disabled={disabled || saving || resetting} onClick={onReset}>
              {resetting
                ? t("Resetting…")
                : environment
                  ? t("Inherit from application")
                  : t("Use host configuration")}
            </Button>
          )}
        </div>
      </CardShell>
    </div>
  );
}
