import { useEffect, useMemo, useState } from "react";
import { CircleDot, FlaskConical, GitBranch, Plus, RotateCcw, Send, ShieldCheck } from "lucide-react";
import { api, type PolicySet, type Rule, type RuleInput, type SecurityEvent } from "../lib/api";
import { useApplications, useEvents, useInvalidator, useMutation, usePolicies } from "../lib/queries";
import { useAppScope } from "../lib/app-context";
import { focusStoredSection } from "../lib/focus";
import { PageHeader, RequireApplication, Grid } from "../components/page";
import { Badge, Button, EmptyState, Field, Mono, Panel, QueryState, SelectInput, Table, Td, TextInput, Th, SeverityTag } from "../components/ui";
import { isPrivileged, useSession } from "../lib/session";
import { shortDateTime, titleCase } from "../lib/format";
import { cn } from "../lib/cn";
import { useT } from "../i18n";

export function PoliciesPage() {
  const t = useT();
  useEffect(focusStoredSection, []);
  return (
    <>
      <PageHeader
        eyebrow={t("Enforcement")}
        title={t("Policies")}
        description={t("The detection ruleset assigned to this application, its version lifecycle, and the shared policy pool.")}
      />
      <RequireApplication>{(appId) => <PoliciesBody appId={appId} />}</RequireApplication>
    </>
  );
}

function actionTone(action: string) {
  const a = action.toLowerCase();
  if (a === "block") return "danger" as const;
  if (a === "ignore") return "neutral" as const;
  return "info" as const;
}

function PoliciesBody({ appId }: { appId: string }) {
  const t = useT();
  const policies = usePolicies();
  const apps = useApplications();
  const attacks = useEvents("attack", { limit: 25 });
  const scope = useAppScope();
  const invalidate = useInvalidator();
  const privileged = isPrivileged();
  const {user} = useSession();
  const restricted = user?.allowed_application_ids !== undefined && !user.roles.includes("admin");
  const app = apps.data?.find((a) => a.id === appId);
  const assignedId = app?.policy_id;
  const assigned = policies.data?.find((p) => p.id === assignedId) ?? null;
  const activeVersion = assigned?.versions.find((v) => v.version === app?.policy_version) ?? assigned?.active ?? null;
  const [selectedPolicyId, setSelectedPolicyId] = useState("");

  const selectedPolicy = policies.data?.find((p) => p.id === selectedPolicyId) ?? assigned ?? policies.data?.[0] ?? null;
  // The editor resets on a policy change. Don't mount a temporary draft while
  // resolving the initial assignment, or unmount it during a background refresh.
  const initialError = (!apps.data && apps.error) || (!policies.data && policies.error);

  const rollback = useMutation({
    mutationFn: (id: string) => api.rollbackPolicy(id),
    onSuccess: () => invalidate("policies", "applications")
  });

  return (
    <div className="space-y-4" data-section="policy-workflows" tabIndex={-1}>
      <Grid className="lg:grid-cols-[1.5fr_1fr]">
        <Panel
          eyebrow={t("Assigned to this application")}
          title={assigned ? assigned.name : t("No policy assigned")}
          actions={
            assigned && (
              <div className="flex items-center gap-2">
                <Badge tone="signal">
                  <CircleDot className="h-3 w-3" /> v{activeVersion?.version ?? "?"} · {activeVersion?.status ?? "—"}
                </Badge>
                {privileged && (!restricted || assigned.application_id === appId) && (
                  <Button variant="ghost" size="sm" onClick={() => rollback.mutate(assigned.id)} disabled={rollback.isPending}>
                    <RotateCcw className="h-3.5 w-3.5" /> {t("Rollback")}
                  </Button>
                )}
              </div>
            )
          }
        >
          <QueryState isLoading={policies.isLoading} isError={policies.isError} error={policies.error}>
            {!assigned ? (
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" />}
                title={t("This application has no assigned policy")}
                hint={t("Assign a policy below, or create one. Until then, agents fall back to their built-in defaults.")}
              />
            ) : (activeVersion?.rules ?? []).length === 0 ? (
              <EmptyState title={t("Active version has no rules")} />
            ) : (
              <RulesTable rules={activeVersion!.rules} />
            )}
          </QueryState>
        </Panel>

        <VersionHistory policy={assigned} activeVersion={activeVersion?.version} isLoading={policies.isLoading} isError={policies.isError} error={policies.error} />
      </Grid>

      {privileged && (
        <Grid className="xl:grid-cols-[0.85fr_1.15fr]">
          <CreatePolicyPanel appId={appId} restricted={restricted} />
          <Panel title={t("Rule authoring")} eyebrow={t("Validate · test · rollout")} data-section="algorithm" tabIndex={-1}>
            <QueryState isLoading={apps.isPending || policies.isPending} isError={!!initialError} error={initialError}>
              <PolicyEditor
                key={selectedPolicy?.id}
                restricted={restricted}
                policies={policies.data ?? []}
                selectedPolicy={selectedPolicy}
                onSelect={setSelectedPolicyId}
                appId={appId}
                environmentId={scope.environmentId}
                sampleEvent={attacks.data?.[0]}
              />
            </QueryState>
          </Panel>
        </Grid>
      )}
      {!privileged && <p className="text-[12px] text-faint">{t("You have read-only access. Administrators and security engineers can manage policies.")}</p>}

      <Panel eyebrow={t("Shared pool")} title={t("All policies")}>
        <QueryState
          isLoading={policies.isLoading}
          isError={policies.isError}
          error={policies.error}
          isEmpty={(policies.data ?? []).length === 0}
          emptyTitle={t("No policies defined")}
        >
          <PolicyPool policies={policies.data ?? []} applications={apps.data ?? []} assignedId={assignedId} appName={app?.name ?? ""} envSelected={!!scope.environmentId} />
        </QueryState>
      </Panel>
    </div>
  );
}

function VersionHistory({
  policy,
  activeVersion,
  isLoading,
  isError,
  error
}: {
  policy: PolicySet | null;
  activeVersion?: number;
  isLoading: boolean;
  isError: boolean;
  error: unknown;
}) {
  const t = useT();
  return (
    <Panel eyebrow={t("Lifecycle")} title={t("Version history")}>
      <QueryState isLoading={isLoading} isError={isError} error={error}>
        {!policy ? (
          <p className="py-6 text-center text-[12px] text-faint">{t("No versions")}</p>
        ) : (
          <ol className="space-y-2">
            {[...policy.versions]
              .sort((a, b) => b.version - a.version)
              .map((v) => {
                const current = v.version === activeVersion;
                return (
                  <li
                    key={v.version}
                    className={cn(
                      "flex items-center justify-between rounded-md border px-3 py-2",
                      current ? "border-signal/40 bg-signal/5" : "border-hairline bg-obsidian/50"
                    )}
                  >
                    <div className="flex items-center gap-2.5">
                      <GitBranch className={cn("h-4 w-4", current ? "text-signal" : "text-faint")} />
                      <div>
                        <div className="readout text-[13px] text-ink">v{v.version}</div>
                        <div className="eyebrow text-[10px]">
                          {v.rules.length} {t("rules")}
                        </div>
                      </div>
                    </div>
                    <div className="text-right">
                      <Badge tone={v.status === "active" ? "signal" : v.status === "canary" ? "warn" : "neutral"}>{v.status}</Badge>
                      {typeof v.canary_percent === "number" && v.canary_percent < 100 && (
                        <div className="readout mt-1 text-[10px] text-faint">
                          {v.canary_percent}% {t("canary")}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
          </ol>
        )}
      </QueryState>
    </Panel>
  );
}

function CreatePolicyPanel({ appId, restricted }: {appId: string; restricted: boolean}) {
  const [shared,setShared] = useState(true);
  const t = useT();
  const invalidate = useInvalidator();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const create = useMutation({
    mutationFn: () => api.createPolicy({ application_id: restricted || !shared ? appId : undefined, name: name.trim(), description: description.trim() || undefined }),
    onSuccess: () => {
      setName("");
      setDescription("");
      invalidate("policies");
    }
  });
  return (
    <Panel title={t("Create policy")} eyebrow={t("Authoring")}>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim()) create.mutate();
        }}
      >
        {!restricted && <Field label={t("Policy ownership")}>
          <SelectInput value={shared ? "shared" : "app"} onChange={e => setShared(e.target.value === "shared")}>
            <option value="shared">{t("Organization-wide")}</option><option value="app">{t("Current application")}</option>
          </SelectInput>
        </Field>}
        <Field label={t("Name")}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} required />
        </Field>
        <Field label={t("Description")}>
          <TextInput value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Button type="submit" variant="primary" disabled={create.isPending || !name.trim()}>
          <Plus className="h-3.5 w-3.5" /> {t("Create")}
        </Button>
      </form>
    </Panel>
  );
}

function PolicyEditor({
  restricted,
  policies,
  selectedPolicy,
  onSelect,
  appId,
  environmentId,
  sampleEvent
}: {
  restricted: boolean;
  policies: PolicySet[];
  selectedPolicy: PolicySet | null;
  onSelect: (id: string) => void;
  appId: string;
  environmentId: string | null;
  sampleEvent?: SecurityEvent;
}) {
  const t = useT();
  const invalidate = useInvalidator();
  const [message, setMessage] = useState("");
  const [rule, setRule] = useState<RuleInput>({
    name: "Custom SQLi rule",
    hook: "sql",
    algorithm: "sql_userinput",
    action: "block",
    severity: "high",
    expression: 'algorithm == "sql_userinput"',
    tags: ["custom"]
  });
  const latestVersion = useMemo(() => Math.max(0, ...((selectedPolicy?.versions ?? []).map((v) => v.version))), [selectedPolicy]);
  const [version, setVersion] = useState("1");
  const [canary, setCanary] = useState("100");

  useEffect(() => setVersion(String(latestVersion || 1)), [latestVersion]);

  const custom = rule.type === "declarative";
  const [editingId, setEditingId] = useState("");
  const [sample, setSample] = useState(JSON.stringify({
    payload: "report-preview", stack: ["com.example.Report"], "request.uri": "/reports", "request.correlated": true
  }, null, 2));
  const versionRules = selectedPolicy?.versions.find(v => v.version === latestVersion)?.rules ?? [];
  function asInput(existing: Rule): RuleInput {
    return { ...existing, action: existing.action as RuleInput["action"] };
  }
  const validate = useMutation({
    mutationFn: () => api.validateRules([rule]),
    onSuccess: (result) => setMessage(result.valid ? t("Rule validation passed.") : t("Rule validation failed: {errors}", { errors: result.errors.join("; ") }))
  });
  const test = useMutation({
    mutationFn: async () => {
      if (!custom && sampleEvent) return api.testRule(rule, eventInput(sampleEvent, appId));
      const attributes = JSON.parse(sample);
      if (!attributes || typeof attributes !== "object" || Array.isArray(attributes)) throw new Error(t("Enter sample attributes as a JSON object."));
      return api.testRule(rule, { application_id: appId, environment_id: environmentId ?? "", agent_id: "sample-agent",
        severity: rule.severity ?? "info", message: "", hook: rule.hook, attributes });
    },
    onSuccess: (result) => setMessage(result.unobserved ? t("Rule test needs more evidence: {reason}", {reason: result.unobserved}) : t("Rule test: {matched} · {action}", { matched: result.matched ? t("matched") : t("not matched"), action: result.action || "—" }))
  });
  const addVersion = useMutation({
    mutationFn: async () => {
      const next = versionRules.map(asInput);
      if (!editingId && rule.id && next.some(r => r.id === rule.id)) throw new Error(t("This rule ID already exists."));
      const index = editingId ? next.findIndex(r => r.id === editingId) : -1;
      if (editingId && index < 0) throw new Error(t("The selected rule has changed. Reload the policy."));
      if (index === -1) next.push(rule);
      else next[index] = rule;
      return api.addPolicyVersion(selectedPolicy!.id, next);
    },
    onSuccess: () => {
      setMessage(t("Policy version created."));
      invalidate("policies");
    }
  });
  const rollout = useMutation({
    mutationFn: () =>
      api.rolloutPolicy(selectedPolicy!.id, {
        version: Number(version) || latestVersion || 1,
        canary_percent: Math.max(0, Math.min(100, Number(canary) || 0)),
        application_id: appId,
        environment_id: environmentId ?? undefined
      }),
    onSuccess: () => {
      setMessage(t("Policy rolled out."));
      invalidate("policies", "applications");
    }
  });
  const restoreDefaults = useMutation({
    mutationFn: () => api.restoreDefaultPolicy(selectedPolicy!.id),
    onSuccess: () => {
      setMessage(t("Default rules restored."));
      invalidate("policies");
    }
  });

  const disabled = !selectedPolicy || (restricted && selectedPolicy.application_id !== appId);
  return (
      <div className="space-y-4">
        <Field label={t("Policy")}>
          <SelectInput value={selectedPolicy?.id ?? ""} onChange={(e) => onSelect(e.target.value)} disabled={policies.length === 0}>
            {policies.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </SelectInput>
        </Field>

        <Field label={t("Rule type")}>
          <SelectInput value={custom ? "declarative" : "builtin"} onChange={e => {
            const declarative = e.target.value === "declarative";
            setEditingId("");
            setRule({ name: "", hook: declarative ? "request" : "sql", type: declarative ? "declarative" : "builtin",
              action: "log", severity: "medium", expression: declarative ? 'arg contains "report-preview"' : 'algorithm == "sql_userinput"' });
          }}>
            <option value="builtin">{t("Built-in")}</option><option value="declarative">{t("Declarative")}</option>
          </SelectInput>
        </Field>
        {custom && <Field label={t("Edit declarative rule")}>
          <SelectInput value={editingId} onChange={e => {
            setEditingId(e.target.value);
            const existing = versionRules.find(r => r.id === e.target.value);
            setRule(existing ? asInput(existing) : { type: "declarative", name: "", hook: "request", action: "log", expression: "" });
          }}>
            <option value="">{t("New rule")}</option>
            {versionRules.filter(r => r.type === "declarative").map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
          </SelectInput>
        </Field>}
        <div className="grid gap-3 md:grid-cols-2">
          <Field label={t("Rule")}>
            <TextInput value={rule.name} onChange={(e) => setRule({ ...rule, name: e.target.value })} />
          </Field>
          <Field label={t("Hook")}>
            <TextInput value={rule.hook} onChange={(e) => setRule({ ...rule, hook: e.target.value })} />
          </Field>
          {custom ? <Field label={t("Rule ID (optional)")}>
            <TextInput value={rule.id ?? ""} disabled={Boolean(editingId)} onChange={e => setRule({ ...rule, id: e.target.value || undefined })}/>
          </Field> : <Field label={t("Algorithm")}>
            <TextInput value={rule.algorithm ?? ""} onChange={(e) => setRule({ ...rule, algorithm: e.target.value })} />
          </Field>}
          <Field label={t("Action")}>
            <SelectInput value={rule.action ?? "block"} onChange={(e) => setRule({ ...rule, action: e.target.value as RuleInput["action"] })}>
              <option value="block">{t("Block")}</option>
              <option value="log">{t("Log")}</option>
              {!custom && <option value="ignore">{t("Ignore")}</option>}
            </SelectInput>
          </Field>
          <Field label={t("Severity")}>
            <SelectInput value={rule.severity ?? "high"} onChange={(e) => setRule({ ...rule, severity: e.target.value })}>
              <option value="critical">{t("Critical")}</option>
              <option value="high">{t("High")}</option>
              <option value="medium">{t("Medium")}</option>
              <option value="low">{t("Low")}</option>
            </SelectInput>
          </Field>
          <Field label={t("Tags")}>
            <TextInput value={(rule.tags ?? []).join(", ")} onChange={(e) => setRule({ ...rule, tags: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })} />
          </Field>
        </div>

        <Field label={t("Expression")}>
          <textarea
            value={rule.expression}
            onChange={(e) => setRule({ ...rule, expression: e.target.value })}
            rows={3}
            className="readout w-full rounded-md border border-hairline bg-obsidian px-3 py-2 text-[12px] text-ink placeholder:text-faint focus:border-signal/50 focus:outline-hidden focus:ring-2 focus:ring-signal/30"
          />
        </Field>

        {custom && <>
          <div className="flex flex-wrap gap-2">{[
            'arg.contains == "report-preview"', 'arg.matches == "^report"', 'stack.prefix == "com.example."',
            'request.uri == "/reports"', 'request.header.x-tenant == "sample"', 'request.param.label == "sample"',
            'request.correlated == "true"'
          ].map(clause => <Button key={clause} size="sm" onClick={() => setRule({ ...rule,
            expression: [rule.expression.trim(), clause].filter(Boolean).join(" && ") })}>{clause.split(" ")[0]}</Button>)}</div>
          {rule.action === "block" && <p className="text-warn">{t("Matching operations will be blocked after rollout. Test the rule before deploying it.")}</p>}
          <Field label={t("Simulation attributes (JSON)")}>
            <textarea className="readout w-full rounded-md bg-obsidian p-3" rows={5} value={sample} onChange={e => setSample(e.target.value)} />
          </Field>
          <fieldset className="space-y-2">
            <legend className="eyebrow">{t("Structured conditions")}</legend>
            {(rule.when ?? []).map((predicate, i) => <div key={i} className="grid gap-2 md:grid-cols-4">
              {(["field", "op", "value"] as const).map(key => <TextInput key={key}
                aria-label={t("Condition {index} {key}", { index: i + 1, key })}
                value={predicate[key]} onChange={e => setRule({ ...rule,
                  when: rule.when?.map((p, index) => i === index ? { ...p, [key]: e.target.value } : p) })} />)}
              <Button size="sm" onClick={() => setRule({ ...rule, when: rule.when?.filter((_, index) => index !== i) })}>{t("Remove condition")}</Button>
            </div>)}
            <Button size="sm" onClick={() => setRule({ ...rule, when: [...(rule.when ?? []), {field:"arg", op:"contains", value:""}] })}>{t("Add condition")}</Button>
          </fieldset>
          <Field label={t("URI source")}>
            <SelectInput aria-label={t("URI source")} value={rule.uriSource ?? "wrapper"} onChange={e => setRule({ ...rule, uriSource: e.target.value === "container" ? "container" : undefined })}>
              <option value="wrapper">{t("Application wrapper")}</option>
              <option value="container">{t("Container dispatch")}</option>
            </SelectInput>
          </Field>
          {rule.uriSource === "container" && <p className="text-sm text-muted-foreground">{t("Cloud rollout requires verified container URI support in each target JVM.")}</p>}
          <label className="flex gap-2"><input type="checkbox" checked={rule.outside_request ?? false}
            onChange={e => setRule({ ...rule, outside_request: e.target.checked })} />{t("Apply outside a request")}</label>
        </>}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" onClick={() => validate.mutate()} disabled={validate.isPending}>
            <FlaskConical className="h-3.5 w-3.5" /> {t("Validate")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => test.mutate()} disabled={test.isPending || (!custom && !sampleEvent)}>
            <FlaskConical className="h-3.5 w-3.5" /> {custom ? t("Test rule") : sampleEvent ? t("Test") : t("No sample event")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => addVersion.mutate()} disabled={disabled || addVersion.isPending}>
            <GitBranch className="h-3.5 w-3.5" /> {t("Add version")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => restoreDefaults.mutate()} disabled={disabled || restoreDefaults.isPending}>
            <RotateCcw className="h-3.5 w-3.5" /> {t("Restore defaults")}
          </Button>
        </div>

        <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto]">
          <Field label={t("Version")}>
            <SelectInput value={version} disabled={disabled} onChange={(e) => setVersion(e.target.value)}>
              {(selectedPolicy?.versions ?? [{ version: latestVersion || 1 }]).map((v) => (
                <option key={v.version} value={v.version}>
                  v{v.version}
                </option>
              ))}
            </SelectInput>
          </Field>
          <Field label={t("Canary percent")}>
            <TextInput type="number" min={0} max={100} value={canary} disabled={disabled} onChange={(e) => setCanary(e.target.value)} />
          </Field>
          <div className="flex items-end">
            <Button variant="primary" onClick={() => rollout.mutate()} disabled={disabled || rollout.isPending}>
              <Send className="h-3.5 w-3.5" /> {t("Rollout")}
            </Button>
          </div>
        </div>
        {environmentId && <p className="text-[12px] text-medium">{t("Rollout is scoped to the selected environment.")}</p>}
        {test.error && <p role="alert">{test.error.message}</p>}
        {message && <p className="text-[12px] text-signal">{message}</p>}
      </div>
  );
}

function RulesTable({ rules }: { rules: Rule[] }) {
  const t = useT();
  return (
    <Table>
      <thead>
        <tr>
          <Th>{t("Rule")}</Th>
          <Th>{t("Hook · Algorithm")}</Th>
          <Th>{t("Action")}</Th>
          <Th>{t("Severity")}</Th>
          <Th>{t("Expression")}</Th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <Td>
              <div className="text-[13px] text-ink">{r.name}</div>
              {r.tags && r.tags.length > 0 && <Mono className="text-[11px] text-faint">{r.tags.join(" · ")}</Mono>}
            </Td>
            <Td>
              <div className="text-[13px] text-muted">{titleCase(r.hook)}</div>
              <Mono className="text-[11px] text-faint">{r.algorithm}</Mono>
            </Td>
            <Td>
              <Badge tone={actionTone(r.action)}>{r.action}</Badge>
            </Td>
            <Td>
              <SeverityTag value={r.severity} />
            </Td>
            <Td className="max-w-[260px]">
              <Mono className="line-clamp-1 text-[11px]" title={r.expression}>
                {r.expression || "—"}
              </Mono>
            </Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function PolicyPool({
  policies,
  applications,
  assignedId,
  appName,
  envSelected
}: {
  policies: PolicySet[];
  applications: { id: string; name: string; policy_id?: string }[];
  assignedId?: string;
  appName: string;
  envSelected: boolean;
}) {
  const t = useT();
  const usage = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const app of applications) {
      if (!app.policy_id) continue;
      map.set(app.policy_id, [...(map.get(app.policy_id) ?? []), app.name]);
    }
    return map;
  }, [applications]);
  return (
    <div className="space-y-2">
      {envSelected && (
        <p className="rounded-md border border-medium/30 bg-medium/5 px-3 py-2 text-[12px] text-medium">
          {t("An environment sub-scope is selected. Policy assignment shown is at the application level; environment overrides take precedence on the agent.")}
        </p>
      )}
      <Table>
        <thead>
          <tr>
            <Th>{t("Policy")}</Th>
            <Th>{t("Active version")}</Th>
            <Th>{t("Rules")}</Th>
            <Th>{t("Created")}</Th>
            <Th>{t("Assignment")}</Th>
          </tr>
        </thead>
        <tbody>
          {policies.map((p) => {
            const active = p.active ?? p.versions.find((v) => v.status === "active");
            const assignedApps = usage.get(p.id) ?? [];
            const shared = assignedApps.length > 1;
            return (
              <tr key={p.id}>
                <Td>
                  <div className="text-[13px] text-ink">{p.name}</div>
                  <Mono className="text-[11px] text-faint">{p.id}</Mono>
                </Td>
                <Td>{active ? <Badge tone="signal">v{active.version}</Badge> : <span className="text-faint">{t("draft")}</span>}</Td>
                <Td>
                  <span className="readout">{active?.rules.length ?? 0}</span>
                </Td>
                <Td>{shortDateTime(p.created_at)}</Td>
                <Td>
                  <div className="flex flex-wrap gap-1">
                    {p.id === assignedId && <Badge tone="signal">{appName || t("this app")}</Badge>}
                    {shared && <Badge tone="warn">{t("shared")}</Badge>}
                    {assignedApps.length === 0 && <span className="text-faint">—</span>}
                  </div>
                </Td>
              </tr>
            );
          })}
        </tbody>
      </Table>
    </div>
  );
}

function eventInput(event: SecurityEvent, appId: string) {
  return {
    application_id: event.application_id || appId,
    environment_id: event.environment_id,
    agent_id: event.agent_id || "sample-agent",
    policy_id: event.policy_id,
    policy_version: event.policy_version,
    hook: event.hook,
    algorithm: event.algorithm,
    severity: event.severity || "high",
    message: event.message || "sample event",
    occurred_at: event.occurred_at,
    attributes: event.attributes
  };
}
