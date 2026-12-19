import {
  createApplication,
  createEnvironment,
  createPolicy,
  createPolicyAssignment,
  deleteAlertRule,
  deleteApplication,
  deleteEvents,
  deleteUser,
  heartbeatAgent,
  ingestAttackEvent,
  ingestBaselineFinding,
  ingestDependency,
  ingestHookEvent,
  previewPolicyAssignment,
  purgeEvents,
  registerAgent,
  updatePolicy,
} from "../src/api/gen/sdk.gen";
import type { Client } from "./api";
import { keepOwned, type Owned, type OwnedKind, owned } from "./owned";
import { randomBytes } from "node:crypto";

/** What the global setup creates and the tests read: one application with an instance, events, inventory and a policy. */
export type Seed = {
  tag: string;
  application: { id: string; name: string };
  environment: { id: string; name: string };
  agent: { id: string; hostname: string };
  policy: { id: string; name: string };
  attack: { message: string };
  dependency: { name: string; vulnerability: string; fixedVersion: string };
  finding: { title: string };
};

export async function seed(client: Client): Promise<Seed> {
  // Random per run, so names the tests look for cannot collide with anything a person or an earlier run created.
  const tag = `e2e-${randomBytes(4).toString("hex")}`;
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({ ...options, body: { name: `${tag} shop`, description: "Created by the live suite" } });
  const application = created.application;
  const { data: environment } = await createEnvironment({ ...options, path: { appID: application.id }, body: { name: "staging", kind: "staging" } });
  const agentHeaders = { "X-OhMyRasp-App-ID": application.id, "X-OhMyRasp-App-Secret": created.secret };
  const hostname = `${tag}-host-1`;
  const { data: agent } = await registerAgent({
    ...options,
    headers: agentHeaders,
    body: { environment_id: environment.id, hostname, runtime: "java", version: "1.0.0" },
  });
  await heartbeatAgent({ ...options, headers: agentHeaders, path: { agentID: agent.id }, body: { status: "online" } });

  const { data: policy } = await createPolicy({
    ...options,
    body: {
      name: `${tag} policy`,
      description: "Created by the live suite",
      application_id: application.id,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "sql_userinput", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  const scope = { kind: "application" as const, application_id: application.id };
  const draft = { scope, action: "assign" as const, policy_id: policy.id, version: 1, canary_percent: 100 };
  const { data: preview } = await previewPolicyAssignment({ ...options, body: draft });
  await createPolicyAssignment({ ...options, body: { ...draft, expected_revision: preview.revision } });

  const event = { application_id: application.id, environment_id: environment.id, agent_id: agent.id, policy_id: policy.id, policy_version: 1 };
  const attack = { message: `${tag} SQL tautology blocked` };
  await ingestAttackEvent({
    ...options,
    headers: agentHeaders,
    body: {
      ...event,
      hook: "sql",
      algorithm: "sql_userinput",
      severity: "critical",
      message: attack.message,
      attributes: { path: "/checkout", latency_us: 900 },
    },
  });
  await ingestHookEvent({
    ...options,
    headers: agentHeaders,
    body: { ...event, hook: "servlet", algorithm: "request_trace", severity: "low", message: `${tag} hook sample`, attributes: { latency_us: 1200 } },
  });

  const dependency = { name: `${tag}-commons-text`, vulnerability: "CVE-2022-42889", fixedVersion: "1.10.0" };
  await ingestDependency({
    ...options,
    headers: agentHeaders,
    body: {
      application_id: application.id,
      agent_id: agent.id,
      name: dependency.name,
      version: "1.9",
      ecosystem: "maven",
      package_path: `org/apache/commons/${dependency.name}/1.9/${dependency.name}-1.9.jar`,
      licenses: ["Apache-2.0"],
      vulnerabilities: [{ id: dependency.vulnerability, severity: "critical", cvss: 9.8, known_exploited: true, fixed_version: dependency.fixedVersion }],
    },
  });
  const finding = { title: `${tag} security manager disabled` };
  await ingestBaselineFinding({
    ...options,
    headers: agentHeaders,
    body: {
      application_id: application.id,
      environment_id: environment.id,
      agent_id: agent.id,
      check_id: "jvm.security_manager",
      title: finding.title,
      category: "runtime",
      severity: "medium",
      status: "failed",
      remediation: "Enable explicit policy controls before production rollout.",
    },
  });

  return {
    tag,
    application: { id: application.id, name: application.name },
    environment: { id: environment.id, name: environment.name },
    agent: { id: agent.id, hostname },
    policy: { id: policy.id, name: policy.name },
    attack,
    dependency,
    finding,
  };
}

/**
 * Removes exactly what the run's ledger lists, dependents first: alert rules; events (to the recycle bin, then purged);
 * applications, whose environments, instances and assignments go with them, along with anything someone else attached
 * to the run's application meanwhile, which is the run's by being there; policies, archived because the API keeps
 * them; users. Inventory the seeded instance reported has no removal by id and stays with its deleted application
 * until a maintenance cleanup, which the suite never runs on a shared stack. Only an answer confirms a removal:
 * success, or 404 for something already gone. Whatever is not confirmed, a refusal or a lost connection, stays in the
 * ledger for the next run against this stack, and the error names it.
 */
export async function removeOwned(client: Client) {
  const objects = owned();
  const remaining: Owned[] = [];
  const problems: string[] = [];
  const of = (kind: OwnedKind) => [...new Set(objects.filter((object) => object.kind === kind).map((object) => object.id))];
  const confirmed = async (what: string, call: () => Promise<{ response?: Response }>) => {
    try {
      const { response } = await call();
      if (response && (response.ok || response.status === 404)) return true;
      problems.push(`${what}: ${response ? `HTTP ${response.status}` : "no answer"}`);
    } catch (error) {
      problems.push(`${what}: ${error instanceof Error ? error.message : String(error)}`);
    }
    return false;
  };
  const each = async (kind: OwnedKind, call: (id: string) => Promise<{ response?: Response }>) => {
    for (const id of of(kind)) if (!(await confirmed(`${kind} ${id}`, () => call(id)))) remaining.push({ kind, id });
  };

  await each("alert_rule", (id) => deleteAlertRule({ client, throwOnError: false, path: { alertRuleID: id } }));
  const events = of("event");
  if (events.length > 0) {
    const what = `events ${events.join(", ")}`;
    const purged =
      (await confirmed(what, () => deleteEvents({ client, throwOnError: false, body: { ids: events } }))) &&
      (await confirmed(what, () => purgeEvents({ client, throwOnError: false, body: { ids: events } })));
    if (!purged) remaining.push(...events.map((id) => ({ kind: "event" as const, id })));
  }
  await each("application", (id) => deleteApplication({ client, throwOnError: false, path: { appID: id } }));
  await each("policy", (id) => updatePolicy({ client, throwOnError: false, path: { policyID: id }, body: { archived: true } }));
  await each("user", (id) => deleteUser({ client, throwOnError: false, path: { userID: id } }));
  keepOwned(remaining);
  if (problems.length > 0) throw new Error(`Could not confirm the removal of: ${problems.join("; ")}`);
}
