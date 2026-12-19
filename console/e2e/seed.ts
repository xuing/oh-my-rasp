import {
  createApplication,
  createEnvironment,
  createPolicy,
  createPolicyAssignment,
  deleteAlertRule,
  deleteApplication,
  deleteUser,
  heartbeatAgent,
  ingestAttackEvent,
  ingestBaselineFinding,
  ingestDependency,
  ingestHookEvent,
  previewPolicyAssignment,
  registerAgent,
  updatePolicy,
} from "../src/api/gen/sdk.gen";
import type { Client } from "./api";
import { type OwnedKind, owned } from "./owned";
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
 * Removes exactly what the run's ledger lists, dependents first: alert rules, then applications (their environments,
 * instances, events and assignments go with them), then policies (archived, since nothing assigns them any more), then
 * users. Something already gone is fine; every other refusal is reported after all removals were tried.
 */
export async function removeOwned(client: Client) {
  const objects = owned();
  const ids = (kind: OwnedKind) => [...new Set(objects.filter((object) => object.kind === kind).map((object) => object.id))];
  const refused: string[] = [];
  const remove = async (what: string, call: () => Promise<{ response?: Response }>) => {
    const { response } = await call();
    if (response && !response.ok && response.status !== 404) refused.push(`${what}: HTTP ${response.status}`);
  };
  for (const id of ids("alert_rule")) await remove(`alert rule ${id}`, () => deleteAlertRule({ client, throwOnError: false, path: { alertRuleID: id } }));
  for (const id of ids("application")) await remove(`application ${id}`, () => deleteApplication({ client, throwOnError: false, path: { appID: id } }));
  for (const id of ids("policy"))
    await remove(`policy ${id}`, () => updatePolicy({ client, throwOnError: false, path: { policyID: id }, body: { archived: true } }));
  for (const id of ids("user")) await remove(`user ${id}`, () => deleteUser({ client, throwOnError: false, path: { userID: id } }));
  if (refused.length > 0) throw new Error(`Teardown could not remove: ${refused.join("; ")}`);
}
