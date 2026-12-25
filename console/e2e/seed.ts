import {
  createApplication,
  createEnvironment,
  createPolicy,
  createPolicyAssignment,
  deleteAlertRule,
  deleteApplication,
  deleteEvents,
  deleteUser,
  getEvent,
  getPolicy,
  previewPolicyAssignment,
  purgeEvents,
  updatePolicy,
} from "../src/api/gen/sdk.gen";
import { agentClient } from "./agent";
import type { Client } from "./api";
import { keepOwned, type Owned, type OwnedKind, owned } from "./owned";
import { randomBytes } from "node:crypto";

/** An application with one instance, and what that instance needs to report as an agent does. */
export type Reporter = {
  application: { id: string; name: string };
  environment: { id: string; name: string };
  agent: { id: string; hostname: string };
  secret: string;
};

/**
 * What the global setup creates and the tests read: a reporter with events, inventory and a policy. No test reports
 * from it or changes what it reported: one that does starts a reporter of its own (the `own` fixture).
 */
export type Seed = Reporter & {
  tag: string;
  policy: { id: string; name: string };
  attack: { message: string; source: string };
  dependency: { name: string; vulnerability: string; fixedVersion: string };
  finding: { title: string };
};

export async function seed(client: Client): Promise<Seed> {
  // Random per run, so names the tests look for cannot collide with anything a person or an earlier run created.
  const tag = `e2e-${randomBytes(4).toString("hex")}`;
  const options = { client, throwOnError: true } as const;
  const reporter = await startReporter(client, `${tag} shop`, `${tag}-host-1`);
  const { application, environment, agent } = reporter;
  const asAgent = agentClient(application.id, reporter.secret);

  const { data: policy } = await createPolicy({
    ...options,
    body: {
      name: `${tag} policy`,
      description: "Created by the live suite",
      application_id: application.id,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "query_grammar", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  const scope = { kind: "application" as const, application_id: application.id };
  const draft = { scope, action: "assign" as const, policy_id: policy.id, version: 1, canary_percent: 100 };
  const { data: preview } = await previewPolicyAssignment({ ...options, body: draft });
  await createPolicyAssignment({ ...options, body: { ...draft, expected_revision: preview.revision } });

  const event = { ...origin(reporter), policy_id: policy.id, policy_version: 1 };
  const attack = { message: `${tag} SQL tautology blocked`, source: "203.0.113.7" };
  await asAgent.attack({
    ...event,
    hook: "sql",
    algorithm: "query_grammar",
    severity: "critical",
    message: attack.message,
    attributes: { path: "/checkout", latency_us: 900, "request.remote_addr": attack.source },
  });
  await asAgent.hook({
    ...event,
    hook: "servlet",
    algorithm: "request_trace",
    severity: "low",
    message: `${tag} hook sample`,
    attributes: { latency_us: 1200 },
  });

  const dependency = { name: `${tag}-commons-text`, vulnerability: "CVE-2022-42889", fixedVersion: "1.10.0" };
  await asAgent.dependency({
    application_id: application.id,
    agent_id: agent.id,
    name: dependency.name,
    version: "1.9",
    ecosystem: "maven",
    package_path: `org/apache/commons/${dependency.name}/1.9/${dependency.name}-1.9.jar`,
    licenses: ["Apache-2.0"],
    vulnerabilities: [{ id: dependency.vulnerability, severity: "critical", cvss: 9.8, known_exploited: true, fixed_version: dependency.fixedVersion }],
  });
  const finding = { title: `${tag} security manager disabled` };
  await asAgent.finding({
    application_id: application.id,
    environment_id: environment.id,
    agent_id: agent.id,
    check_id: "jvm.security_manager",
    title: finding.title,
    category: "runtime",
    severity: "medium",
    status: "failed",
    remediation: "Enable explicit policy controls before production rollout.",
  });

  return {
    ...reporter,
    tag,
    policy: { id: policy.id, name: policy.name },
    attack,
    dependency,
    finding,
  };
}

/** Creates an application with a staging environment and an instance in it that has reported in. */
export async function startReporter(client: Client, name: string, hostname: string): Promise<Reporter> {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({ ...options, body: { name, description: "Created by the live suite" } });
  const { id } = created.application;
  const { data: environment } = await createEnvironment({ ...options, path: { appID: id }, body: { name: "staging", kind: "staging" } });
  return startInstance({ application: { id, name }, environment: { id: environment.id, name: environment.name }, secret: created.secret }, hostname);
}

/** Registers an instance beside whatever else the application runs in that environment, and has it report in. */
export async function startInstance({ application, environment, secret }: Omit<Reporter, "agent">, hostname: string): Promise<Reporter> {
  const agent = await agentClient(application.id, secret).register({ environment_id: environment.id, hostname, runtime: "java", version: "1.0.0" });
  const reporter = { application, environment, agent: { id: agent.id, hostname }, secret };
  await reportIn(reporter);
  return reporter;
}

/** Has the instance report in, as a running agent does; the API counts it offline 90 seconds after the last report. */
export async function reportIn({ application, agent, secret }: Reporter) {
  await agentClient(application.id, secret).heartbeat(agent.id, { status: "online" });
}

const origin = ({ application, environment, agent }: Reporter) => ({
  application_id: application.id,
  environment_id: environment.id,
  agent_id: agent.id,
});

export async function reportAttack(reporter: Reporter, message: string, source = "198.51.100.4") {
  await agentClient(reporter.application.id, reporter.secret).attack({
    ...origin(reporter),
    hook: "sql",
    algorithm: "query_grammar",
    severity: "critical",
    message,
    attributes: { "request.remote_addr": source },
  });
  return { message, source };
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
  await each("event", async (id) => {
    const read = await getEvent({ client, throwOnError: false, path: { eventID: id } });
    if (!read.data) return read;
    const moved = await deleteEvents({ client, throwOnError: false, body: { ids: [id] } });
    return moved.data ? purgeEvents({ client, throwOnError: false, body: { ids: [id] } }) : moved;
  });
  await each("application", (id) => deleteApplication({ client, throwOnError: false, path: { appID: id } }));
  await each("policy", async (id) => {
    const read = await getPolicy({ client, throwOnError: false, path: { policyID: id } });
    if (!read.data) return read;
    return updatePolicy({ client, throwOnError: false, path: { policyID: id }, body: { archived: true, expected_revision: read.data.revision } });
  });
  await each("user", (id) => deleteUser({ client, throwOnError: false, path: { userID: id } }));
  keepOwned(remaining);
  if (problems.length > 0) throw new Error(`Could not confirm the removal of: ${problems.join("; ")}`);
}
