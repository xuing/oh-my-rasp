import {
  createApplication,
  createEnvironment,
  createPolicy,
  createPolicyAssignment,
  deleteApplication,
  deleteUser,
  heartbeatAgent,
  ingestAttackEvent,
  ingestBaselineFinding,
  ingestDependency,
  ingestHookEvent,
  listApplications,
  listPolicies,
  listUsers,
  previewPolicyAssignment,
  registerAgent,
  updatePolicy,
} from "../src/api/gen/sdk.gen";
import type { Client } from "./api";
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
  // Random per run, so the names teardown matches cannot belong to anything a person created.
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

/** Removes what carries the run's tag: its applications (with their instances, events and rules), policies and users. */
export async function teardown(client: Client, tag: string) {
  const options = { client, throwOnError: true } as const;
  const named = (name: string) => name.startsWith(`${tag} `) || name.startsWith(`${tag}-`);
  const { data: applications } = await listApplications(options);
  for (const app of applications.items.filter((candidate) => named(candidate.name))) {
    await deleteApplication({ ...options, path: { appID: app.id } });
  }
  const { data: policies } = await listPolicies({ ...options, query: { archived: false } });
  for (const policy of policies.items.filter((candidate) => named(candidate.name))) {
    await updatePolicy({ ...options, path: { policyID: policy.id }, body: { archived: true } });
  }
  const { data: users } = await listUsers({ ...options, query: { q: tag } });
  for (const user of users.items.filter((candidate) => candidate.email.startsWith(`${tag}-`))) {
    await deleteUser({ ...options, path: { userID: user.id } });
  }
}
