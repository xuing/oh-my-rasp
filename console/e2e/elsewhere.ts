import {
  getAlertRule,
  getApplication,
  getApplicationSettings,
  getPolicy,
  updateAlertRule,
  updateApplication,
  updateApplicationSettings,
  updateEnvironment,
  updatePolicy,
} from "../src/api/gen/sdk.gen";
import type { AlertRulePatch, ApplicationPatch, EnvironmentPatch, PolicyPatch, ScopeSettingsPatch } from "../src/api/gen/types.gen";
import type { Client } from "./api";

/**
 * Changes another administrator makes while a test's page is open. Each reads what is there first and changes it
 * against that revision, as a person working in another tab would.
 */
type Change<T> = Omit<T, "expected_revision">;

export async function changeApplication(client: Client, appID: string, patch: Change<ApplicationPatch>) {
  const { data } = await getApplication({ client, throwOnError: true, path: { appID } });
  return updateApplication({ client, throwOnError: true, path: { appID }, body: { ...patch, expected_revision: data.revision } });
}

export async function changeEnvironment(client: Client, appID: string, envID: string, patch: Change<EnvironmentPatch>) {
  const { data } = await getApplication({ client, throwOnError: true, path: { appID } });
  const environment = data.environments.find((candidate) => candidate.id === envID);
  if (!environment) throw new Error(`application ${appID} has no environment ${envID}`);
  return updateEnvironment({ client, throwOnError: true, path: { appID, envID }, body: { ...patch, expected_revision: environment.revision } });
}

export async function changeAlertRule(client: Client, alertRuleID: string, patch: Change<AlertRulePatch>) {
  const { data } = await getAlertRule({ client, throwOnError: true, path: { alertRuleID } });
  return updateAlertRule({ client, throwOnError: true, path: { alertRuleID }, body: { ...patch, expected_revision: data.revision } });
}

export async function changePolicy(client: Client, policyID: string, patch: Change<PolicyPatch>) {
  const { data } = await getPolicy({ client, throwOnError: true, path: { policyID } });
  return updatePolicy({ client, throwOnError: true, path: { policyID }, body: { ...patch, expected_revision: data.revision } });
}

export async function changeApplicationSettings(client: Client, appID: string, patch: Change<ScopeSettingsPatch>) {
  const { data } = await getApplicationSettings({ client, throwOnError: true, path: { appID } });
  return updateApplicationSettings({ client, throwOnError: true, path: { appID }, body: { ...patch, expected_revision: data.revision } });
}
