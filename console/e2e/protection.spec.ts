import {
  createApplication,
  createEnvironment,
  createPolicy,
  createPolicyAssignment,
  getApplicationSettings,
  previewPolicyAssignment,
} from "../src/api/gen/sdk.gen";
import { expect, refetchInBackground, t, test } from "./fixtures";
import { changeApplicationSettings, changePolicy } from "./elsewhere";

test("the effective policy is the seeded one, assigned to the application", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/protection`);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.protection, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: seed.policy.name })).toBeVisible();
  await expect(page.getByText(t.protection.assignedHere)).toBeVisible();
  await expect(page.getByText(t.policies.rolloutAll)).toBeVisible();
});

test("an environment without its own assignment inherits the application's policy", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/protection`);
  await page.getByRole("combobox", { name: t.shell.environment }).click();
  await page.getByRole("option", { name: seed.environment.name, exact: true }).click();
  await expect(page).toHaveURL(/[?&]env=/);
  await expect(page.getByText(t.protection.inheritedFrom(""), { exact: false })).toBeVisible();
  await expect(page.getByRole("link", { name: seed.policy.name })).toBeVisible();
});

test("a changed setting is saved, survives a reload, and is restored", async ({ page, seed, api: client }) => {
  const { data: created } = await createApplication({
    client,
    throwOnError: true,
    body: { name: `${seed.tag} flipped`, environments: [{ name: "production", kind: "production" }] },
  });
  await page.goto(`/apps/${created.application.id}/protection`);
  const reflection = page.getByRole("switch", { name: t.protection.reflection });
  await expect(reflection).toBeVisible();
  const original = await reflection.isChecked();

  const flip = async (to: boolean) => {
    await reflection.click();
    await expect(page.getByText(t.protection.unsaved)).toBeVisible();
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    await expect(page.getByText(t.protection.saved)).toBeVisible();
    await expect(page.getByText(t.protection.unsaved)).toBeHidden();
    await page.reload();
    await expect(reflection).toBeChecked({ checked: to });
  };

  await flip(!original);
  await flip(original);
});

test("settings saved against a change made elsewhere are refused, keep the edit, and save once the change is seen", async ({ page, seed, api: client }) => {
  const { data: created } = await createApplication({
    client,
    throwOnError: true,
    body: { name: `${seed.tag} settings stale`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  const { data: before } = await getApplicationSettings({ client, throwOnError: true, path: { appID } });
  await page.clock.install();
  await page.goto(`/apps/${appID}/protection`);
  const reflection = page.getByRole("switch", { name: t.protection.reflection });
  const process = page.getByRole("switch", { name: t.protection.process });
  await expect(reflection).toBeChecked({ checked: before.hardening.effective.block_reflection_abuse });

  const changedElsewhere = !before.hardening.effective.block_process_execution;
  await changeApplicationSettings(client, appID, { hardening: { block_process_execution: changedElsewhere } });
  await reflection.click();
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.errors.stale)).toBeVisible();
  await expect(process).toBeChecked({ checked: changedElsewhere });
  await expect(reflection).toBeChecked({ checked: !before.hardening.effective.block_reflection_abuse });

  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.protection.saved)).toBeVisible();
  const { data: after } = await getApplicationSettings({ client, throwOnError: true, path: { appID } });
  expect(after.hardening.effective).toMatchObject({
    block_reflection_abuse: !before.hardening.effective.block_reflection_abuse,
    block_process_execution: changedElsewhere,
  });
});

test("history pages past its first twenty changes, and a failed page can be retried", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: environment } = await createEnvironment({
    ...options,
    path: { appID: seed.application.id },
    body: { name: `${seed.tag}-history`, kind: "development" },
  });
  const scope = { kind: "environment" as const, application_id: seed.application.id, environment_id: environment.id };
  for (let change = 0; change < 21; change++) {
    const draft =
      change % 2 === 0
        ? { scope, action: "assign" as const, policy_id: seed.policy.id, version: 1, canary_percent: 100 }
        : { scope, action: "unassign" as const };
    const { data: preview } = await previewPolicyAssignment({ ...options, body: draft });
    await createPolicyAssignment({ ...options, body: { ...draft, expected_revision: preview.revision } });
  }

  let failing = true;
  await page.route(/\/policy-assignments\/history\?.*cursor=/, (route) => (failing ? route.abort("failed") : route.continue()));
  await page.goto(`/apps/${seed.application.id}/protection?env=${environment.id}`);
  await page.getByRole("button", { name: t.protection.history }).click();
  const history = page.getByRole("list", { name: t.protection.history });
  await expect(history.getByRole("listitem")).toHaveCount(20);

  await page.getByRole("button", { name: t.common.loadMore }).click();
  await expect(page.getByRole("alert").filter({ hasText: t.common.loadFailed })).toBeVisible({ timeout: 15_000 });
  failing = false;
  await page.getByRole("button", { name: t.common.retry }).click();
  await expect(history.getByRole("listitem")).toHaveCount(21);
  await expect(page.getByRole("button", { name: t.common.loadMore })).toHaveCount(0);
});

test("a canary share outside 1–99 says why it cannot be assigned", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/protection`);
  await page.getByRole("button", { name: t.policies.change }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("radio", { name: t.policies.rolloutCanaryOption }).click();
  const share = dialog.getByRole("spinbutton", { name: t.policies.canaryShare });
  for (const invalid of ["0", "150", "33.7", ""]) {
    await share.fill(invalid);
    await expect(share).toHaveAccessibleDescription(`${t.policies.canaryRange} ${t.policies.canaryHint}`);
  }
  await share.fill("25");
  await expect(share).not.toHaveAttribute("aria-invalid");
  await expect(dialog.getByText(t.policies.canaryRange)).toHaveCount(0);
});

test("assigning through the console previews and writes a full rollout of the chosen version", async ({ page, seed, api: client }) => {
  const { data: environment } = await createEnvironment({
    client,
    throwOnError: true,
    path: { appID: seed.application.id },
    body: { name: `${seed.tag}-assign`, kind: "development" },
  });
  const scope = { kind: "environment", application_id: seed.application.id, environment_id: environment.id };
  const previews: unknown[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/policy-assignments/preview") previews.push(request.postDataJSON());
  });
  await page.goto(`/apps/${seed.application.id}/protection?env=${environment.id}`);
  await page.getByRole("button", { name: t.policies.assign, exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: t.policies.policy }).click();
  await page.getByRole("option", { name: new RegExp(seed.policy.name) }).click();

  const draft = { scope, action: "assign", policy_id: seed.policy.id, version: 1, canary_percent: 100 };
  await expect.poll(() => previews.at(-1)).toEqual(draft);
  const write = page.waitForRequest((request) => request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/policy-assignments");
  await dialog.getByRole("button", { name: t.policies.assignAction }).click();
  expect((await write).postDataJSON()).toEqual({ ...draft, expected_revision: expect.any(Number) });
  await expect(dialog).toBeHidden();
  await expect(page.getByText(t.protection.assignedHere)).toBeVisible();
});

test("a policy chosen in the assign dialog and archived elsewhere is not replaced by another: the field asks again", async ({ page, seed, api: client }) => {
  const { data: environment } = await createEnvironment({
    client,
    throwOnError: true,
    path: { appID: seed.application.id },
    body: { name: `${seed.tag}-archived-choice`, kind: "development" },
  });
  const { data: policy } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} archived while chosen`,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "query_grammar", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  await page.clock.install();
  await page.goto(`/apps/${seed.application.id}/protection?env=${environment.id}`);
  await page.getByRole("button", { name: t.policies.assign, exact: true }).click();
  const dialog = page.getByRole("dialog");
  const choice = dialog.getByRole("combobox", { name: t.policies.policy });
  await choice.click();
  await page.getByRole("option", { name: new RegExp(policy.name) }).click();
  await expect(choice).toContainText(policy.name);

  await changePolicy(client, policy.id, { archived: true });
  await refetchInBackground(page);
  await expect(dialog.getByText(t.policies.assignPolicyGone)).toBeVisible();
  await expect(choice).toContainText(t.common.choose);
  await expect(dialog.getByRole("button", { name: t.policies.assignAction })).toBeDisabled();
});
