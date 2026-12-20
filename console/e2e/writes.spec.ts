import type { Page } from "@playwright/test";
import { createAlertRule, createApplication, createPolicy, createUser, deleteEnvironment, updateApplication, updateEnvironment } from "../src/api/gen/sdk.gen";
import { expect, refetchInBackground, t, test } from "./fixtures";

test.describe("as a person of its own", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a password can be changed twice in one visit: the first success does not lock the form", async ({ page, seed, api }) => {
    const person = { name: `${seed.tag} twice`, email: `${seed.tag}-twice@example.com`, password: `${seed.tag}-first-password` };
    await createUser({ client: api, throwOnError: true, body: { ...person, roles: ["viewer"], access: { mode: "all", application_ids: [] } } });
    await page.goto("/login");
    await page.getByLabel(t.auth.email).fill(person.email);
    await page.getByLabel(t.auth.password).fill(person.password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();

    const changes: string[] = [];
    page.on("request", (request) => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/me/password") changes.push(request.url());
    });
    const change = async (current: string, next: string) => {
      await page.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
      await page.getByRole("menuitem", { name: t.shell.changePassword }).click();
      const dialog = page.getByRole("dialog", { name: t.shell.changePassword });
      await dialog.getByLabel(t.shell.currentPassword).fill(current);
      await dialog.getByLabel(t.shell.newPassword, { exact: true }).fill(next);
      await dialog.getByLabel(t.shell.confirmPassword).fill(next);
      await dialog.getByRole("button", { name: t.common.saveChanges }).click();
      await expect(dialog).toBeHidden();
    };
    await change(person.password, `${seed.tag}-second-password`);
    await change(`${seed.tag}-second-password`, `${seed.tag}-third-password`);
    expect(changes).toHaveLength(2);
  });
});

test("a double click on Save sends one write", async ({ page, seed, api: client }) => {
  const { data: created } = await createApplication({
    client,
    throwOnError: true,
    body: { name: `${seed.tag} clicked twice`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "PATCH" && new URL(request.url()).pathname === `/api/v1/applications/${appID}`) writes.push(request.url());
  });
  await page.goto(`/apps/${appID}/settings`);
  await page.getByLabel(t.applications.descriptionLabel).fill(`${seed.tag} clicked twice`);
  await page.getByRole("button", { name: t.common.saveChanges }).dblclick();
  await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();
  expect(writes).toHaveLength(1);
});

test("a discard the operator confirmed closes the sheet without asking again", async ({ page, seed, api: client }) => {
  const { data: rule } = await createAlertRule({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} discarded`,
      application_id: seed.application.id,
      enabled: true,
      event_type: "attack",
      severity: "high",
      conditions: [{ field: "severity", operator: "at_least", value: "high" }],
      target: "https://example.invalid/hook",
    },
  });
  await page.goto(`/alerts?rule=${rule.id}`);
  const sheet = page.getByRole("dialog", { name: rule.name });
  await sheet.getByLabel(t.alerts.descriptionLabel).fill("Not kept");
  await sheet.getByRole("button", { name: t.common.cancel }).click();
  const ask = page.getByRole("dialog", { name: t.common.discardTitle });
  await ask.getByRole("button", { name: t.common.discard }).click();
  await expect(sheet).toBeHidden();
  await expect(ask).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]rule=/);
});

test("leaving while a copied policy is still being read creates nothing", async ({ page, seed, api: client }) => {
  const { data: source } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} copy source`,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "sql_userinput", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  let held: (() => void) | undefined;
  await page.route(new RegExp(`/api/v1/policies/${source.id}/versions/\\d+$`), async (route) => {
    await new Promise<void>((release) => (held = release));
    await route.continue().catch(() => undefined);
  });
  const creates: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/policies") creates.push(request.url());
  });

  // Arrive through the app, so Back stays inside it and the console's own guard answers.
  await page.goto(`/apps/${seed.application.id}/overview`);
  await page.getByRole("link", { name: t.nav.policies, exact: true }).click();
  await page.getByRole("button", { name: t.policies.create }).first().click();
  const dialog = page.getByRole("dialog", { name: t.policies.create });
  await dialog.getByLabel(t.policies.name, { exact: true }).fill(`${seed.tag} copied`);
  await dialog.getByRole("radio", { name: t.policies.startCopy }).click();
  await dialog.getByRole("combobox", { name: t.policies.copyOf }).click();
  await page.getByRole("option", { name: new RegExp(source.name) }).click();
  await dialog.getByRole("button", { name: t.policies.create }).click();
  await expect.poll(() => held !== undefined).toBe(true);

  // The copy is one action: Cancel waits for it, and leaving asks, then abandons it.
  await expect(dialog.getByRole("button", { name: t.common.cancel })).toBeDisabled();
  await page.goBack();
  await page.getByRole("dialog", { name: t.common.discardTitle }).getByRole("button", { name: t.common.discard }).click();
  held?.();
  await expect(dialog).toBeHidden();
  await page.waitForTimeout(1_000);
  expect(creates).toEqual([]);
});

/** Holds every `method` request to `path` until released, so a test can act while that write is out. */
async function holdWrite(page: Page, method: string, path: string) {
  let release: (() => void) | undefined;
  await page.route(
    (url) => url.pathname === path,
    async (route) => {
      if (route.request().method() === method) await new Promise<void>((resolve) => (release = resolve));
      await route.continue();
    },
  );
  return { held: () => expect.poll(() => release !== undefined).toBe(true), release: () => release?.() };
}

test.describe("while a save that reloads or closes its form is out, nothing in that form can be edited", () => {
  test("protection settings", async ({ page, seed, api: client }) => {
    const { data: created } = await createApplication({
      client,
      throwOnError: true,
      body: { name: `${seed.tag} protection held`, environments: [{ name: "production", kind: "production" }] },
    });
    const appID = created.application.id;
    const write = await holdWrite(page, "PATCH", `/api/v1/applications/${appID}/settings`);
    await page.goto(`/apps/${appID}/protection`);
    await page.getByRole("switch", { name: t.protection.reflection }).click();
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    await write.held();
    await expect(page.getByRole("switch", { name: t.protection.process })).toBeDisabled();
    write.release();
    await expect(page.getByText(t.protection.saved)).toBeVisible();
    await expect(page.getByRole("switch", { name: t.protection.process })).toBeEnabled();
    await expect(page.getByText(t.protection.unsaved)).toBeHidden();
  });

  test("a user", async ({ page, seed, api: client }) => {
    const name = `${seed.tag} held user`;
    const { data: user } = await createUser({
      client,
      throwOnError: true,
      body: {
        name,
        email: `${seed.tag}-held@example.com`,
        password: `${seed.tag}-held-password`,
        roles: ["viewer"],
        access: { mode: "all", application_ids: [] },
      },
    });
    const write = await holdWrite(page, "PATCH", `/api/v1/users/${user.id}`);
    await page.goto(`/admin/users?user=${user.id}`);
    const sheet = page.getByRole("dialog", { name });
    await sheet.getByLabel(t.users.nameLabel).fill(`${name} renamed`);
    await sheet.getByRole("button", { name: t.common.saveChanges }).click();
    await write.held();
    await expect(sheet.getByLabel(t.users.nameLabel)).toBeDisabled();
    await expect(sheet.getByRole("button", { name: t.users.deleteUser })).toBeDisabled();
    write.release();
    await expect(page.getByText(t.users.saved(`${name} renamed`))).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("an alert rule", async ({ page, seed, api: client }) => {
    const { data: rule } = await createAlertRule({
      client,
      throwOnError: true,
      body: {
        name: `${seed.tag} held rule`,
        application_id: seed.application.id,
        enabled: true,
        event_type: "attack",
        severity: "high",
        conditions: [{ field: "severity", operator: "at_least", value: "high" }],
        target: "https://example.invalid/hook",
      },
    });
    const write = await holdWrite(page, "PATCH", `/api/v1/alert-rules/${rule.id}`);
    await page.goto(`/alerts?rule=${rule.id}`);
    const sheet = page.getByRole("dialog", { name: rule.name });
    await sheet.getByLabel(t.alerts.descriptionLabel).fill("Saved while held");
    await sheet.getByRole("button", { name: t.common.saveChanges }).click();
    await write.held();
    await expect(sheet.getByLabel(t.alerts.descriptionLabel)).toBeDisabled();
    write.release();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
});

test.describe("an open form follows the server as it is now", () => {
  test("a save that someone undoes before the refresh lands is shown undone, not as saved", async ({ page, seed, api: client }) => {
    const name = `${seed.tag} restored`;
    const { data: created } = await createApplication({
      client,
      throwOnError: true,
      body: { name, environments: [{ name: "production", kind: "production" }] },
    });
    const appID = created.application.id;
    // Every read of the application list after the save is sent is held until the other administrator has restored the name.
    let saving = false;
    const held: (() => void)[] = [];
    await page.route(/\/api\/v1\/applications(\/[^/?]+)?(\?.*)?$/, async (route) => {
      const method = route.request().method();
      if (method === "PATCH") saving = true;
      else if (method === "GET" && saving && new URL(route.request().url()).pathname === "/api/v1/applications")
        await new Promise<void>((resolve) => held.push(resolve));
      await route.continue().catch(() => undefined);
    });
    await page.goto(`/apps/${appID}/settings`);
    const field = page.getByLabel(t.applications.name, { exact: true });
    await field.fill(`${name} renamed`);
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();
    await expect.poll(() => held.length).toBeGreaterThan(0);

    await updateApplication({ client, throwOnError: true, path: { appID }, body: { name } });
    held.splice(0).forEach((release) => release());
    await expect(field).toHaveValue(name);
    await expect(page.getByRole("button", { name: t.common.saveChanges })).toBeDisabled();
  });

  test("an environment renamed elsewhere shows the new name, and one deleted elsewhere cannot be saved", async ({ page, seed, api: client }) => {
    const { data: created } = await createApplication({
      client,
      throwOnError: true,
      body: {
        name: `${seed.tag} renamed env`,
        environments: [
          { name: "production", kind: "production" },
          { name: "qa", kind: "test" },
        ],
      },
    });
    const appID = created.application.id;
    const qa = created.application.environments.find((environment) => environment.name === "qa");
    if (!qa) throw new Error("the application was created without its qa environment");
    await page.clock.install();
    await page.goto(`/apps/${appID}/settings`);
    await page.getByRole("button", { name: t.common.actionsFor("qa") }).click();
    await page.getByRole("menuitem", { name: t.appSettings.editEnvironment }).click();
    const dialog = page.getByRole("dialog", { name: t.appSettings.editEnvironment });

    await updateEnvironment({ client, throwOnError: true, path: { appID, envID: qa.id }, body: { name: "staging" } });
    await refetchInBackground(page);
    await expect(dialog.getByLabel(t.applications.envName, { exact: true })).toHaveValue("staging");

    await deleteEnvironment({ client, throwOnError: true, path: { appID, envID: qa.id } });
    await refetchInBackground(page);
    await expect(dialog.getByText(t.errors.notFound)).toBeVisible();
    await expect(dialog.getByRole("button", { name: t.common.save, exact: true })).toBeDisabled();
  });
});
