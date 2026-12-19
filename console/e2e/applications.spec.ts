import type { Response } from "@playwright/test";
import { createApplication, deleteApplication, rotateApplicationSecret, updateApplication } from "../src/api/gen/sdk.gen";
import { expect, refetchInBackground, t, test } from "./fixtures";

const isRequest = (method: string, suffix: string) => (response: Response) =>
  response.request().method() === method && new URL(response.url()).pathname.endsWith(suffix);

test("the seeded application is listed with its environments and fleet", async ({ page, seed }) => {
  await page.goto("/applications");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.applications, exact: true })).toBeVisible();
  const row = page.getByRole("row").filter({ hasText: seed.application.name });
  await expect(row).toBeVisible();
  await expect(row).toContainText(seed.environment.name);
  await expect(row).toContainText("1 / 1");
});

test("an application is created, renamed, given an environment, rotated and deleted", async ({ page, seed }) => {
  const name = `${seed.tag} orders`;
  const renamed = `${seed.tag} orders v2`;
  await page.goto("/applications");

  // Create: the secret is shown once, and only in the dialog that creates the application.
  await page.getByRole("button", { name: t.applications.create }).click();
  const form = page.getByRole("dialog", { name: t.applications.create });
  await form.getByLabel(t.applications.name, { exact: true }).fill(name);
  await form.getByLabel(t.applications.descriptionLabel).fill("Created by the live suite");
  const created = page.waitForResponse(isRequest("POST", "/api/v1/applications"));
  await form.getByRole("button", { name: t.common.create, exact: true }).click();
  const { secret } = (await (await created).json()) as { secret: string };
  const ready = page.getByRole("dialog", { name: t.applications.createdTitle(name) });
  await expect(ready.getByText(t.applications.secretOnce)).toBeVisible();
  await expect(ready.getByRole("textbox", { name: t.applications.secret })).toHaveValue(secret);
  await expect(ready.getByText(secret)).toBeVisible(); // inside the connect command
  await ready.getByRole("button", { name: t.common.close, exact: true }).click();
  await expect(ready).toBeHidden();
  await expect(page.getByRole("textbox", { name: t.applications.secret })).toHaveCount(0);
  await expect(page.getByText(secret)).toHaveCount(0);

  // Settings: rename.
  await page.getByRole("row").filter({ hasText: name }).getByRole("link").click();
  const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
  await sidebar.getByRole("link", { name: t.nav.appSettings, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: t.nav.appSettings, exact: true })).toBeVisible();
  await page.getByLabel(t.applications.name, { exact: true }).fill(renamed);
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: t.shell.switchApplication })).toContainText(renamed);

  // Settings: add an environment.
  await page.getByRole("button", { name: t.applications.addEnvironment }).click();
  const environment = page.getByRole("dialog", { name: t.applications.addEnvironment });
  await environment.getByLabel(t.applications.envName, { exact: true }).fill("qa");
  await environment.getByRole("combobox", { name: t.applications.envKind }).click();
  await page.getByRole("option", { name: t.environmentKind.test, exact: true }).click();
  await environment.getByRole("button", { name: t.common.create, exact: true }).click();
  await expect(page.getByText(t.appSettings.envCreated("qa"))).toBeVisible();
  const added = page.getByRole("table", { name: t.applications.environments }).getByRole("row").filter({ hasText: "qa" });
  await expect(added).toContainText(t.environmentKind.test);

  // Settings: rotate the secret after confirming.
  await page.getByRole("button", { name: t.appSettings.rotate }).click();
  const rotation = page.waitForResponse(isRequest("POST", "/secret/rotate"));
  await page.getByRole("dialog", { name: t.appSettings.rotateTitle }).getByRole("button", { name: t.appSettings.rotate }).click();
  const next = (await (await rotation).json()) as { secret: string; secret_preview: string };
  const rotated = page.getByRole("dialog", { name: t.appSettings.rotatedTitle });
  await expect(rotated.getByRole("textbox", { name: t.applications.secret })).toHaveValue(next.secret);
  await expect(rotated.getByText(next.secret)).toBeVisible(); // inside the connect command
  await rotated.getByRole("button", { name: t.common.close, exact: true }).click();
  await expect(page.getByText(t.appSettings.secretPreview(next.secret_preview))).toBeVisible();
  await expect(page.getByRole("textbox", { name: t.applications.secret })).toHaveCount(0);
  await expect(page.getByText(next.secret)).toHaveCount(0);

  // Settings: delete after typing the name.
  await page.getByRole("button", { name: t.appSettings.danger }).click();
  const deletion = page.getByRole("dialog", { name: t.appSettings.deleteTitle(renamed) });
  const confirm = deletion.getByRole("button", { name: t.appSettings.danger });
  await expect(confirm).toBeDisabled();
  await deletion.getByLabel(t.common.typeToConfirm(renamed)).fill(renamed);
  await confirm.click();
  await expect(page.getByText(t.appSettings.deleted(renamed))).toBeVisible();
  await expect(page).toHaveURL(/\/applications$/);
  await expect(page.getByRole("row").filter({ hasText: renamed })).toHaveCount(0);
});

test("a saved name follows a later rename elsewhere, and the next save carries only what was edited", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const name = `${seed.tag} settled`;
  const { data: created } = await createApplication({ ...options, body: { name, environments: [{ name: "production", kind: "production" }] } });
  const appID = created.application.id;
  try {
    await page.clock.install();
    await page.goto(`/apps/${appID}/settings`);
    const nameField = page.getByLabel(t.applications.name, { exact: true });
    await nameField.fill(`${name} B`);
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();

    await updateApplication({ ...options, path: { appID }, body: { name: `${name} C` } });
    await refetchInBackground(page);
    await expect(nameField).toHaveValue(`${name} C`);
    await expect(page.getByText(t.common.changedElsewhere)).toHaveCount(0);

    await page.getByLabel(t.applications.descriptionLabel).fill("Edited after");
    const patch = page.waitForRequest((request) => request.method() === "PATCH" && new URL(request.url()).pathname.endsWith(`/applications/${appID}`));
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    expect((await patch).postDataJSON()).toEqual({ description: "Edited after" });
  } finally {
    await deleteApplication({ ...options, path: { appID } });
  }
});

test("a rotation confirmation held open while someone else rotates says so and replaces nothing", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} rotated elsewhere`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  try {
    await page.clock.install();
    await page.goto(`/apps/${appID}/settings`);
    await page.getByRole("button", { name: t.appSettings.rotate }).click();
    const confirmation = page.getByRole("dialog", { name: t.appSettings.rotateTitle });
    await expect(confirmation.getByRole("button", { name: t.appSettings.rotate })).toBeEnabled();

    await rotateApplicationSecret({ ...options, path: { appID }, body: { expected_secret_version: created.application.secret_version } });
    await refetchInBackground(page);
    await expect(confirmation.getByText(t.appSettings.rotatedMeanwhile(String(created.application.secret_version + 1)))).toBeVisible();
    await expect(confirmation.getByRole("button", { name: t.appSettings.rotate })).toBeDisabled();
  } finally {
    await deleteApplication({ ...options, path: { appID } });
  }
});

test("a refused save is explained until the next edit, not after it", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} refused save`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  try {
    await page.route(
      (url) => url.pathname.endsWith(`/applications/${appID}`),
      (route) => (route.request().method() === "PATCH" ? route.fulfill({ status: 500, json: { error: "internal_error", message: "boom" } }) : route.fallback()),
    );
    await page.goto(`/apps/${appID}/settings`);
    await page.getByLabel(t.applications.descriptionLabel).fill("First try");
    await page.getByRole("button", { name: t.common.saveChanges }).click();
    await expect(page.getByText(t.errors.server)).toBeVisible();
    await page.getByLabel(t.applications.descriptionLabel).fill("Second try");
    await expect(page.getByText(t.errors.server)).toHaveCount(0);
  } finally {
    await deleteApplication({ ...options, path: { appID } });
  }
});
