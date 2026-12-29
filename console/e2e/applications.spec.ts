import type { Response } from "@playwright/test";
import { createApplication, getApplication, rotateApplicationSecret } from "../src/api/gen/sdk.gen";
import { expect, expectServerError, refetchInBackground, t, test } from "./fixtures";
import { changeApplication } from "./elsewhere";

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
  await form.getByRole("button", { name: t.applications.createAction }).click();
  const { secret } = (await (await created).json()) as { secret: string };
  const ready = page.getByRole("dialog", { name: t.applications.createdTitle(name) });
  await expect(ready.getByText(t.applications.secretOnce)).toBeVisible();
  await expect(ready.getByRole("textbox", { name: t.applications.secret })).toHaveValue(secret);
  await expect(ready.getByText(secret)).toBeVisible(); // as the daemon reads it
  await ready.getByRole("button", { name: t.common.copy(t.applications.secret), exact: true }).click();
  await expect(ready.getByRole("button", { name: t.common.copy(t.applications.secret), exact: true })).toBeFocused();
  await ready.getByRole("button", { name: t.common.close, exact: true }).click();
  await expect(ready).toBeHidden();
  await expect(page.getByRole("textbox", { name: t.applications.secret })).toHaveCount(0);
  await expect(page.getByText(secret)).toHaveCount(0);

  // Settings: rename.
  await page.getByRole("row").filter({ hasText: name }).getByRole("link").click();
  const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
  await sidebar.getByRole("link", { name: t.nav.appSettings, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: t.nav.appSettings, exact: true })).toBeVisible();
  const nameField = page.getByLabel(t.applications.name, { exact: true });
  await nameField.fill("");
  await nameField.press("ControlOrMeta+V");
  await expect(nameField, "the copied secret is on the clipboard").toHaveValue(secret);
  await nameField.fill(renamed);
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: t.shell.switchApplication })).toContainText(renamed);

  // Settings: add an environment.
  await page.getByRole("button", { name: t.applications.addEnvironment }).click();
  const environment = page.getByRole("dialog", { name: t.applications.addEnvironment });
  await environment.getByLabel(t.applications.envName, { exact: true }).fill("qa");
  await environment.getByRole("combobox", { name: t.applications.envKind }).click();
  await page.getByRole("option", { name: t.environmentKind.test, exact: true }).click();
  await environment.getByRole("button", { name: t.applications.addEnvironment }).click();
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
  await expect(rotated.getByText(next.secret)).toBeVisible(); // as the daemon reads it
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
  await page.clock.install();
  await page.goto(`/apps/${appID}/settings`);
  const nameField = page.getByLabel(t.applications.name, { exact: true });
  await nameField.fill(`${name} B`);
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();

  const { data: renamed } = await changeApplication(client, appID, { name: `${name} C` });
  await refetchInBackground(page);
  await expect(nameField).toHaveValue(`${name} C`);
  await expect(page.getByText(t.common.changedElsewhere)).toHaveCount(0);

  await page.getByLabel(t.applications.descriptionLabel).fill("Edited after");
  const patch = page.waitForRequest((request) => request.method() === "PATCH" && new URL(request.url()).pathname.endsWith(`/applications/${appID}`));
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  // Made against the revision the rename elsewhere produced, which the page took in with the new name.
  expect((await patch).postDataJSON()).toEqual({ description: "Edited after", expected_revision: renamed.revision });
});

test("a save made against what someone else has since changed is refused, shows their change, and goes through once seen", async ({
  page,
  seed,
  api: client,
}) => {
  const name = `${seed.tag} stale`;
  const { data: created } = await createApplication({ client, throwOnError: true, body: { name, environments: [{ name: "production", kind: "production" }] } });
  const appID = created.application.id;
  await page.clock.install();
  await page.goto(`/apps/${appID}/settings`);
  const nameField = page.getByLabel(t.applications.name, { exact: true });
  await expect(nameField).toHaveValue(name);

  // Changed elsewhere while this page shows the old description; no refetch reaches it before the save.
  await changeApplication(client, appID, { description: "Theirs" });
  await nameField.fill(`${name} mine`);
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.errors.stale)).toBeVisible();
  await expect(page.getByLabel(t.applications.descriptionLabel)).toHaveValue("Theirs");
  await expect(nameField).toHaveValue(`${name} mine`);

  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.appSettings.saved, { exact: true })).toBeVisible();
  const { data: saved } = await getApplication({ client, throwOnError: true, path: { appID } });
  expect({ name: saved.name, description: saved.description }).toEqual({ name: `${name} mine`, description: "Theirs" });
});

test("a rotation confirmation held open while someone else rotates says so and replaces nothing", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} rotated elsewhere`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  await page.clock.install();
  await page.goto(`/apps/${appID}/settings`);
  await page.getByRole("button", { name: t.appSettings.rotate }).click();
  const confirmation = page.getByRole("dialog", { name: t.appSettings.rotateTitle });
  await expect(confirmation.getByRole("button", { name: t.appSettings.rotate })).toBeEnabled();

  await rotateApplicationSecret({ ...options, path: { appID }, body: { expected_secret_version: created.application.secret_version } });
  await refetchInBackground(page);
  await expect(confirmation.getByText(t.appSettings.rotatedMeanwhile(String(created.application.secret_version + 1)))).toBeVisible();
  await expect(confirmation.getByRole("button", { name: t.appSettings.rotate })).toBeDisabled();
});

test("a rotation someone else made unseen is refused, replaces nothing, and asks again at the version now current", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} rotated unseen`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  const first = created.application.secret_version;
  await page.goto(`/apps/${appID}/settings`);
  await page.getByRole("button", { name: t.appSettings.rotate }).click();
  const confirmation = page.getByRole("dialog", { name: t.appSettings.rotateTitle });
  await rotateApplicationSecret({ ...options, path: { appID }, body: { expected_secret_version: first } });

  const sent = page.waitForRequest((request) => request.method() === "POST" && new URL(request.url()).pathname.endsWith("/secret/rotate"));
  await confirmation.getByRole("button", { name: t.appSettings.rotate }).click();
  expect((await sent).postDataJSON()).toEqual({ expected_secret_version: first });
  await expect(confirmation.getByText(t.appSettings.rotatedMeanwhile(String(first + 1)))).toBeVisible();
  await expect(confirmation.getByRole("button", { name: t.appSettings.rotate })).toBeDisabled();
  await expect(page.getByRole("dialog", { name: t.appSettings.rotatedTitle })).toHaveCount(0);

  await confirmation.getByRole("button", { name: t.common.cancel }).click();
  await expect(confirmation).toHaveCount(0);
  await page.getByRole("button", { name: t.appSettings.rotate }).click();
  const again = page.waitForRequest((request) => request.method() === "POST" && new URL(request.url()).pathname.endsWith("/secret/rotate"));
  await confirmation.getByRole("button", { name: t.appSettings.rotate }).click();
  expect((await again).postDataJSON()).toEqual({ expected_secret_version: first + 1 });
  await expect(page.getByRole("dialog", { name: t.appSettings.rotatedTitle })).toBeVisible();
});

test("leaving while a new secret is on its way or on screen asks first, and staying keeps it", async ({ page, seed, api: client }) => {
  const { data: created } = await createApplication({
    client,
    throwOnError: true,
    body: { name: `${seed.tag} kept secret`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  let held: (() => void) | undefined;
  await page.route(/\/secret\/rotate$/, async (route) => {
    await new Promise<void>((release) => (held = release));
    await route.continue();
  });
  await page.goto(`/apps/${appID}/overview`);
  await page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true }).getByRole("link", { name: t.nav.appSettings, exact: true }).click();
  await page.getByRole("button", { name: t.appSettings.rotate }).click();
  const confirm = page.getByRole("dialog", { name: t.appSettings.rotateTitle }).getByRole("button", { name: t.appSettings.rotate });
  await confirm.click();
  await expect.poll(() => held !== undefined).toBe(true);
  // What the person sees before they could leave: the rotation under way.
  await expect(confirm).toHaveAttribute("aria-busy", "true");

  const asked = page.getByRole("dialog", { name: t.applications.secretLeaveTitle });
  await page.goBack();
  await expect(asked).toBeVisible();
  await asked.getByRole("button", { name: t.common.cancel }).click();
  await expect(page).toHaveURL(/\/settings/);

  const answer = page.waitForResponse((response) => response.url().endsWith("/secret/rotate"));
  held?.();
  const { secret } = (await (await answer).json()) as { secret: string };
  const rotated = page.getByRole("dialog", { name: t.appSettings.rotatedTitle });
  await expect(rotated).toBeVisible();
  await page.goBack();
  await expect(asked).toBeVisible();
  await asked.getByRole("button", { name: t.common.cancel }).click();
  await expect(asked).toHaveCount(0);
  await expect(rotated.getByRole("textbox", { name: t.applications.secret })).toHaveValue(secret);

  await rotated.getByRole("button", { name: t.common.close, exact: true }).click();
  await page.goBack();
  await expect(page).toHaveURL(/\/overview/);
  await expect(asked).toHaveCount(0);
});

test("nothing can be typed into the form while it creates, and the secret it shows then closes at once", async ({ page, seed }) => {
  let release: (() => void) | undefined;
  await page.route(/\/api\/v1\/applications$/, async (route) => {
    if (route.request().method() === "POST") await new Promise<void>((resolve) => (release = resolve));
    await route.continue();
  });
  const name = `${seed.tag} frozen while creating`;
  await page.goto("/applications");
  await page.getByRole("button", { name: t.applications.create }).click();
  const form = page.getByRole("dialog", { name: t.applications.create });
  const description = form.getByLabel(t.applications.descriptionLabel);
  await form.getByLabel(t.applications.name, { exact: true }).fill(name);
  await form.getByRole("button", { name: t.applications.createAction }).click();

  // Held: an edit now would be one the created application never received.
  await expect.poll(() => release !== undefined).toBe(true);
  await expect(description).toBeDisabled();
  await expect(form.getByLabel(t.applications.name, { exact: true })).toBeDisabled();
  release?.();

  const ready = page.getByRole("dialog", { name: t.applications.createdTitle(name) });
  await ready.getByRole("button", { name: t.common.close, exact: true }).click();
  await expect(ready).toBeHidden();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]create=/);
});

test("an application opens straight from the dialog that created it while the list is still refreshing", async ({ page, seed }) => {
  await page.goto("/applications");
  await expect(page.getByRole("row").filter({ hasText: seed.application.name })).toBeVisible();
  // From here on the application list answers late, so opening cannot wait for the refreshed list to arrive first.
  await page.route(/\/api\/v1\/applications(\?.*)?$/, async (route) => {
    if (route.request().method() === "GET") await new Promise((resolve) => setTimeout(resolve, 2_000));
    await route.continue();
  });
  const name = `${seed.tag} opened at once`;
  await page.getByRole("button", { name: t.applications.create }).click();
  const form = page.getByRole("dialog", { name: t.applications.create });
  await form.getByLabel(t.applications.name, { exact: true }).fill(name);
  const created = page.waitForResponse(isRequest("POST", "/api/v1/applications"));
  await form.getByRole("button", { name: t.applications.createAction }).click();
  const { application } = (await (await created).json()) as { application: { id: string } };
  await page
    .getByRole("dialog", { name: t.applications.createdTitle(name) })
    .getByRole("button", { name: t.applications.openApplication })
    .click();

  await expect(page).toHaveURL(new RegExp(`/apps/${application.id}/instances`));
  await expect(page.getByRole("heading", { level: 1, name: t.nav.instances, exact: true })).toBeVisible();
  await expect(page.getByText(t.errors.notFound)).toHaveCount(0);
});

test("a refused save is explained until the next edit, not after it", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} refused save`, environments: [{ name: "production", kind: "production" }] },
  });
  const appID = created.application.id;
  await page.route(
    (url) => url.pathname.endsWith(`/applications/${appID}`),
    (route) => (route.request().method() === "PATCH" ? route.fulfill({ status: 500, json: { error: "internal_error", message: "boom" } }) : route.fallback()),
  );
  expectServerError(page, (response) => response.request().method() === "PATCH" && new URL(response.url()).pathname.endsWith(`/applications/${appID}`));
  await page.goto(`/apps/${appID}/settings`);
  await page.getByLabel(t.applications.descriptionLabel).fill("First try");
  await page.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(page.getByText(t.errors.server)).toBeVisible();
  await page.getByLabel(t.applications.descriptionLabel).fill("Second try");
  await expect(page.getByText(t.errors.server)).toHaveCount(0);
});

test("deleting an application with an unsaved edit on its page leaves at once: the edit went with it", async ({ page, seed, api: client }) => {
  const name = `${seed.tag} deleted mid-edit`;
  const { data: created } = await createApplication({ client, throwOnError: true, body: { name, environments: [{ name: "production", kind: "production" }] } });
  await page.goto(`/apps/${created.application.id}/settings`);
  await page.getByLabel(t.applications.descriptionLabel).fill("Never saved");
  await page.getByRole("button", { name: t.appSettings.danger }).click();
  const deletion = page.getByRole("dialog", { name: t.appSettings.deleteTitle(name) });
  await deletion.getByLabel(t.common.typeToConfirm(name)).fill(name);
  await deletion.getByRole("button", { name: t.appSettings.danger }).click();
  await expect(page).toHaveURL(/\/applications$/);
  await expect(page.getByRole("dialog", { name: t.common.discardTitle })).toHaveCount(0);
});
