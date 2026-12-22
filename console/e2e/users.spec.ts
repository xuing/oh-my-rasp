import { createClient, createConfig } from "../src/api/gen/client";
import { createUser, deleteUser, login, updateUser } from "../src/api/gen/sdk.gen";
import { baseURL } from "./env";
import { expect, refetchInBackground, t, test } from "./fixtures";

test("a user is added, reset, disabled, enabled and deleted", async ({ page, seed }) => {
  const name = `${seed.tag} operator`;
  const email = `${seed.tag}-operator@example.com`;
  const password = `${seed.tag}-first-password`;
  const reset = `${seed.tag}-second-password`;
  const anonymous = createClient(createConfig({ baseUrl: baseURL }));
  await page.goto("/admin/users");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.users, exact: true })).toBeVisible();

  await page.getByRole("button", { name: t.users.addUser }).click();
  const form = page.getByRole("dialog", { name: t.users.addUser });
  await form.getByLabel(t.users.nameLabel, { exact: true }).fill(name);
  await form.getByLabel(t.users.emailLabel, { exact: true }).fill(email);
  const initial = form.getByLabel(t.users.initialPassword, { exact: true });
  await initial.fill(password);
  // Typed for someone else, so it can be checked by eye before it is handed over.
  await expect(initial).toHaveAttribute("type", "password");
  await form.getByRole("button", { name: t.common.showPassword }).click();
  await expect(initial).toHaveAttribute("type", "text");
  await expect(initial).toHaveValue(password);
  await expect(initial).toHaveAccessibleDescription(t.shell.passwordHint(8, 72));
  await form.getByRole("radio", { name: t.users.roles.security_engineer }).check();
  await form.getByRole("checkbox", { name: seed.application.name, exact: true }).check();
  await form.getByRole("button", { name: t.users.addUser }).click();
  await expect(page.getByText(t.users.created(name))).toBeVisible();

  await page.getByRole("searchbox", { name: t.users.searchPlaceholder }).fill(email);
  const row = page.getByRole("row").filter({ hasText: email });
  await expect(row).toBeVisible();
  await expect(row).toContainText(t.users.roles.security_engineer);
  await expect(row).toContainText(t.users.applicationCount(1, "1"));
  await expect(row).toContainText(t.users.statuses.active);

  const open = async () => {
    await row.getByRole("link").click();
    return page.getByRole("dialog", { name });
  };

  let sheet = await open();
  await expect(sheet.getByRole("radio", { name: t.users.roles.security_engineer })).toBeChecked();
  await expect(sheet.getByRole("checkbox", { name: seed.application.name, exact: true })).toBeChecked();
  // Submitting the reset dialog submits only the reset, never the role still being edited in the sheet behind it.
  const userWrites: string[] = [];
  page.on("request", (request) => request.method() === "PATCH" && request.url().includes("/users/") && userWrites.push(request.url()));
  await sheet.getByRole("radio", { name: t.users.roles.admin }).check();
  await sheet.getByRole("button", { name: t.users.resetPassword }).click();
  const resetting = page.getByRole("dialog", { name: t.users.resetTitle(name) });
  await resetting.getByLabel(t.users.newPassword, { exact: true }).fill(reset);
  await resetting.getByRole("button", { name: t.users.resetPassword }).click();
  await expect(page.getByText(t.users.resetDone(name))).toBeVisible();
  await expect(resetting).toBeHidden();
  expect(userWrites).toEqual([]);

  // Changing only the role sends only the role: access stays exactly as stored.
  const patch = page.waitForRequest((request) => request.method() === "PATCH" && request.url().includes("/users/"));
  await sheet.getByRole("radio", { name: t.users.roles.viewer }).check();
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  expect((await patch).postDataJSON()).toEqual({ roles: ["viewer"], expected_revision: expect.any(Number) });
  await expect(row).toContainText(t.users.roles.viewer);
  sheet = await open();
  await expect(sheet.getByRole("checkbox", { name: seed.application.name, exact: true })).toBeChecked();
  const stale = await login({ client: anonymous, body: { email, password } });
  expect(stale.response?.status).toBe(401);
  await login({ client: anonymous, body: { email, password: reset }, throwOnError: true });

  await sheet.getByRole("button", { name: t.users.disable, exact: true }).click();
  await page
    .getByRole("dialog", { name: t.users.disableTitle(name) })
    .getByRole("button", { name: t.users.disable, exact: true })
    .click();
  await expect(page.getByText(t.users.disabledToast(name))).toBeVisible();
  await expect(row).toContainText(t.users.statuses.disabled);

  sheet = await open();
  await sheet.getByRole("button", { name: t.users.enable, exact: true }).click();
  await expect(page.getByText(t.users.enabledToast(name))).toBeVisible();
  await expect(row).toContainText(t.users.statuses.active);

  sheet = await open();
  await sheet.getByRole("button", { name: t.users.deleteUser }).click();
  await page
    .getByRole("dialog", { name: t.users.deleteTitle(name) })
    .getByRole("button", { name: t.users.deleteUser })
    .click();
  await expect(page.getByText(t.users.deletedToast(name))).toBeVisible();
  await expect(row).toHaveCount(0);
});

test("a search still being committed when a user is opened does not ask to discard the draft", async ({ page, seed, api: client }) => {
  const { data: user } = await createUser({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} searched`,
      email: `${seed.tag}-searched@example.com`,
      password: `${seed.tag}-password`,
      roles: ["viewer"],
      access: { mode: "all", application_ids: [] },
    },
  });
  // The pause after typing (300 ms) lasts long enough here for the draft to be there first.
  await page.addInitScript(() => {
    const later = window.setTimeout.bind(window);
    window.setTimeout = ((run: () => void, ms?: number) => later(run, ms === 300 ? 2_000 : ms)) as typeof window.setTimeout;
  });
  await page.goto("/admin/users");
  const link = page.getByRole("row", { name: new RegExp(user.email) }).getByRole("link");
  await expect(link).toBeVisible();
  await page.getByRole("searchbox", { name: t.users.searchPlaceholder }).fill(user.email);
  await link.click();
  const name = page.getByRole("dialog", { name: user.name }).getByLabel(t.users.nameLabel, { exact: true });
  await name.fill(`${user.name} draft`);
  expect(page.url()).not.toMatch(/[?&]q=/);

  await expect(page).toHaveURL(/[?&]q=/);
  await expect(page.getByRole("dialog", { name: t.common.discardTitle })).toHaveCount(0);
  await expect(name).toHaveValue(`${user.name} draft`);
  // Leaving with the draft still asks.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: t.common.discardTitle })).toBeVisible();
});

test("your own row says You, and your role and access cannot be changed", async ({ page }) => {
  await page.goto("/admin/users");
  const row = page.getByRole("row").filter({ has: page.getByText(t.users.you, { exact: true }) });
  await expect(row).toBeVisible();
  await expect(row).toContainText(t.users.roles.admin);
  await expect(row).toContainText(t.users.accessModes.all);

  await row.getByRole("link").click();
  const sheet = page.getByRole("dialog").filter({ hasText: t.users.selfLocked });
  await expect(sheet.getByText(t.users.selfLocked)).toBeVisible();
  await expect(sheet.getByRole("radio", { name: t.users.roles.admin })).toBeChecked();
  for (const role of [t.users.roles.admin, t.users.roles.security_engineer, t.users.roles.viewer]) {
    await expect(sheet.getByRole("radio", { name: role })).toBeDisabled();
  }
  await expect(sheet.getByText(t.users.adminsSeeAll)).toBeVisible();
  for (const action of [t.users.resetPassword, t.users.disable, t.users.deleteUser]) {
    await expect(sheet.getByRole("button", { name: action, exact: true })).toHaveCount(0);
  }
});

test("a refusal about a control the form is not showing is said at the form level", async ({ page, seed }) => {
  // The access list is hidden while the user may see every application; the refusal still names it.
  await page.route(/\/api\/v1\/users$/, async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    await route.fulfill({
      status: 400,
      json: { error: "invalid_request", message: "", fields: [{ path: "/access/application_ids/0", code: "invalid", message: "" }] },
    });
  });
  await page.goto("/admin/users?create=true");
  const form = page.getByRole("dialog", { name: t.users.addUser });
  await form.getByLabel(t.users.nameLabel, { exact: true }).fill(`${seed.tag} refused`);
  await form.getByLabel(t.users.emailLabel, { exact: true }).fill(`${seed.tag}-refused@example.com`);
  await form.getByLabel(t.users.initialPassword, { exact: true }).fill(`${seed.tag}-password`);
  await form.getByRole("radio", { name: t.users.accessModes.all }).check();
  await form.getByRole("button", { name: t.users.addUser }).click();
  await expect(form.getByText(t.errors.invalidFields(1))).toBeVisible();
});

test("an open user stays open with its draft when it leaves the filtered list, and reads as not found once deleted", async ({ page, seed, api: client }) => {
  const { data: user } = await createUser({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} filtered`,
      email: `${seed.tag}-filtered@example.com`,
      password: `${seed.tag}-password`,
      roles: ["viewer"],
      access: { mode: "all", application_ids: [] },
    },
  });
  await page.clock.install();
  await page.goto(`/admin/users?status=active&user=${user.id}`);
  const sheet = page.getByRole("dialog", { name: user.name });
  const name = sheet.getByLabel(t.users.nameLabel, { exact: true });
  await name.fill(`${user.name} draft`);

  // Disabled elsewhere: the list shows active users, so the row goes, and the sheet keeps the draft.
  await updateUser({ client, throwOnError: true, path: { userID: user.id }, body: { disabled: true, expected_revision: user.revision } });
  await refetchInBackground(page);
  await expect(page.getByRole("row", { name: new RegExp(user.email) })).toHaveCount(0);
  await expect(sheet).toBeVisible();
  await expect(name).toHaveValue(`${user.name} draft`);

  await deleteUser({ client, throwOnError: true, path: { userID: user.id } });
  await refetchInBackground(page);
  await expect(page.getByRole("dialog").getByText(t.errors.notFound)).toBeVisible();
});
