import { createClient, createConfig } from "../src/api/gen/client";
import { createUser, deleteUser, logout } from "../src/api/gen/sdk.gen";
import { adminClient } from "./api";
import { adminCredentials, baseURL } from "./env";
import { expect, t, test } from "./fixtures";

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a protected link asks for sign-in, refuses a wrong password, then opens where it pointed", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/threats`);
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();

    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(`${password}-wrong`);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page.getByText(t.errors.invalidCredentials)).toBeVisible();

    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/threats`));
    await expect(page.getByRole("heading", { name: t.nav.threats })).toBeVisible();
  });
});

test.describe("signed in through the form", () => {
  // Its own session: signing out revokes the token, and the stored admin token is shared by every other test.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("signing out returns to the sign-in page and forgets the session", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/overview`);
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page.getByRole("heading", { name: t.nav.overview })).toBeVisible();

    await page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) }).click();
    await page.getByRole("menuitem", { name: t.auth.signOut }).click();
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
    await page.goto(`/apps/${seed.application.id}/overview`);
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
  });
});

test.describe("a session the server no longer accepts", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a revoked stored token sends the next visit to sign-in, and signing in returns there", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    const target = `/apps/${seed.application.id}/threats`;
    await page.goto(target);
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page.getByRole("heading", { name: t.nav.threats })).toBeVisible();

    const token = await page.evaluate(() => (JSON.parse(localStorage.getItem("ohmyrasp.session") ?? "{}") as { token?: string }).token);
    expect(token).toBeTruthy();
    const revoked = await logout({ client: createClient(createConfig({ baseUrl: baseURL, auth: () => token })) });
    expect(revoked.response?.ok).toBe(true);

    await page.reload();
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page).toHaveURL(new RegExp(target));
  });

  test("the previous console's stored token is removed on load", async ({ page }) => {
    await page.goto("/login");
    await page.evaluate(() => localStorage.setItem("ohmyrasp.console.session", JSON.stringify({ token: "legacy" })));
    await page.reload();
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
    expect(await page.evaluate(() => localStorage.getItem("ohmyrasp.console.session"))).toBeNull();
  });
});

test("signing in as someone else in another tab reloads this one as them", async ({ page, seed }) => {
  const { client } = await adminClient();
  const other = { name: `${seed.tag} second tab`, email: `${seed.tag}-second-tab@example.com`, password: `${seed.tag}-second-tab-password` };
  const { data: created } = await createUser({
    client,
    body: { ...other, roles: ["viewer"], access: { mode: "all", application_ids: [] } },
    throwOnError: true,
  });
  try {
    await page.goto(`/apps/${seed.application.id}/overview`);
    await expect(page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) })).not.toHaveAccessibleName(t.shell.signedInAs(other.name));

    const second = await page.context().newPage();
    await second.goto("/login");
    await second.evaluate(() => localStorage.removeItem("ohmyrasp.session"));
    await second.reload();
    await second.getByLabel(t.auth.email).fill(other.email);
    await second.getByLabel(t.auth.password).fill(other.password);
    await second.getByRole("button", { name: t.auth.signIn }).click();

    await expect(page.getByRole("button", { name: t.shell.signedInAs(other.name) })).toBeVisible();
    await second.close();
  } finally {
    await deleteUser({ client, path: { userID: created.id } });
  }
});
