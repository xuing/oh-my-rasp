import type { Page } from "@playwright/test";
import { createClient, createConfig } from "../src/api/gen/client";
import { createUser, logout } from "../src/api/gen/sdk.gen";
import { signOut } from "./api";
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
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    // The rejection belongs to the password: announced on it, focused, and gone once it is retyped.
    await expect(page.getByLabel(t.auth.password)).toHaveAccessibleDescription(t.errors.invalidCredentials);
    await expect(page.getByLabel(t.auth.password)).toBeFocused();

    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/threats`));
    await expect(page.getByRole("heading", { name: t.nav.threats })).toBeVisible();
  });

  test("an empty password and one longer than the contract allows are each refused for what they are, before sending", async ({ page }) => {
    const signIns: string[] = [];
    page.on("request", (request) => request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/auth/login" && signIns.push(request.url()));
    await page.goto("/login");
    await page.getByLabel(t.auth.email).fill("someone@example.com");
    const password = page.getByLabel(t.auth.password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    await expect(password).toHaveAccessibleDescription(t.auth.passwordRequired);
    await password.fill("x".repeat(73));
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    await expect(password).toHaveAccessibleDescription(t.validation.atMost(72));
    expect(signIns).toEqual([]);
  });
});

test.describe("signed in through the form", () => {
  // Its own session: signing out revokes the token, and the stored admin token is shared by every other test.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("signing out asks about unsaved edits first, then returns to sign-in and forgets the session", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/settings`);
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    const description = page.getByLabel(t.applications.descriptionLabel);
    await description.fill(`${seed.tag} unsaved`);

    const signOut = async () => {
      await page.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
      await page.getByRole("menuitem", { name: t.auth.signOut }).click();
    };
    // Staying keeps the edit and the session: nothing has been revoked yet.
    await signOut();
    const ask = page.getByRole("dialog", { name: t.common.discardTitle });
    await ask.getByRole("button", { name: t.common.cancel }).click();
    await expect(description).toHaveValue(`${seed.tag} unsaved`);
    await page.reload();
    await expect(page.getByRole("heading", { level: 1, name: t.nav.appSettings })).toBeVisible();

    await description.fill(`${seed.tag} unsaved`);
    await signOut();
    await ask.getByRole("button", { name: t.common.discard }).click();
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
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    await expect(page.getByRole("heading", { name: t.nav.threats })).toBeVisible();

    const token = await page.evaluate(() => (JSON.parse(localStorage.getItem("ohmyrasp.session") ?? "{}") as { token?: string }).token);
    expect(token).toBeTruthy();
    const revoked = await logout({ client: createClient(createConfig({ baseUrl: baseURL, auth: () => token })) });
    expect(revoked.response?.ok).toBe(true);

    await page.reload();
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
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

test.describe("two tabs of one browser", () => {
  // Both tabs start signed out, so each shows its sign-in form; the stored admin session is not shared with them.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("someone else signing in from another tab replaces this one at once, unsaved edits and all, without a prompt", async ({ page, seed, api }) => {
    const other = { name: `${seed.tag} second tab`, email: `${seed.tag}-second-tab@example.com`, password: `${seed.tag}-second-tab-password` };
    await createUser({ client: api, throwOnError: true, body: { ...other, roles: ["viewer"], access: { mode: "all", application_ids: [] } } });

    const admin = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/settings`);
    await page.getByLabel(t.auth.email).fill(admin.email);
    await page.getByLabel(t.auth.password).fill(admin.password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    const adminToken = await page.evaluate(() => (JSON.parse(localStorage.getItem("ohmyrasp.session") ?? "{}") as { token?: string }).token);
    let second: Page | undefined;
    try {
      const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
      await expect(sidebar.getByRole("link", { name: t.nav.users, exact: true })).toBeVisible();
      const description = page.getByLabel(t.applications.descriptionLabel);
      await description.fill(`${seed.tag} unsaved`);
      // A prompt here (the unsaved-edits unload prompt) is the failure: dismissing it would keep the previous person's page.
      const prompts: string[] = [];
      page.on("dialog", (dialog) => {
        prompts.push(dialog.type());
        void dialog.dismiss();
      });

      // In a second tab the admin signs out and someone else signs in, while this tab holds the admin's draft.
      second = await page.context().newPage();
      await second.goto("/");
      await second.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
      await second.getByRole("menuitem", { name: t.auth.signOut }).click();
      await second.getByLabel(t.auth.email).fill(other.email);
      await second.getByLabel(t.auth.password).fill(other.password);
      await second.getByRole("button", { name: t.auth.signIn, exact: true }).click();

      await expect(page.getByRole("button", { name: `${t.shell.account} ${other.name}` })).toBeVisible();
      await expect(page.getByLabel(t.applications.descriptionLabel)).not.toHaveValue(`${seed.tag} unsaved`);
      await expect(sidebar.getByRole("link", { name: t.nav.users, exact: true })).toHaveCount(0);
      expect(prompts).toEqual([]);
    } finally {
      // Ends the admin session this test opened if the test failed before the second tab signed it out.
      if (adminToken) await signOut(adminToken);
      await second?.close();
    }
  });
});
