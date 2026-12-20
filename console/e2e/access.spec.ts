import { createUser } from "../src/api/gen/sdk.gen";
import { expect, t, test } from "./fixtures";

test.describe("signed in as a viewer", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a viewer sees no administration and cannot create applications", async ({ page, seed, api: client }) => {
    const email = `${seed.tag}-viewer@example.com`;
    const password = `${seed.tag}-viewer-password`;
    await createUser({
      client,
      throwOnError: true,
      body: { name: `${seed.tag} viewer`, email, password, roles: ["viewer"], access: { mode: "selected", application_ids: [seed.application.id] } },
    });

    await page.goto("/login");
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/overview$`));

    const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
    await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();
    for (const hidden of [t.nav.users, t.nav.audit, t.nav.system]) {
      await expect(sidebar.getByRole("link", { name: hidden, exact: true })).toHaveCount(0);
    }

    // A page outside the viewer's reach reads as not found, with the navigation still there to go elsewhere.
    for (const path of ["/admin/users", "/admin/audit", "/admin/system"]) {
      await page.goto(path);
      await expect(page.getByText(t.notFound.title)).toBeVisible();
      await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();
    }

    await page.goto("/applications");
    await expect(page.getByRole("row").filter({ hasText: seed.application.name })).toBeVisible();
    await expect(page.getByRole("button", { name: t.applications.create })).toHaveCount(0);

    // A URL cannot open what the page's buttons do not offer.
    await page.goto("/policies?create=true");
    await expect(page.getByRole("heading", { level: 1, name: t.nav.policies })).toBeVisible();
    await expect(page.getByRole("dialog", { name: t.policies.create })).toHaveCount(0);
    await page.goto("/alerts?create=true");
    await expect(page.getByRole("heading", { level: 1, name: t.nav.alerts })).toBeVisible();
    await expect(page.getByRole("dialog", { name: t.alerts.newRule })).toHaveCount(0);
  });
});

test("a caller who may not read analytics or policies enters applications where they may, and sees no policy panel", async ({ page, seed }) => {
  // No built-in role reads less than every page, so the capabilities are narrowed where the console learns them.
  await page.route(/\/api\/v1\/me$/, async (route) => {
    const response = await route.fetch();
    const me = await response.json();
    me.capabilities = me.capabilities.filter((capability: string) => capability !== "analytics:read" && capability !== "policies:read");
    await route.fulfill({ response, json: me });
  });
  await page.goto("/applications");
  await page.getByRole("row").filter({ hasText: seed.application.name }).getByRole("link").first().click();
  await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/threats$`));

  await page.goto(`/apps/${seed.application.id}/protection`);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.protection, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: t.protection.policy, exact: true })).toHaveCount(0);
});

test("a caller who may create applications but not read instances opens a new one where they may, and sees fleet status as text", async ({ page, seed }) => {
  await page.route(/\/api\/v1\/me$/, async (route) => {
    const response = await route.fetch();
    const me = await response.json();
    me.capabilities = me.capabilities.filter((capability: string) => capability !== "agents:read");
    await route.fulfill({ response, json: me });
  });
  await page.goto("/applications");
  const name = `${seed.tag} opened without instances`;
  await page.getByRole("button", { name: t.applications.create }).click();
  const form = page.getByRole("dialog", { name: t.applications.create });
  await form.getByLabel(t.applications.name, { exact: true }).fill(name);
  await form.getByRole("button", { name: t.common.create, exact: true }).click();
  await page
    .getByRole("dialog", { name: t.applications.createdTitle(name) })
    .getByRole("button", { name: t.applications.openApplication })
    .click();

  await expect(page).toHaveURL(/\/apps\/[^/]+\/overview$/);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.overview, exact: true })).toBeVisible();
  await expect(page.getByText(t.shell.fleetNone)).toBeVisible();
  await expect(page.getByRole("link", { name: new RegExp(t.shell.instancesLink) })).toHaveCount(0);
});
