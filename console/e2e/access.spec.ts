import { createUser } from "../src/api/gen/sdk.gen";
import { adminClient } from "./api";
import { expect, t, test } from "./fixtures";

test.describe("signed in as a viewer", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a viewer sees no administration and cannot create applications", async ({ page, seed }) => {
    const email = `${seed.tag}-viewer@example.com`;
    const password = `${seed.tag}-viewer-password`;
    const { client } = await adminClient();
    await createUser({
      client,
      throwOnError: true,
      body: { name: `${seed.tag} viewer`, email, password, roles: ["viewer"], access: { mode: "selected", application_ids: [seed.application.id] } },
    });

    await page.goto("/login");
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/overview$`));

    const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
    await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();
    for (const hidden of [t.nav.users, t.nav.audit, t.nav.system]) {
      await expect(sidebar.getByRole("link", { name: hidden, exact: true })).toHaveCount(0);
    }

    for (const path of ["/admin/users", "/admin/audit", "/admin/system"]) {
      await page.goto(path);
      await expect(page.getByText(t.notFound.title)).toBeVisible();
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
