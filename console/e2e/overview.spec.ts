import { expect, t, test } from "./fixtures";

test("the attack count and rankings reflect the seeded attack", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.overview, exact: true })).toBeVisible();

  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
  const severities = page.getByRole("list", { name: t.overview.bySeverity });
  await expect(severities.getByRole("listitem").filter({ hasText: t.events.severity.critical })).toContainText("1");
  await expect(page.getByRole("list", { name: t.overview.byHook }).getByRole("link", { name: "sql", exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: t.overview.byAlgorithm }).getByRole("link", { name: "sql_userinput", exact: true })).toBeVisible();
});

test("choosing an environment narrows the view to it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
  const environment = page.getByRole("combobox", { name: t.shell.environment });

  // The seeded agent and its attack are in staging; the application's default environment, production, has none.
  await environment.click();
  await page.getByRole("option", { name: "production", exact: true }).click();
  await expect(page).toHaveURL(/[?&]env=/);
  await expect(page.getByText(t.overview.ofAttacks("0"))).toBeVisible();
  await expect(page.getByText(t.overview.noInstances)).toBeVisible();

  await environment.click();
  await page.getByRole("option", { name: seed.environment.name, exact: true }).click();
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();

  await environment.click();
  await page.getByRole("option", { name: t.shell.allEnvironments, exact: true }).click();
  await expect(page).not.toHaveURL(/[?&]env=/);
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
});
