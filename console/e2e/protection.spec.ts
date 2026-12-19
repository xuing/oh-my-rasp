import { expect, t, test } from "./fixtures";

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

test("a changed setting is saved, survives a reload, and is restored", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/protection`);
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
