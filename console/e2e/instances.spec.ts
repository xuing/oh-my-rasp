import { expect, t, test } from "./fixtures";

test("the seeded host is listed online with its version and policy", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/instances`);
  const row = page.getByRole("row").filter({ hasText: seed.agent.hostname });
  await expect(row).toBeVisible();
  await expect(row.getByText(t.agents.status.online)).toBeVisible();
  await expect(row).toContainText("1.0.0");
  await expect(row).toContainText(seed.environment.name);
  await expect(row).toContainText(seed.policy.name);
});

test("an instance opens from the keyboard, and its alias shows in the list", async ({ page, seed }) => {
  const alias = `${seed.tag}-alias`;
  await page.goto(`/apps/${seed.application.id}/instances`);
  const row = page.getByRole("row").filter({ hasText: seed.agent.hostname });

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]agent=/);
  const sheet = page.getByRole("dialog", { name: seed.agent.hostname });
  await expect(sheet).toContainText(t.instances.hostname);
  await expect(sheet).toContainText(seed.policy.name);

  const rename = async (value: string) => {
    await page.getByRole("button", { name: t.instances.rename }).click();
    const dialog = page.getByRole("dialog", { name: t.instances.rename });
    await dialog.getByLabel(t.instances.alias).fill(value);
    await dialog.getByRole("button", { name: t.common.save, exact: true }).click();
    await expect(dialog).toBeHidden();
  };

  // A cancelled rename leaves nothing behind for the next one.
  await page.getByRole("button", { name: t.instances.rename }).click();
  let renaming = page.getByRole("dialog", { name: t.instances.rename });
  await renaming.getByLabel(t.instances.alias).fill(`${seed.tag}-discarded`);
  await renaming.getByRole("button", { name: t.common.cancel }).click();
  await expect(renaming).toBeHidden();
  await page.getByRole("button", { name: t.instances.rename }).click();
  renaming = page.getByRole("dialog", { name: t.instances.rename });
  await expect(renaming.getByLabel(t.instances.alias)).toHaveValue("");
  await renaming.getByRole("button", { name: t.common.cancel }).click();

  await rename(alias);
  await expect(page.getByText(t.instances.renamed(seed.agent.hostname, alias))).toBeVisible();
  await expect(page.getByRole("dialog", { name: alias })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page).not.toHaveURL(/[?&]agent=/);
  const renamed = page.getByRole("row").filter({ hasText: alias });
  await expect(renamed).toBeVisible();
  await expect(renamed).toContainText(seed.agent.hostname);

  // Put the seeded host back as it was.
  await renamed.getByRole("link").click();
  await rename("");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("row").filter({ hasText: alias })).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: seed.agent.hostname })).toBeVisible();
});

test("an environment the application does not have is not found, never the whole application", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/instances?env=${seed.tag}-missing`);
  await expect(page.getByText(t.notFound.title)).toBeVisible();
  await expect(page.getByRole("table")).toHaveCount(0);
});
