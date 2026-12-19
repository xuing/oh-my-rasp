import { expect, t, test } from "./fixtures";

test("the seeded policy is listed with its owner and assignment", async ({ page, seed }) => {
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.policies, exact: true })).toBeVisible();
  const row = page.getByRole("row").filter({ hasText: seed.policy.name });
  await expect(row).toBeVisible();
  await expect(row).toContainText(seed.application.name);
  await expect(row).toContainText("v1");
});

test("a policy is created, gets a rule in the draft editor, and is saved as a new version", async ({ page, seed }) => {
  const name = `${seed.tag} draft policy`;
  const rule = `${seed.tag} block tautology`;
  await page.goto("/policies");

  await page.getByRole("button", { name: t.policies.create }).click();
  const create = page.getByRole("dialog", { name: t.policies.create });
  await create.getByLabel(t.policies.name, { exact: true }).fill(name);
  await create.getByRole("combobox", { name: t.policies.owner }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await create.getByRole("button", { name: t.policies.create }).click();

  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
  await expect(page.getByRole("heading", { name: t.policies.version(1) })).toBeVisible();

  await page.getByRole("button", { name: t.policies.editRules }).click();
  await expect(page.getByRole("heading", { name: t.policies.draftOf(1) })).toBeVisible();
  await page.getByRole("button", { name: t.policies.addRule }).click();
  const sheet = page.getByRole("dialog", { name: t.policies.newRule });
  await sheet.getByLabel(t.policies.name, { exact: true }).fill(rule);
  await sheet.getByRole("combobox", { name: t.policies.hook }).click();
  await page.getByRole("option", { name: "sql", exact: true }).click();
  await sheet.getByRole("combobox", { name: t.policies.algorithm }).click();
  await page.getByRole("option", { name: "sql_userinput", exact: true }).click();
  await sheet.getByLabel(t.policies.expression, { exact: true }).fill("' OR '1'='1");
  await sheet.getByRole("button", { name: t.policies.apply }).click();
  await expect(sheet).toBeHidden();

  await expect(page.getByRole("row").filter({ hasText: rule })).toBeVisible();
  await expect(page.getByText(t.policies.added(1))).toBeVisible();

  // Escape asks before an edit that was not applied is thrown away, and keeping it keeps the sheet as it was.
  await page.getByRole("row").filter({ hasText: rule }).click();
  const editing = page.getByRole("dialog", { name: t.policies.editRule });
  await editing.getByLabel(t.policies.name, { exact: true }).fill(`${rule} renamed`);
  await page.keyboard.press("Escape");
  const discard = page.getByRole("dialog", { name: t.common.discardTitle });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: t.common.cancel }).click();
  await expect(editing.getByLabel(t.policies.name, { exact: true })).toHaveValue(`${rule} renamed`);
  await page.keyboard.press("Escape");
  await discard.getByRole("button", { name: t.common.discard }).click();
  await expect(editing).toBeHidden();
  await expect(page.getByRole("row").filter({ hasText: `${rule} renamed` })).toHaveCount(0);
  await expect(page.getByText(t.policies.allValid)).toBeVisible();

  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });
  await expect(saveVersion).toBeEnabled();
  await saveVersion.click();
  const save = page.getByRole("dialog", { name: t.policies.saveTitle });
  await save.getByLabel(t.policies.note, { exact: true }).fill("Added by the live suite");
  await save.getByRole("button", { name: t.policies.saveVersion }).click();

  await expect(page.getByText(t.policies.saved(name, 2))).toBeVisible();
  await expect(page.getByRole("heading", { name: t.policies.version(2) })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: rule })).toBeVisible();
});
