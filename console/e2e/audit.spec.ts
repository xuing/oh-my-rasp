import { readFile } from "node:fs/promises";
import { expect, t, test } from "./fixtures";

const creation = "application.create";

test("the creation of the seeded application is listed, filterable by action, and opens with its details", async ({ page, seed }) => {
  await page.goto("/admin/audit");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.audit, exact: true })).toBeVisible();

  await page.getByPlaceholder(t.audit.actionPlaceholder).fill(creation);
  await expect(page).toHaveURL(/[?&]action=application\.create/);
  const row = page.getByRole("row").filter({ hasText: seed.application.id });
  await expect(row).toBeVisible();
  // Only the header row lacks the action once the filter has applied.
  await expect(page.getByRole("row").filter({ hasNotText: creation })).toHaveCount(1);

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]entry=/);
  const sheet = page.getByRole("dialog", { name: creation });
  await expect(sheet.getByRole("heading", { name: t.audit.details })).toBeVisible();
  await expect(sheet).toContainText(seed.application.name);
  await expect(sheet).toContainText(seed.application.id);

  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
});

test("the filtered log exports as a CSV file naming the action", async ({ page, seed }) => {
  await page.goto("/admin/audit");
  await page.getByPlaceholder(t.audit.actionPlaceholder).fill(creation);
  await expect(page.getByRole("row").filter({ hasText: seed.application.id })).toBeVisible();

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: t.audit.exportCsv }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/\.csv$/);
  const csv = await readFile(await file.path(), "utf8");
  expect(csv).toContain(creation);
  expect(csv).toContain(seed.application.id);
});
