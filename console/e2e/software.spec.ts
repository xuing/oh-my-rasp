import { readFile } from "node:fs/promises";
import { expect, t, test } from "./fixtures";

test("a vulnerable dependency shows its risk, and its sheet shows the advisory and the fix", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/software`);
  const row = page.getByRole("row").filter({ hasText: seed.dependency.name });
  await expect(row).toBeVisible();
  await expect(row.getByText(t.software.kev, { exact: true })).toBeVisible();
  await expect(row.getByText(t.events.severity.critical)).toBeVisible();
  await expect(row).toContainText(t.software.vulnerabilityCount(1, "1"));

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]dependency=/);
  const sheet = page.getByRole("dialog", { name: seed.dependency.name });
  await expect(sheet.getByRole("link", { name: t.software.openAdvisory(seed.dependency.vulnerability) })).toBeVisible();
  await expect(sheet.getByText(seed.dependency.fixedVersion, { exact: true })).toBeVisible();
  await expect(sheet.getByText(t.software.kev, { exact: true })).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
  await expect(page).not.toHaveURL(/[?&]dependency=/);
});

test("the dependency list exports as a CSV file", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/software`);
  await expect(page.getByRole("row").filter({ hasText: seed.dependency.name })).toBeVisible();
  const exportCsv = page.getByRole("button", { name: t.software.exportCsv });
  await expect(exportCsv).toBeEnabled();

  const download = page.waitForEvent("download");
  await exportCsv.click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/dependencies.*\.csv$/);
  const csv = await readFile(await file.path(), "utf8");
  expect(csv).toContain(seed.dependency.name);
});

test("the baseline lists a check once and opens it to how it is fixed and the host it failed on", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/software`);
  await page.getByRole("radio", { name: t.software.baseline }).click();
  await expect(page).toHaveURL(/[?&]view=baseline/);

  const row = page.getByRole("row").filter({ hasText: seed.finding.title });
  await expect(row).toBeVisible();
  await expect(row.getByText(t.software.counts.failed(1, "1"))).toBeVisible();

  await row.getByRole("link").click();
  const sheet = page.getByRole("dialog", { name: seed.finding.title });
  await expect(sheet.getByRole("heading", { name: t.software.remediation })).toBeVisible();
  const host = sheet.getByRole("list", { name: t.software.checkedOn }).getByRole("listitem").filter({ hasText: seed.agent.hostname });
  await expect(host.getByText(t.software.statuses.failed)).toBeVisible();
});
