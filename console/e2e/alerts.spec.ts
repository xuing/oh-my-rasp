import { expect, t, test } from "./fixtures";

test("a rule for one application is created, tested, paused and deleted", async ({ page, seed }) => {
  const name = `${seed.tag} severe attacks`;
  await page.goto("/alerts");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.alerts, exact: true })).toBeVisible();

  await page.getByRole("button", { name: t.alerts.newRule }).click();
  const sheet = page.getByRole("dialog", { name: t.alerts.newRule });
  await sheet.getByLabel(t.alerts.nameLabel, { exact: true }).fill(name);
  await sheet.getByRole("combobox", { name: t.alerts.scope }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await sheet.getByRole("combobox", { name: t.alerts.conditionControl.value(1) }).click();
  await page.getByRole("option", { name: t.events.severity.high, exact: true }).click();
  await sheet.getByLabel(t.alerts.target, { exact: true }).fill("https://example.invalid/hook");

  await sheet.getByRole("button", { name: t.alerts.sendTest }).click();
  // Nothing answers at an .invalid address, so the test send reports that it was not delivered, and why.
  await expect(sheet.getByText(t.alerts.testFailed("").trim())).toBeVisible();
  // The outcome speaks for the target it was sent to: another target hides it, the tested one shows it again.
  await sheet.getByLabel(t.alerts.target, { exact: true }).fill("https://example.invalid/other");
  await expect(sheet.getByText(t.alerts.testFailed("").trim())).toHaveCount(0);
  await sheet.getByLabel(t.alerts.target, { exact: true }).fill("https://example.invalid/hook");
  await expect(sheet.getByText(t.alerts.testFailed("").trim())).toBeVisible();

  await sheet.getByRole("button", { name: t.alerts.newRule }).click();
  await expect(page.getByText(t.alerts.created(name))).toBeVisible();
  await expect(sheet).toBeHidden();

  const row = page.getByRole("row").filter({ hasText: name });
  await expect(row).toContainText(seed.application.name);
  await expect(row).toContainText(`${t.alerts.conditionField.severity} ${t.alerts.operators.at_least} ${t.events.severity.high}`);

  const enabled = row.getByRole("switch", { name: `${t.alerts.enabled}: ${name}` });
  await expect(enabled).toBeChecked();
  await enabled.click();
  await expect(page.getByText(t.alerts.pausedToast(name))).toBeVisible();
  await expect(enabled).not.toBeChecked();

  // Removing the last condition is an edit like any other: the request says the list is now empty.
  await row.getByRole("link").click();
  const opened = page.getByRole("dialog", { name });
  await opened.getByRole("button", { name: t.alerts.removeCondition }).click();
  const patch = page.waitForRequest((request) => request.method() === "PATCH" && request.url().includes("/alert-rules/"));
  await opened.getByRole("button", { name: t.common.saveChanges }).click();
  expect((await patch).postDataJSON()).toEqual({ conditions: [] });
  await expect(page.getByText(t.alerts.saved(name))).toBeVisible();
  await expect(row).not.toContainText(t.alerts.operators.at_least);

  await row.getByRole("link").click();
  await opened.getByRole("button", { name: t.alerts.deleteRule }).click();
  const confirm = page.getByRole("dialog", { name: t.alerts.deleteTitle(name) });
  await confirm.getByRole("button", { name: t.alerts.deleteRule }).click();
  await expect(page.getByText(t.alerts.deleted(name))).toBeVisible();
  await expect(row).toHaveCount(0);
});
