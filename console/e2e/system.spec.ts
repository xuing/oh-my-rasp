import { expect, t, test } from "./fixtures";

/** The day after today in the browser's time zone, as a date input holds it: the preview then reaches everything recorded today. */
function tomorrow() {
  const day = new Date();
  day.setDate(day.getDate() + 1);
  return day.toLocaleDateString("en-CA");
}

test("the settings and the running version are shown", async ({ page }) => {
  await page.goto("/admin/system");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.system, exact: true })).toBeVisible();
  await expect(page.getByLabel(t.system.publicUrl)).toBeVisible();
  await expect(page.getByLabel(t.system.minimumVersion)).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: t.system.version, exact: true })).toBeVisible();
  await expect(page.getByRole("term").filter({ hasText: t.system.commit })).toBeVisible();
});

test("a cleanup preview for one application reports rows, and deleting asks for the phrase and can be cancelled", async ({ page, seed }) => {
  await page.goto("/admin/system");
  await page.getByLabel(t.system.cutoff).fill(tomorrow());
  await page.getByRole("radio", { name: t.system.scopes.application }).click();
  await page.getByRole("combobox", { name: t.system.scopes.application }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await page.getByRole("button", { name: t.system.preview, exact: true }).click();

  await expect(page.getByRole("heading", { level: 3, name: t.system.wouldDelete })).toBeVisible();
  for (const rows of [t.system.classes.events, t.system.classes.dependencies, t.system.classes.baseline_findings]) {
    await expect(page.getByRole("term").filter({ hasText: rows })).toBeVisible();
  }

  await page.getByRole("button", { name: t.system.applyDelete, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: t.system.confirmTitle });
  const confirm = dialog.getByRole("button", { name: t.system.applyDelete, exact: true });
  await expect(confirm).toBeDisabled();
  const phrase = dialog.getByLabel(t.common.typeToConfirm("DELETE"));
  await phrase.fill("delete");
  await expect(confirm).toBeDisabled();
  await phrase.fill("DELETE");
  await expect(confirm).toBeEnabled();

  // Never apply: the suite only proves the guard, then backs out.
  await dialog.getByRole("button", { name: t.common.cancel }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(t.system.deletedToast)).toHaveCount(0);
});
