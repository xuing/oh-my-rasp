import { zCleanupOperationalDataResponse } from "../src/api/gen/zod.gen";
import { contract, expect, t, test } from "./fixtures";

/** A day as a date input holds it, in the browser's time zone, `offset` days from today. */
function day(offset: number) {
  const date = new Date();
  date.setDate(date.getDate() + offset);
  return date.toLocaleDateString("en-CA");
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
  // The preview is answered here with known counts: the seeded rows are newer than any day the panel accepts, and a
  // delete is never sent, so the suite proves the guard without depending on what an older run left behind.
  const requests: { dry_run: boolean; application_id?: string; before: string }[] = [];
  await page.route(/\/api\/v1\/maintenance\/cleanup$/, async (route) => {
    const body = route.request().postDataJSON() as (typeof requests)[number];
    requests.push(body);
    if (!body.dry_run) return route.abort();
    await route.fulfill({
      json: contract(zCleanupOperationalDataResponse, {
        dry_run: true,
        before: body.before,
        application_id: body.application_id,
        counts: { events: 12, dependencies: 3, baseline_findings: 2, alert_deliveries: 0, cascaded_alert_deliveries: 4 },
        outcomes: { postgres: "skipped", analytics: "skipped" },
      }),
    });
  });

  await page.goto("/admin/system");
  await page.getByLabel(t.system.cutoff).fill(day(0));
  await page.getByRole("radio", { name: t.system.scopes.application }).click();
  await page.getByRole("combobox", { name: t.system.scopes.application }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await page.getByRole("button", { name: t.system.preview, exact: true }).click();

  await expect(page.getByRole("heading", { level: 3, name: t.system.wouldDelete })).toBeVisible();
  for (const rows of [t.system.classes.events, t.system.classes.dependencies, t.system.classes.baseline_findings]) {
    await expect(page.getByRole("term").filter({ hasText: rows })).toBeVisible();
  }
  expect(requests).toEqual([expect.objectContaining({ dry_run: true, application_id: seed.application.id })]);

  await page.getByRole("button", { name: t.system.applyDelete, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: t.system.confirmTitle });
  const confirm = dialog.getByRole("button", { name: t.system.applyDelete, exact: true });
  await expect(confirm).toBeDisabled();
  const phrase = dialog.getByLabel(t.common.typeToConfirm("DELETE"));
  await phrase.fill("delete");
  await expect(confirm).toBeDisabled();
  await phrase.fill("DELETE");
  await expect(confirm).toBeEnabled();

  await dialog.getByRole("button", { name: t.common.cancel }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(t.system.deletedToast)).toHaveCount(0);
  expect(requests.filter((request) => !request.dry_run)).toEqual([]);
});

test("a cutoff after today, or none, cannot be previewed and says why", async ({ page }) => {
  await page.goto("/admin/system");
  const cutoff = page.getByLabel(t.system.cutoff);
  const preview = page.getByRole("button", { name: t.system.preview, exact: true });
  await expect(preview).toBeEnabled();

  await cutoff.fill(day(1));
  await expect(preview).toBeDisabled();
  await expect(cutoff).toHaveAccessibleDescription(t.system.cutoffInvalid);

  await cutoff.fill("");
  await expect(preview).toBeDisabled();
  await cutoff.fill(day(-1));
  await expect(preview).toBeEnabled();
});
