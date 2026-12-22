import { createApplication } from "../src/api/gen/sdk.gen";
import { zCleanupOperationalDataResponse } from "../src/api/gen/zod.gen";
import { agentClient } from "./agent";
import { contract, expect, expectServerError, t, test } from "./fixtures";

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

test("old data of one application is previewed, then deleted once its phrase is typed, and is gone", async ({ page, seed, api: client }) => {
  // An application of its own, so the cleanup can take nothing another test or person reads.
  const { data: created } = await createApplication({ client, throwOnError: true, body: { name: `${seed.tag} cleanup` } });
  const app = created.application;
  const agent = agentClient(app.id, created.secret);
  const environment = app.environments[0]!;
  const instance = await agent.register({ environment_id: environment.id, hostname: `${seed.tag}-cleanup-host`, runtime: "java", version: "1.0.0" });
  const attack = {
    application_id: app.id,
    environment_id: environment.id,
    agent_id: instance.id,
    hook: "sql",
    algorithm: "sql_userinput",
    severity: "high",
  } as const;
  await agent.attack({ ...attack, message: "Recent attack" });
  await agent.attack({ ...attack, message: "Old attack", occurred_at: new Date(Date.now() - 2 * 24 * 60 * 60_000).toISOString() });

  await page.goto("/admin/system");
  await page.getByLabel(t.system.cutoff).fill(day(-1));
  await page.getByRole("radio", { name: t.system.scopes.application }).click();
  await page.getByRole("combobox", { name: t.system.scopes.application }).click();
  await page.getByRole("option", { name: app.name, exact: true }).click();
  await page.getByRole("button", { name: t.system.preview, exact: true }).click();
  await expect(page.getByRole("heading", { level: 3, name: t.system.wouldDelete })).toBeVisible();
  await expect(page.getByRole("term")).toContainText([t.system.classes.events]);

  const open = page.getByRole("button", { name: t.system.applyDelete, exact: true });
  await open.click();
  const dialog = page.getByRole("dialog", { name: t.system.confirmTitle });
  await expect(dialog).toContainText(t.system.confirmRows(1, "1"));
  await dialog.getByRole("button", { name: t.common.cancel }).click();
  await expect(dialog).toBeHidden();

  await open.click();
  const confirm = dialog.getByRole("button", { name: t.system.applyDelete, exact: true });
  const phrase = dialog.getByLabel(t.common.typeToConfirm("DELETE"));
  await expect(confirm).toBeDisabled();
  await phrase.fill("delete");
  await expect(confirm).toBeDisabled();
  await phrase.fill("DELETE");
  await confirm.click();
  await expect(page.getByText(t.system.deletedToast)).toBeVisible();
  await expect(page.getByRole("heading", { level: 3, name: t.system.deleted, exact: true })).toBeVisible();

  await page.goto(`/apps/${app.id}/threats`);
  await expect(page.getByRole("row").filter({ hasText: "Recent attack" })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "Old attack" })).toHaveCount(0);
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

test("only the latest preview can be acted on: not while the next one runs, fails or finds nothing", async ({ page }) => {
  // Answered here, so nothing is deleted whatever the console does.
  const report = (events: number) =>
    contract(zCleanupOperationalDataResponse, {
      dry_run: true,
      before: new Date().toISOString(),
      counts: { events, dependencies: 0, baseline_findings: 0, alert_deliveries: 0, cascaded_alert_deliveries: 0 },
      outcomes: { postgres: "skipped", analytics: "skipped" },
    });
  let answer: () => Promise<{ status?: number; json: unknown }> = async () => ({ json: report(3) });
  await page.route("**/api/v1/maintenance/cleanup", async (route) => route.fulfill(await answer()));
  expectServerError(page, (response) => response.status() === 503 && response.url().endsWith("/maintenance/cleanup"));
  await page.goto("/admin/system");
  const preview = page.getByRole("button", { name: t.system.preview, exact: true });
  const remove = page.getByRole("button", { name: t.system.applyDelete, exact: true });
  await expect(remove).toBeDisabled();
  await preview.click();
  await expect(remove).toBeEnabled();

  let fail = () => {};
  answer = () => new Promise((resolve) => (fail = () => resolve({ status: 503, json: { error: "unavailable", message: "Try again." } })));
  await preview.click();
  await expect(remove).toBeDisabled();
  await expect(page.getByRole("heading", { level: 3, name: t.system.wouldDelete })).toHaveCount(0);
  fail();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(remove).toBeDisabled();

  answer = async () => ({ json: report(0) });
  await preview.click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(preview).toBeEnabled();
  await expect(remove).toBeDisabled();
});
