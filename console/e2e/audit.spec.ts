import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { listAuditLogs } from "../src/api/gen/sdk.gen";
import { expect, t, test } from "./fixtures";

const creation = "application.create";
const created = t.audit.actions[creation];

async function showOnly(page: Page, action: string) {
  await page.getByRole("button", { name: t.audit.action, exact: true }).click();
  await page.getByRole("option", { name: action, exact: true }).click();
}

test("the log says in words who created the seeded application, filters by action, and opens an entry with its details", async ({ page, seed }) => {
  await page.goto("/admin/audit");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.audit, exact: true })).toBeVisible();

  await showOnly(page, created);
  await expect(page).toHaveURL(/[?&]action=application\.create/);
  const row = page.getByRole("row").filter({ hasText: seed.application.id });
  await expect(row).toContainText(created);
  await expect(row).toContainText(seed.application.name);
  // Only the header row lacks the action once the filter has applied.
  await expect(page.getByRole("row").filter({ hasNotText: created })).toHaveCount(1);

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]entry=/);
  const sheet = page.getByRole("dialog", { name: created });
  await expect(sheet.getByRole("heading", { name: t.audit.details })).toBeVisible();
  await expect(sheet).toContainText(seed.application.name);
  await expect(sheet).toContainText(creation);
  await expect(sheet).toContainText(seed.application.id);

  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
});

test("the filtered log exports as a CSV file naming the action", async ({ page, seed }) => {
  await page.goto("/admin/audit");
  await showOnly(page, created);
  // The person exports what the list shows once it has applied the filter.
  await expect(page.getByRole("row").filter({ hasText: t.audit.actions["policy.create"] })).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: seed.application.id })).toBeVisible();

  const download = page.waitForEvent("download");
  const request = page.waitForRequest((sent) => new URL(sent.url()).pathname === "/api/v1/audit-logs/export");
  await page.getByRole("button", { name: t.audit.exportCsv }).click();
  expect(new URL((await request).url()).searchParams.get("action")).toBe(creation);
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/\.csv$/);
  const csv = await readFile(await file.path(), "utf8");
  expect(csv).toContain(creation);
  expect(csv).toContain(seed.application.id);
  // The seed also created a policy; an unfiltered export would hold that entry.
  expect(csv).not.toContain("policy.create");
  await expect(page.getByText(t.audit.exportTruncated)).toHaveCount(0);
});

test("an export pressed right after typing a target holds that target only", async ({ page, seed }) => {
  await page.goto("/admin/audit");
  await expect(page.getByRole("row").nth(1)).toBeVisible();
  await page.getByRole("searchbox", { name: t.audit.resourceFilter }).fill(seed.application.id);
  const request = page.waitForRequest((sent) => new URL(sent.url()).pathname === "/api/v1/audit-logs/export");
  await page.getByRole("button", { name: t.audit.exportCsv }).click({ delay: 60 }); // as long as a press takes
  expect(new URL((await request).url()).searchParams.get("resource")).toBe(seed.application.id);
});

test("an export that reached the limit still downloads and says the older entries are not in it", async ({ page }) => {
  await page.route(/\/api\/v1\/audit-logs\/export/, (route) =>
    route.fulfill({ status: 200, headers: { "Content-Type": "text/csv", "X-Truncated": "true" }, body: "id,created_at\n" }),
  );
  await page.goto("/admin/audit");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: t.audit.exportCsv }).click();
  await download;
  await expect(page.getByText(t.audit.exportTruncated)).toBeVisible();
});

test("a link to an entry opens it when the list on screen does not hold it, and an unknown entry says so", async ({ page, seed, api }) => {
  const { data } = await listAuditLogs({ client: api, query: { action: creation, resource: seed.application.id }, throwOnError: true });
  const [entry] = data.items;
  if (!entry) throw new Error("the seeded application's creation is not in the audit log");

  // The filter matches nothing, so the sheet can only have read the entry by its id.
  await page.goto(`/admin/audit?action=no.such.action&entry=${entry.id}`);
  await expect(page.getByText(t.audit.filteredTitle)).toBeVisible();
  const sheet = page.getByRole("dialog", { name: created });
  await expect(sheet).toContainText(seed.application.id);

  await page.goto("/admin/audit?entry=no_such_entry");
  await expect(page.getByRole("dialog", { name: t.audit.entry }).getByText(t.errors.notFound)).toBeVisible();
});
