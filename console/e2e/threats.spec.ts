import { zExportEventCaseResponse } from "../src/api/gen/zod.gen";
import { contract, expect, t, test } from "./fixtures";

test("an attack opens from the keyboard, shows what the agent reported, and closes back to its row", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(row).toBeVisible();

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]event=/);
  const sheet = page.getByRole("dialog");
  await expect(sheet).toContainText(seed.attack.message);
  // The policy that judged it, at the version it ran: the link names both and opens that version.
  const policy = sheet.getByRole("link", { name: `${seed.policy.id} · v1` });
  await expect(policy).toHaveAttribute("href", `/policies/${seed.policy.id}?version=1`);

  // A modal: announced as one, and Tab never leaves it for the rows behind.
  await expect(sheet).toHaveAttribute("aria-modal", "true");
  for (let step = 0; step < 12; step += 1) {
    await page.keyboard.press("Tab");
    expect(await sheet.evaluate((element) => element.contains(document.activeElement))).toBe(true);
  }

  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
  await expect(page).not.toHaveURL(/[?&]event=/);
  await expect(row.getByRole("link")).toBeFocused();

  // Closing replaced the sheet's history entry, so Back does not open it again.
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]event=/);
});

test("an event moved to the recycle bin can be restored", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await row.getByRole("checkbox", { name: t.common.selectRow(seed.attack.message) }).check();
  await page.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(page.getByText(t.threats.moved(1))).toBeVisible();
  await expect(row).toBeHidden();

  // The toast undoes it; then it goes to the bin for good.
  await page.getByRole("button", { name: t.threats.undo }).click();
  await expect(page.getByText(t.threats.restored(1))).toBeVisible();
  await expect(row).toBeVisible();
  await row.getByRole("checkbox", { name: t.common.selectRow(seed.attack.message) }).check();
  await page.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(row).toBeHidden();

  await page.getByRole("button", { name: t.threats.recycleBin }).click();
  await expect(page.getByRole("heading", { name: t.threats.recycleBin })).toBeVisible();
  const binned = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(page.getByRole("columnheader", { name: t.threats.movedBy })).toBeVisible();
  await binned.getByRole("checkbox", { name: t.common.selectRow(seed.attack.message) }).check();
  await page.getByRole("button", { name: t.threats.restore }).click();
  await expect(page.getByText(t.threats.restored(1))).toBeVisible();

  await page.getByRole("button", { name: t.threats.backToEvents }).click();
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
});

test("a selection belongs to its filter: clearing the filter does not bring a hidden row back selected", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  const checkbox = page
    .getByRole("row")
    .filter({ hasText: seed.attack.message })
    .getByRole("checkbox", { name: t.common.selectRow(seed.attack.message) });
  await checkbox.check();
  const search = page.getByRole("searchbox", { name: t.threats.searchPlaceholder });
  await search.fill(`${seed.tag} matches nothing`);
  await expect(checkbox).toBeHidden();
  await search.fill("");
  await expect(checkbox).toBeVisible();
  await expect(checkbox).not.toBeChecked();
  await expect(page.getByRole("button", { name: t.threats.moveToBin })).toHaveCount(0);
});

test("an instance filter is picked by name, kept in the URL, and the list says how much of the match it shows", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  await page.getByRole("button", { name: t.threats.instance }).click();
  await page.getByPlaceholder(t.threats.instance).fill(seed.agent.hostname);
  await page.getByRole("option", { name: seed.agent.hostname }).click();
  await expect(page).toHaveURL(new RegExp(`[?&]agent=${seed.agent.id}`));
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
  await expect(page.getByText(new RegExp(`^${t.threats.loadedOf("\\d+", "\\d+")}$`))).toBeVisible();

  await page.reload();
  await expect(page.getByRole("button", { name: new RegExp(`^${t.threats.instance}`) })).toContainText(seed.agent.hostname);
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
});

test("a case export shows what the importer will refuse and which inputs were kept as observed, before download", async ({ page, seed }) => {
  await page.route(/\/api\/v1\/events\/[^/]+\/export-case$/, async (route) => {
    const { kind } = route.request().postDataJSON() as { kind: string };
    await route.fulfill({
      json: contract(zExportEventCaseResponse, {
        event_id: "evt_routed",
        kind,
        hook: "sql",
        algorithm: "tautology",
        rule_family: "sqli",
        case_name: "sql_tautology",
        sanitized_case: { attributes: { query: "select 1 -- Authorization: Bearer abc.def.ghi" } },
        redacted_fields: ["/attributes/user_agent"],
        verbatim_fields: ["/attributes/query"],
        verbatim_findings: [{ path: "/sanitized_case/attributes/query", pattern: "bearer_or_basic_credential" }],
      }),
    });
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  await page.getByRole("row").filter({ hasText: seed.attack.message }).getByRole("link").click();
  await page.getByRole("dialog").getByRole("button", { name: t.threats.exportCase }).click();
  const dialog = page.getByRole("dialog", { name: t.threats.exportTitle });
  await dialog.getByRole("button", { name: t.threats.exportRun }).click();

  await expect(dialog.getByText(t.threats.findingsTitle)).toBeVisible();
  await expect(dialog.getByText(t.threats.finding(t.threats.credentialPatterns.bearer_or_basic_credential))).toBeVisible();
  await expect(dialog.getByText(t.threats.verbatimTitle)).toBeVisible();
  await expect(dialog.getByText("/attributes/user_agent")).toBeVisible();
  await expect(dialog.getByRole("button", { name: t.threats.download })).toBeEnabled();
});

test("a case name the importer cannot file is refused beside the field, before anything is sent", async ({ page, seed }) => {
  const sent: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/export-case")) sent.push(request.url());
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  await page.getByRole("row").filter({ hasText: seed.attack.message }).getByRole("link").click();
  await page.getByRole("dialog").getByRole("button", { name: t.threats.exportCase }).click();
  const dialog = page.getByRole("dialog", { name: t.threats.exportTitle });
  const name = dialog.getByRole("textbox", { name: t.threats.caseName });
  await name.fill("-Not A Slug-");
  await dialog.getByRole("button", { name: t.threats.exportRun }).click();
  await expect(name).toHaveAttribute("aria-invalid", "true");
  expect(sent).toEqual([]);
  await name.fill("not_a_slug_now");
  await expect(name).not.toHaveAttribute("aria-invalid", "true");
});
