import { deleteEvents, getMe, listEvents } from "../src/api/gen/sdk.gen";
import type { AgentList } from "../src/api/gen/types.gen";
import { zExportEventCaseResponse, zListAgentsResponse } from "../src/api/gen/zod.gen";
import { contract, expect, expectServerError, t, test } from "./fixtures";
import { reportAttack, startInstance } from "./seed";

test("an attack opens from the keyboard, shows what the agent reported, and closes back to its row", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(row).toBeVisible();

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]event=/);
  const sheet = page.getByRole("dialog");
  await expect(sheet).toContainText(seed.attack.message);
  // The policy that judged it, at the version it ran: the link names both and opens the rules of
  // that version for what was detected.
  const policy = sheet.getByRole("link", { name: `${seed.policy.name} v1` });
  await expect(policy).toHaveAttribute("href", `/policies/${seed.policy.id}?version=1&q=query_grammar`);

  // A modal: announced as one, and Tab never leaves it for the rows behind.
  await expect(sheet).toHaveAttribute("aria-modal", "true");
  for (let step = 0; step < 12; step += 1) {
    await page.keyboard.press("Tab");
    expect(await sheet.evaluate((element) => element.contains(document.activeElement))).toBe(true);
  }

  // From a control without a tooltip, whose own Escape comes first.
  await sheet.getByRole("button", { name: t.common.close, exact: true }).focus();
  await page.keyboard.press("Escape");
  await expect(sheet).toBeHidden();
  await expect(page).not.toHaveURL(/[?&]event=/);
  await expect(row.getByRole("link")).toBeFocused();

  // Closing replaced the sheet's history entry, so Back does not open it again.
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]event=/);
});

test("the address an attack came from leads to everything else it sent, and to nothing from anyone else", async ({ page, seed, own, attack }) => {
  const other = await reportAttack(own, `${seed.tag} from someone else`, "203.0.113.90");
  const row = (message: string) => page.getByRole("row").filter({ hasText: message });
  await page.goto(`/apps/${own.application.id}/threats`);
  await expect(row(other.message)).toBeVisible();
  await row(attack.message).getByRole("link").click();
  const sheet = page.getByRole("dialog");
  await expect(sheet.getByText(attack.source, { exact: true })).toBeVisible();
  await sheet.getByRole("link", { name: t.threats.fromSource }).click();

  await expect(sheet).toBeHidden();
  await expect(row(attack.message)).toContainText(attack.source);
  await expect(row(other.message)).toHaveCount(0);
  await page.getByRole("button", { name: t.common.removeFilter(t.threats.source) }).click();
  await expect(row(other.message)).toBeVisible();
});

test("an event moved to the recycle bin can be restored", async ({ page, own, attack, api: client }) => {
  await page.goto(`/apps/${own.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: attack.message });
  await row.getByRole("checkbox", { name: t.common.selectRow(attack.message) }).check();
  await page.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(page.getByText(t.threats.moved(1))).toBeVisible();
  await expect(row).toBeHidden();

  // The toast undoes it; then it goes to the bin for good.
  await page.getByRole("button", { name: t.threats.undo }).click();
  await expect(page.getByText(t.threats.restored(1))).toBeVisible();
  await expect(row).toBeVisible();
  await row.getByRole("checkbox", { name: t.common.selectRow(attack.message) }).check();
  await page.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(row).toBeHidden();

  await page.getByRole("button", { name: t.threats.recycleBin }).click();
  await expect(page.getByRole("heading", { name: t.threats.recycleBin })).toBeVisible();
  const binned = page.getByRole("row").filter({ hasText: attack.message });
  await expect(page.getByRole("columnheader", { name: t.threats.movedBy })).toBeVisible();
  // Moved by whoever is signed in, just now.
  const { data: me } = await getMe({ client, throwOnError: true });
  await expect(binned).toContainText(me.user.name || me.user.email);
  const movedAt = await binned.locator("time").first().getAttribute("datetime");
  expect(Date.now() - Date.parse(movedAt ?? "")).toBeLessThan(5 * 60_000);
  await binned.getByRole("checkbox", { name: t.common.selectRow(attack.message) }).check();
  await page.getByRole("button", { name: t.threats.restore }).click();
  await expect(binned).toBeHidden();

  await page.getByRole("button", { name: t.threats.backToEvents }).click();
  await expect(page.getByRole("row").filter({ hasText: attack.message })).toBeVisible();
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
  // Unsearched, the instance list also holds a copy of the seeded instance under another name, so the picker shows
  // whether it was reopened on the full list or on the last search's results.
  const ghostName = `${seed.tag} unsearched`;
  await page.route(/\/api\/v1\/agents\?/, async (route) => {
    const response = await route.fetch();
    const list = (await response.json()) as AgentList;
    const [first] = list.items;
    const searched = new URL(route.request().url()).searchParams.has("q");
    const items = !searched && first ? [...list.items, { ...first, id: `${first.id}-unsearched`, display_name: ghostName }] : list.items;
    await route.fulfill({ response, json: contract(zListAgentsResponse, { items, total: items.length }) });
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  // Whoever opens the picker again right after a choice must not meet the one that is still closing.
  await page.addStyleTag({ content: "[data-state=closed] { animation-duration: 1s !important }" });
  const picker = page.getByRole("button", { name: new RegExp(`^${t.threats.instance}`) });
  await picker.click();
  await page.getByPlaceholder(t.threats.instance).fill(seed.agent.hostname);
  await expect(page.getByRole("option", { name: ghostName })).toHaveCount(0);
  await page.getByRole("option", { name: seed.agent.hostname }).click();
  await expect(page).toHaveURL(new RegExp(`[?&]agent=${seed.agent.id}`));
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
  await expect(page.getByText(new RegExp(`^${t.threats.loadedOf("\\d+", "\\d+")}$`))).toBeVisible();
  await picker.click();
  await expect(page.getByPlaceholder(t.threats.instance)).toHaveValue("");
  await expect(page.getByRole("option", { name: ghostName })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.reload();
  await expect(page.getByRole("button", { name: new RegExp(`^${t.threats.instance}`) })).toContainText(seed.agent.hostname);
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
});

test("filtered by instance, the list and its count hold what that instance reported and nothing else", async ({ page, seed, own, attack }) => {
  const neighbour = await startInstance(own, `${own.agent.hostname}-neighbour`);
  const other = await reportAttack(neighbour, `${seed.tag} from the neighbour`);
  const row = (message: string) => page.getByRole("row").filter({ hasText: message });
  await page.goto(`/apps/${own.application.id}/threats`);
  await expect(row(attack.message)).toBeVisible();
  await expect(row(other.message)).toBeVisible();

  await page.goto(`/apps/${own.application.id}/threats?agent=${neighbour.agent.id}`);
  await expect(row(other.message)).toBeVisible();
  await expect(row(attack.message)).toHaveCount(0);
  await expect(page.getByText(t.threats.loadedOf("1", "1"))).toBeVisible();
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
  // Whether it was an attack is the reviewer's call: nothing is chosen for them, and nothing is built until they choose.
  await expect(dialog.getByRole("button", { name: t.threats.exportRun })).toBeDisabled();
  await dialog.getByRole("radio", { name: t.threats.kindAttack }).click();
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
    if (new URL(request.url()).pathname.endsWith("/export-case")) sent.push(request.url());
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  await page.getByRole("row").filter({ hasText: seed.attack.message }).getByRole("link").click();
  await page.getByRole("dialog").getByRole("button", { name: t.threats.exportCase }).click();
  const dialog = page.getByRole("dialog", { name: t.threats.exportTitle });
  const name = dialog.getByRole("textbox", { name: t.threats.caseName });
  await dialog.getByRole("radio", { name: t.threats.kindBenign }).click();
  await name.fill("-Not A Slug-");
  await dialog.getByRole("button", { name: t.threats.exportRun }).click();
  await expect(name).toHaveAttribute("aria-invalid", "true");
  expect(sent).toEqual([]);
  await name.fill("not_a_slug_now");
  await expect(name).not.toHaveAttribute("aria-invalid", "true");
});

test("a caller who may read events but not instances or policies gets no picker that would be refused, yet can remove a linked filter", async ({
  page,
  seed,
}) => {
  // No built-in role reads events without instances, so the capabilities are narrowed where the console learns them.
  await page.route(/\/api\/v1\/me$/, async (route) => {
    const response = await route.fetch();
    const me = await response.json();
    me.capabilities = me.capabilities.filter((capability: string) => capability !== "agents:read" && capability !== "policies:read");
    await route.fulfill({ response, json: me });
  });
  const refused: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/v1/agents") || path.startsWith("/api/v1/policies")) refused.push(path);
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
  for (const label of [t.threats.instance, t.threats.policy, t.threats.hook])
    await expect(page.getByRole("button", { name: new RegExp(`^${label}`) })).toHaveCount(0);

  await page.goto(`/apps/${seed.application.id}/threats?agent=${seed.agent.id}`);
  const linked = page.getByRole("button", { name: new RegExp(`^${t.threats.instance}`) });
  await linked.click();
  await page.getByRole("option", { name: t.common.removeFilter(t.threats.instance) }).click();
  await expect(page).not.toHaveURL(/[?&]agent=/);
  await expect(linked).toHaveCount(0);
  expect(refused).toEqual([]);
});

test("the count of matching events is never one filter's total beside another filter's rows", async ({ page, seed }) => {
  let hold = false;
  const held: (() => void)[] = [];
  await page.route(/\/api\/v1\/events\/facets\?/, async (route) => {
    if (hold && new URL(route.request().url()).searchParams.has("q")) await new Promise<void>((resolve) => held.push(resolve));
    await route.continue().catch(() => undefined);
  });
  await page.goto(`/apps/${seed.application.id}/threats`);
  const count = page.getByText(new RegExp(`^${t.threats.loadedOf("\\d+", "\\d+")}$`));
  await expect(count).toBeVisible();

  hold = true;
  await page.getByRole("searchbox", { name: t.threats.searchPlaceholder }).fill(seed.attack.message);
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
  await expect.poll(() => held.length).toBeGreaterThan(0);
  await expect(count).toHaveCount(0);
  held.splice(0).forEach((release) => release());
  await expect(count).toBeVisible();
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test("each event stacks under its message, which names its link, and every value shown keeps its column header", async ({ page, seed }) => {
    await page.goto(`/apps/${seed.application.id}/threats`);
    const row = page.getByRole("row").filter({ hasText: seed.attack.message });
    const link = row.getByRole("link", { name: seed.attack.message });
    await expect(link).toBeVisible();

    // The accessibility tree leaves out what is not displayed and keeps the visually hidden headers.
    const headers = page.getByRole("columnheader");
    await expect(headers).toHaveCount(await row.getByRole("cell").count());
    await expect(headers.filter({ hasText: t.threats.confidence })).toHaveCount(0);

    // Every value shown, other than the message and the selection box, sits below the message.
    const message = await link.boundingBox();
    const values = row
      .getByRole("cell")
      .filter({ visible: true })
      .filter({ hasNot: page.getByRole("link") })
      .filter({ hasNot: page.getByRole("checkbox") });
    await expect(values).not.toHaveCount(0);
    for (const box of await values.evaluateAll((cells) => cells.map((cell) => cell.getBoundingClientRect().y))) {
      expect(message && box >= message.y + message.height).toBe(true);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
});

test("moving an event somebody else already moved says that nothing changed, and drops it from the list", async ({ page, own, attack, api: client }) => {
  await page.goto(`/apps/${own.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: attack.message });
  await row.getByRole("checkbox", { name: t.common.selectRow(attack.message) }).check();
  const { data: listed } = await listEvents({ client, query: { application_id: own.application.id }, throwOnError: true });
  await deleteEvents({ client, body: { ids: listed.items.map((event) => event.id) }, throwOnError: true });

  await page.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(page.getByText(t.common.nothingChanged)).toBeVisible();
  await expect(page.getByRole("button", { name: t.threats.undo })).toHaveCount(0);
  await expect(row).toBeHidden();
});

test("a list that could not load does not claim to be checking for new events", async ({ page, seed }) => {
  await page.route(/\/api\/v1\/events\?/, (route) => route.fulfill({ status: 500, json: { error: "internal_error", message: "boom" } }));
  expectServerError(page, (response) => response.status() === 500 && /\/api\/v1\/events\?/.test(response.url()));
  await page.goto(`/apps/${seed.application.id}/threats`);
  await expect(page.getByText(t.errors.server)).toBeVisible();
  await expect(page.getByText(t.threats.checking)).toHaveCount(0);
});

test("an event moved to the bin from its sheet offers the same Undo as from the list", async ({ page, own, attack }) => {
  await page.goto(`/apps/${own.application.id}/threats`);
  await page.getByRole("row").filter({ hasText: attack.message }).getByRole("link").click();
  const sheet = page.getByRole("dialog");
  await sheet.getByRole("button", { name: t.threats.moveToBin }).click();
  await expect(page.getByText(t.threats.moved(1))).toBeVisible();
  await page.getByRole("button", { name: t.threats.undo }).click();
  await expect(page.getByText(t.threats.restored(1))).toBeVisible();
  await expect(sheet.getByRole("button", { name: t.threats.moveToBin })).toBeVisible();
});
