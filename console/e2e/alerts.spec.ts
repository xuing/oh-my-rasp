import { zListAlertRulesResponse, zTestAlertTargetResponse } from "../src/api/gen/zod.gen";
import { createAlertRule } from "../src/api/gen/sdk.gen";
import { contract, expect, refetchInBackground, t, test } from "./fixtures";
import { changeAlertRule } from "./elsewhere";
import { reportAttack } from "./seed";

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

  await sheet.getByRole("button", { name: t.alerts.createAction }).click();
  await expect(page.getByText(t.alerts.created(name))).toBeVisible();
  await expect(sheet).toBeHidden();

  const row = page.getByRole("row").filter({ hasText: name });
  await expect(row).toContainText(seed.application.name);
  await expect(row).toContainText(t.alerts.conditionText.at_least(t.alerts.conditionField.severity, t.events.severity.high));

  const enabled = row.getByRole("switch", { name: `${t.alerts.enabled}: ${name}` });
  await expect(enabled).toBeChecked();
  await enabled.click();
  await expect(page.getByText(t.alerts.pausedToast(name))).toBeVisible();
  await expect(enabled).not.toBeChecked();

  // Removing the last condition is an edit like any other: the request says the list is now empty.
  await row.getByRole("link").click();
  const opened = page.getByRole("dialog", { name });
  await opened.getByRole("button", { name: t.alerts.conditionControl.remove(1) }).click();
  const patch = page.waitForRequest((request) => request.method() === "PATCH" && request.url().includes("/alert-rules/"));
  await opened.getByRole("button", { name: t.common.saveChanges }).click();
  expect((await patch).postDataJSON()).toEqual({ conditions: [], expected_revision: expect.any(Number) });
  await expect(page.getByText(t.alerts.saved(name))).toBeVisible();
  await expect(row).not.toContainText(t.alerts.operators.at_least);

  await row.getByRole("link").click();
  await opened.getByRole("button", { name: t.alerts.deleteRule }).click();
  const confirm = page.getByRole("dialog", { name: t.alerts.deleteTitle(name) });
  await confirm.getByRole("button", { name: t.alerts.deleteRule }).click();
  await expect(page.getByText(t.alerts.deleted(name))).toBeVisible();
  await expect(row).toHaveCount(0);
});

test("an open rule keeps its edits through another administrator's change, and a delete leaves without asking", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const name = `${seed.tag} edited elsewhere`;
  const { data: rule } = await createAlertRule({
    ...options,
    body: {
      name,
      description: "First",
      enabled: true,
      application_id: seed.application.id,
      event_type: "attack",
      severity: "high",
      conditions: [{ field: "severity", operator: "at_least", value: "high" }],
      target: "https://example.invalid/hook",
    },
  });
  await page.clock.install();
  await page.goto(`/alerts?rule=${rule.id}`);
  const sheet = page.getByRole("dialog", { name });
  await sheet.getByRole("button", { name: t.alerts.conditionControl.remove(1) }).click();

  // The other change reaches the field left alone; the removed condition stays removed, and nothing clashes.
  await changeAlertRule(client, rule.id, { description: "Second" });
  await refetchInBackground(page);
  await expect(sheet.getByLabel(t.alerts.descriptionLabel)).toHaveValue("Second");
  await expect(sheet.getByRole("button", { name: t.alerts.conditionControl.remove(1) })).toHaveCount(0);
  await expect(sheet.getByText(t.common.changedElsewhere)).toHaveCount(0);
  const patch = page.waitForRequest((request) => request.method() === "PATCH" && request.url().endsWith(`/alert-rules/${rule.id}`));
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  expect((await patch).postDataJSON()).toEqual({ conditions: [], expected_revision: expect.any(Number) });
  await expect(sheet).toBeHidden();

  // A delete the operator confirmed is what they asked for, even with an edit unsaved.
  await page.goto(`/alerts?rule=${rule.id}`);
  await sheet.getByLabel(t.alerts.nameLabel, { exact: true }).fill(`${name} draft`);
  await sheet.getByRole("button", { name: t.alerts.deleteRule }).click();
  await page
    .getByRole("dialog", { name: t.alerts.deleteTitle(name) })
    .getByRole("button", { name: t.alerts.deleteRule })
    .click();
  await expect(page.getByText(t.alerts.deleted(name))).toBeVisible();
  // The confirmation has the name in its title as well, and both fade out at the same time.
  await expect(sheet).toHaveCount(0);
  await expect(page.getByRole("dialog", { name: t.common.discardTitle })).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]rule=/);
});

test("replacing an unreadable condition asks for one instead of saving the rule unconditional", async ({ page, seed, api: client }) => {
  const name = `${seed.tag} unreadable`;
  const { data: rule } = await createAlertRule({
    client,
    throwOnError: true,
    body: {
      name,
      enabled: true,
      application_id: seed.application.id,
      event_type: "attack",
      severity: "high",
      conditions: [{ field: "severity", operator: "at_least", value: "high" }],
      target: "https://example.invalid/hook",
    },
  });
  // A rule whose stored condition the server could not read, as a legacy row is listed.
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    for (const item of body.items)
      if (item.id === rule.id) Object.assign(item, { conditions: [], condition_error: "unreadable", raw_condition: "severity >= ??" });
    await route.fulfill({ response, json: body });
  });
  const patches: string[] = [];
  page.on("request", (request) => request.method() === "PATCH" && request.url().endsWith(`/alert-rules/${rule.id}`) && patches.push(request.url()));
  await page.goto(`/alerts?rule=${rule.id}`);
  const sheet = page.getByRole("dialog", { name });
  await sheet.getByRole("button", { name: t.alerts.replaceConditions }).click();
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  await expect(sheet.getByRole("combobox", { name: t.alerts.conditionControl.value(1) })).toHaveAccessibleDescription(t.errors.field.required);
  await expect(sheet).toBeVisible();
  expect(patches).toEqual([]);
});

test("a test send speaks for the scope it was sent under: changing only the scope, even while it is out, hides its outcome", async ({ page, seed }) => {
  let held: (() => void) | undefined;
  await page.route(/\/api\/v1\/alert-rules\/test$/, async (route) => {
    await new Promise<void>((release) => (held = release));
    await route.fulfill({ json: contract(zTestAlertTargetResponse, { delivered: true, status_code: 204, duration_ms: 12 }) });
  });
  await page.goto("/alerts");
  await page.getByRole("button", { name: t.alerts.newRule }).click();
  const sheet = page.getByRole("dialog", { name: t.alerts.newRule });
  await sheet.getByLabel(t.alerts.target, { exact: true }).fill("https://example.invalid/hook");
  const delivered = sheet.getByText(t.alerts.testDelivered("204", "12 ms"));

  // Sent for all applications, answered after the scope changed to one application.
  await sheet.getByRole("button", { name: t.alerts.sendTest }).click();
  await expect.poll(() => held !== undefined).toBe(true);
  await sheet.getByRole("combobox", { name: t.alerts.scope }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  held?.();
  await expect(sheet.getByRole("button", { name: t.alerts.sendTest })).toBeEnabled();
  await expect(delivered).toHaveCount(0);

  // Back to the scope it was sent under, the outcome is its own again.
  await sheet.getByRole("combobox", { name: t.alerts.scope }).click();
  await page.getByRole("option", { name: t.alerts.allApplications, exact: true }).click();
  await expect(delivered).toBeVisible();
});

test("an unreadable stored condition survives an edit elsewhere, and is replaced by nothing only when the operator removes the row", async ({
  page,
  seed,
  api: client,
}) => {
  const { data: rule } = await createAlertRule({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} unreadable`,
      application_id: seed.application.id,
      enabled: true,
      event_type: "attack",
      severity: "high",
      conditions: [{ field: "severity", operator: "at_least", value: "high" }],
      target: "https://example.invalid/hook",
    },
  });
  // The API cannot store an unreadable condition any more; an older version could. The list reports this rule as one.
  const stored = "severity >= 'high' &&& hook";
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, async (route) => {
    if (route.request().method() !== "GET") return route.continue();
    const response = await route.fetch();
    const list = (await response.json()) as { items: { id: string }[] };
    list.items = list.items.map((item) =>
      item.id === rule.id ? { ...item, conditions: [], condition_error: "unexpected token", raw_condition: stored } : item,
    );
    await route.fulfill({ response, json: contract(zListAlertRulesResponse, list) });
  });
  const patches: unknown[] = [];
  page.on("request", (request) => {
    if (request.method() === "PATCH" && new URL(request.url()).pathname === `/api/v1/alert-rules/${rule.id}`) patches.push(request.postDataJSON());
  });

  await page.goto(`/alerts?rule=${rule.id}`);
  const sheet = page.getByRole("dialog", { name: rule.name });
  await expect(sheet.getByText(t.alerts.conditionError)).toBeVisible();
  await expect(sheet.getByText(stored)).toBeVisible();

  await sheet.getByLabel(t.alerts.descriptionLabel).fill("Only the description changed");
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  await expect.poll(() => patches).toEqual([{ description: "Only the description changed", expected_revision: expect.any(Number) }]);

  await page.goto(`/alerts?rule=${rule.id}`);
  await sheet.getByRole("button", { name: t.alerts.replaceConditions }).click();
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  // The new row has no value: Save asks for one instead of guessing.
  await expect.poll(() => patches.length).toBe(1);
  await sheet.getByRole("button", { name: t.alerts.conditionControl.remove(1) }).click();
  await expect(sheet.getByText(t.alerts.everyEvent)).toBeVisible();
  await sheet.getByRole("button", { name: t.common.saveChanges }).click();
  await expect.poll(() => patches.at(-1)).toEqual({ conditions: [], expected_revision: expect.any(Number) });
});

test("a delivery says what the event said and where, and opens it", async ({ page, seed, own, api: client }) => {
  const { data: rule } = await createAlertRule({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} said in words`,
      enabled: true,
      application_id: own.application.id,
      event_type: "attack",
      severity: "high",
      conditions: [],
      target: "https://hooks.invalid/rasp",
    },
  });
  const { message } = await reportAttack(own, `${seed.tag} worth a call`);
  await page.goto(`/alerts?view=deliveries&rule=${rule.id}`);
  const row = page.getByRole("row").filter({ hasText: message });
  await expect(row).toContainText(own.application.name);
  await expect(row).toContainText(rule.name);
  await row.getByRole("link", { name: message }).click();
  await expect(page).toHaveURL(new RegExp(`/apps/${own.application.id}/threats`));
  await expect(page.getByRole("dialog", { name: message })).toBeVisible();
});
