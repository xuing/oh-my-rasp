import type { Request } from "@playwright/test";
import { zListPolicyAssignmentHistoryResponse, zPreviewPolicyAssignmentResponse, zValidatePolicyRulesResponse } from "../src/api/gen/zod.gen";
import { createApplication, createPolicy, createPolicyAssignment, previewPolicyAssignment } from "../src/api/gen/sdk.gen";
import { agentClient } from "./agent";
import { signOut } from "./api";
import { adminCredentials } from "./env";
import { contract, expect, t, test } from "./fixtures";

test("the seeded policy is listed with its owner and assignment", async ({ page, seed }) => {
  await page.goto("/policies");
  await expect(page.getByRole("heading", { level: 1, name: t.nav.policies, exact: true })).toBeVisible();
  const row = page.getByRole("row").filter({ hasText: seed.policy.name });
  await expect(row).toBeVisible();
  await expect(row).toContainText(seed.application.name);
  await expect(row).toContainText("v1");
});

test("a policy is created, gets a rule in the draft editor, and is saved as a new version", async ({ page, seed }) => {
  const name = `${seed.tag} draft policy`;
  const rule = `${seed.tag} block tautology`;
  await page.goto("/policies");

  await page.getByRole("button", { name: t.policies.create }).click();
  const create = page.getByRole("dialog", { name: t.policies.create });
  await create.getByLabel(t.policies.name, { exact: true }).fill(name);
  await create.getByRole("combobox", { name: t.policies.owner }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await create.getByRole("button", { name: t.policies.createAction }).click();

  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
  await expect(page.getByRole("heading", { name: t.policies.version(1) })).toBeVisible();

  await page.getByRole("button", { name: t.policies.editRules }).click();
  await expect(page.getByRole("heading", { name: t.policies.draftOf(1) })).toBeVisible();
  await page.getByRole("button", { name: t.policies.addRule }).click();
  const sheet = page.getByRole("dialog", { name: t.policies.newRule });
  await sheet.getByLabel(t.policies.name, { exact: true }).fill(rule);
  await sheet.getByRole("combobox", { name: t.policies.hook }).click();
  await page.getByRole("option", { name: "sql", exact: true }).click();
  await sheet.getByRole("combobox", { name: t.policies.detects }).click();
  await page.getByRole("option").filter({ hasText: "sql_userinput" }).click();
  await sheet.getByLabel(t.policies.expression).fill("' OR '1'='1");
  await sheet.getByRole("button", { name: t.policies.addRule }).click();
  await expect(sheet).toBeHidden();

  await expect(page.getByRole("row").filter({ hasText: rule })).toBeVisible();
  await expect(page.getByText(t.policies.added(1))).toBeVisible();

  // Escape asks before an edit that was not applied is thrown away, and keeping it keeps the sheet as it was.
  await page.getByRole("row").filter({ hasText: rule }).click();
  const editing = page.getByRole("dialog", { name: t.policies.editRule });
  await editing.getByLabel(t.policies.name, { exact: true }).fill(`${rule} renamed`);
  await page.keyboard.press("Escape");
  const discard = page.getByRole("dialog", { name: t.common.discardTitle });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: t.common.cancel }).click();
  await expect(discard).toBeHidden();
  await expect(editing.getByLabel(t.policies.name, { exact: true })).toHaveValue(`${rule} renamed`);
  await page.keyboard.press("Escape");
  await discard.getByRole("button", { name: t.common.discard }).click();
  await expect(editing).toBeHidden();
  await expect(page.getByRole("row").filter({ hasText: `${rule} renamed` })).toHaveCount(0);
  await expect(page.getByText(t.policies.allValid)).toBeVisible();

  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });
  await expect(saveVersion).toBeEnabled();
  await saveVersion.click();
  const save = page.getByRole("dialog", { name: t.policies.saveTitle });
  await save.getByLabel(t.policies.note).fill("Added by the live suite");
  await save.getByRole("button", { name: t.policies.saveVersion }).click();

  await expect(page.getByText(t.policies.saved(name, 2))).toBeVisible();
  await expect(page.getByRole("heading", { name: t.policies.version(2) })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: rule })).toBeVisible();

  // The rule filter and the open rule live in the URL, so a reload (or a shared link) shows the same view.
  await page.getByRole("searchbox", { name: t.policies.filterRules }).fill(rule);
  await expect(page).toHaveURL(/[?&]q=/);
  await page.getByRole("row").filter({ hasText: rule }).getByRole("link").click();
  const viewing = page.getByRole("dialog", { name: rule });
  await expect(viewing).toBeVisible();
  await page.reload();
  await expect(viewing).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(viewing).toBeHidden();
  // The open rule was modal; behind it, the filter came back with the page.
  await expect(page.getByRole("searchbox", { name: t.policies.filterRules })).toHaveValue(rule);
  await expect(page).not.toHaveURL(/[?&]rule=/);
});

test("JSON edits are the draft, and text that is not rules holds Save and asks before the table drops it", async ({ page, seed, api }) => {
  // Saving adds a version, so this test edits a policy of its own rather than the seeded one other tests read.
  const { data: policy } = await createPolicy({
    client: api,
    throwOnError: true,
    body: {
      name: `${seed.tag} json draft`,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "sql_userinput", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  await page.goto(`/policies/${policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  const logged = (await json.inputValue()).replace('"action": "block"', '"action": "log"');
  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });

  // No apply step: the text that reads as rules is what Save would send.
  await json.fill(logged);
  await expect(page.getByText(t.policies.changed(1))).toBeVisible();
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await expect(saveVersion).toBeEnabled();

  await json.fill(`${logged},`);
  await expect(page.getByText(t.policies.jsonInvalid)).toBeVisible();
  await expect(page.getByText(t.policies.jsonPending)).toBeVisible();
  await expect(saveVersion).toBeDisabled();

  const discard = page.getByRole("dialog", { name: t.common.discardTitle });
  await page.getByRole("radio", { name: t.policies.viewTable }).click();
  await discard.getByRole("button", { name: t.common.cancel }).click();
  await expect(json).toHaveValue(`${logged},`);
  await page.getByRole("radio", { name: t.policies.viewTable }).click();
  await discard.getByRole("button", { name: t.common.discard }).click();
  await expect(page.getByText(t.policies.changed(1))).toBeVisible();
  await expect(saveVersion).toBeEnabled();

  // What is saved is the JSON edit, not the version it started from.
  await saveVersion.click();
  const dialog = page.getByRole("dialog", { name: t.policies.saveTitle });
  const sent = page.waitForRequest((request) => request.method() === "POST" && new URL(request.url()).pathname === `/api/v1/policies/${policy.id}/versions`);
  await dialog.getByRole("button", { name: t.policies.saveVersion }).click();
  const { rules } = (await sent).postDataJSON() as { rules: { action: string }[] };
  expect(rules.map((rule) => rule.action)).toEqual(["log"]);
  await expect(dialog).toBeHidden();

  await page.reload();
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  await expect(json).toHaveValue(/"action": "log"/);
  await expect(json).not.toHaveValue(/"action": "block"/);
});

test("while the check of an edit is still out, the verdict of the previous draft does not let it be saved", async ({ page, seed }) => {
  type CheckedRule = { action?: string; severity?: string };
  const checking = (request: Request, matches: (rule: CheckedRule) => boolean) =>
    new URL(request.url()).pathname === "/api/v1/policies/validate" && (request.postDataJSON() as { rules: CheckedRule[] }).rules.some(matches);
  const firstEdit = (rule: CheckedRule) => rule.action === "log" && rule.severity === "high";
  const secondEdit = (rule: CheckedRule) => rule.action === "log" && rule.severity === "low";
  // Only the check of the second edit is held; the editor's own first check and the first edit's are answered.
  let held: (() => void) | undefined;
  await page.route(/\/api\/v1\/policies\/validate$/, async (route) => {
    if (checking(route.request(), secondEdit)) await new Promise<void>((release) => (held = release));
    await route.continue();
  });
  await page.goto(`/policies/${seed.policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  const original = await json.inputValue();
  const logged = original.replace('"action": "block"', '"action": "log"');
  const lowered = logged.replace('"severity": "high"', '"severity": "low"');
  expect(logged, "the seeded rule blocks").not.toBe(original);
  expect(lowered, "the seeded rule is high severity").not.toBe(logged);
  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });

  const firstChecked = page.waitForResponse((response) => checking(response.request(), firstEdit) && response.ok());
  await json.fill(logged);
  await firstChecked;
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await expect(saveVersion).toBeEnabled();

  await json.fill(lowered);
  await expect.poll(() => held !== undefined).toBe(true);
  await expect(page.getByText(t.policies.checking)).toBeVisible();
  await expect(saveVersion).toBeDisabled();
  held?.();
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await expect(saveVersion).toBeEnabled();
});

test("a problem with the rules as a whole holds Save, and a check that fails offers a retry", async ({ page, seed }) => {
  let answer: "whole-set" | "fail" | "pass" = "whole-set";
  await page.route(/\/api\/v1\/policies\/validate$/, (route) =>
    answer === "whole-set"
      ? route.fulfill({
          json: contract(zValidatePolicyRulesResponse, { valid: false, problems: [{ path: "/rules", code: "too_long", message: "is too long when encoded" }] }),
        })
      : answer === "fail"
        ? route.abort("failed")
        : route.continue(),
  );
  await page.goto(`/policies/${seed.policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  const logged = (await json.inputValue()).replace('"action": "block"', '"action": "log"');
  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });

  await json.fill(logged);
  await expect(page.getByText(`${t.policies.wholeSet} ${t.errors.field.too_long}`)).toBeVisible();
  await expect(page.getByText(t.policies.problemCount(1))).toBeVisible();
  await expect(saveVersion).toBeDisabled();

  answer = "fail";
  await json.fill(logged.replace('"action": "log"', '"action": "ignore"'));
  await expect(page.getByText(t.policies.checkFailed)).toBeVisible({ timeout: 15_000 });
  await expect(saveVersion).toBeDisabled();
  answer = "pass";
  await page.getByRole("button", { name: t.common.retry }).click();
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await expect(saveVersion).toBeEnabled();
});

test("a problem inside a rule lands beside the control that shows it, and one no control shows is said above the form", async ({ page, seed }) => {
  await page.route(/\/api\/v1\/policies\/validate$/, (route) =>
    route.fulfill({
      json: contract(zValidatePolicyRulesResponse, {
        valid: false,
        problems: [
          { path: "/rules/0/when/0/field", code: "invalid", message: "" },
          { path: "/rules/0/when/0/op", code: "not_allowed", message: "" },
          { path: "/rules/0/priority", code: "invalid", message: "" },
        ],
      }),
    }),
  );
  await page.goto(`/policies/${seed.policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  // The JSON view holds the rules themselves, a top-level array.
  const rules = JSON.parse(await json.inputValue()) as { name: string }[];
  const [first] = rules;
  if (!first) throw new Error("the seeded policy has no rule to edit");
  rules[0] = { ...first, type: "declarative", when: [{ field: "arg", op: "contains", value: "x" }] } as typeof first;
  const checked = page.waitForRequest(
    (request) =>
      new URL(request.url()).pathname === "/api/v1/policies/validate" &&
      JSON.stringify((request.postDataJSON() as { rules: unknown[] }).rules[0]).includes('"op":"contains"'),
  );
  await json.fill(JSON.stringify(rules, null, 2));
  await checked;
  await expect(page.getByText(t.policies.problemCount(3))).toBeVisible();

  await page.getByRole("radio", { name: t.policies.viewTable }).click();
  await page.getByRole("row", { name: new RegExp(first.name) }).click();
  const sheet = page.getByRole("dialog", { name: t.policies.editRule });
  await expect(sheet.getByRole("combobox", { name: t.policies.conditionControl.field(1) })).toHaveAccessibleDescription(t.errors.field.invalid);
  await expect(sheet.getByRole("combobox", { name: t.policies.conditionControl.operator(1) })).toHaveAccessibleDescription(t.errors.field.not_allowed);
  await expect(sheet.getByText(`priority: ${t.errors.field.invalid}`)).toBeVisible();
});

test("JSON that would mean something other than it says holds Save and says where", async ({ page, seed }) => {
  await page.goto(`/policies/${seed.policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });
  const when = [{ field: "arg", op: "contains", value: "x" }];

  // A misspelled member would be dropped, and a built-in rule with conditions read as declarative: both are refused.
  await json.fill(JSON.stringify([{ name: "SQL", hook: "sql", expression: "x", type: "declarative", actoin: "block", when }]));
  await expect(page.getByText(t.policies.jsonUnknown("actoin"))).toBeVisible();
  await expect(saveVersion).toBeDisabled();
  await json.fill(JSON.stringify([{ name: "SQL", hook: "sql", expression: "x", type: "builtin", when }]));
  await expect(page.getByText(t.policies.jsonContradiction)).toBeVisible();
  await expect(page.getByText("/0/when", { exact: true })).toBeVisible();
  await expect(saveVersion).toBeDisabled();
});

test("a draft changed while offline is never shown as checked, and checks once back online", async ({ page, seed }) => {
  await page.goto(`/policies/${seed.policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  const original = await json.inputValue();
  const saveVersion = page.getByRole("button", { name: t.policies.saveVersion });

  await json.fill(original.replace('"action": "block"', '"action": "log"'));
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await page.context().setOffline(true);
  // The previous draft's verdict does not stand in for this one.
  await json.fill(original.replace('"action": "block"', '"action": "ignore"'));
  await expect(page.getByText(t.policies.checkFailed)).toBeVisible();
  await expect(saveVersion).toBeDisabled();
  await page.context().setOffline(false);
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await expect(saveVersion).toBeEnabled();
});

test("a check that fails after the save dialog opened holds its Save, and nothing is written", async ({ page, seed, api: client }) => {
  const { data: policy } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} held save`,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "sql_userinput", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  const versions: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === `/api/v1/policies/${policy.id}/versions`) versions.push(request.url());
  });
  await page.clock.install();
  await page.goto(`/policies/${policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const json = page.getByRole("textbox", { name: t.policies.viewJson });
  await json.fill((await json.inputValue()).replace('"action": "block"', '"action": "log"'));
  await expect(page.getByText(t.policies.allValid)).toBeVisible();
  await page.getByRole("button", { name: t.policies.saveVersion }).click();
  const dialog = page.getByRole("dialog", { name: t.policies.saveTitle });
  await expect(dialog.getByRole("button", { name: t.policies.saveVersion })).toBeEnabled();

  // From here every check fails. The session ends at the next background refresh and the same person signs in again,
  // which checks every read anew, this draft's verdict included.
  await page.route(/\/api\/v1\/policies\/validate$/, (route) => route.abort("failed"));
  let ended = false;
  await page.route(/\/api\/v1\/applications$/, (route) => {
    if (ended || route.request().method() !== "GET") return route.continue();
    ended = true;
    return route.fulfill({ status: 401, json: { error: "unauthorized", message: "session ended" } });
  });
  await page.clock.fastForward("01:01");
  const expired = page.getByRole("dialog", { name: t.auth.expiredTitle });
  await expired.getByLabel(t.auth.password).fill(adminCredentials().password);
  await expired.getByRole("button", { name: t.auth.signIn, exact: true }).click();
  await expect(expired).toBeHidden();
  const renewed = await page.evaluate(() => (JSON.parse(localStorage.getItem("ohmyrasp.session") ?? "{}") as { token?: string }).token);
  try {
    await expect(dialog.getByRole("button", { name: t.policies.saveVersion })).toBeDisabled();
    await dialog.getByRole("button", { name: t.policies.saveVersion }).click({ force: true });
    expect(versions).toEqual([]);
  } finally {
    // The session this test signed in again is not the stored one teardown ends.
    if (renewed) await signOut(renewed);
  }
});

test("an earlier default for all applications is listed and restoring it asks first", async ({ page, seed }) => {
  // The default for all applications reaches every instance of the shared stack, so this test reads a routed history and
  // cancels the restore instead of changing it.
  const target = { policy_id: seed.policy.id, policy_name: seed.policy.name, version: 1 };
  const installation = { kind: "installation" };
  await page.route(/\/policy-assignments\/history\?.*scope_kind=installation/, (route) =>
    route.fulfill({
      json: contract(zListPolicyAssignmentHistoryResponse, {
        items: [
          { id: "pa_current", scope: installation, created_at: "2026-12-18T09:00:00Z" },
          { id: "pa_earlier", scope: installation, target, canary_percent: 100, created_at: "2026-12-17T09:00:00Z", superseded_at: "2026-12-18T09:00:00Z" },
        ],
      }),
    }),
  );
  await page.route(/\/policy-assignments\/preview$/, (route) =>
    route.fulfill({
      json: contract(zPreviewPolicyAssignmentResponse, {
        revision: 7,
        target,
        canary_percent: 100,
        affected_agents: 3,
        changes: [{ to: target, agents: 3 }],
        overridden_scopes: [],
      }),
    }),
  );
  const changes: string[] = [];
  page.on("request", (request) => request.method() === "POST" && /\/policy-assignments$/.test(request.url()) && changes.push(request.url()));

  await page.goto("/policies");
  const panel = page.getByRole("region", { name: t.policies.installationDefault });
  await panel.getByRole("button", { name: t.protection.history }).click();
  const history = panel.getByRole("list", { name: t.protection.history });
  await expect(history.getByRole("listitem")).toHaveCount(2);
  await expect(history.getByRole("listitem").first()).toContainText(t.protection.unassignedRow);

  await history.getByRole("listitem").nth(1).getByRole("button", { name: t.protection.restore }).click();
  const confirm = page.getByRole("dialog", { name: t.protection.restoreTitle(seed.policy.name, 1) });
  await expect(confirm.getByRole("button", { name: t.protection.restore })).toBeEnabled();
  await confirm.getByRole("button", { name: t.common.cancel }).click();
  await expect(confirm).toBeHidden();
  expect(changes).toEqual([]);
});

test("conditions left behind by switching a rule to built-in neither hold Apply nor go into the rule", async ({ page, seed, api: client }) => {
  const { data: policy } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} switched type`,
      rules: [{ name: "Block SQL tautology", hook: "sql", algorithm: "sql_userinput", action: "block", severity: "high", expression: "' OR '1'='1" }],
    },
  });
  const rule = `${seed.tag} built-in after all`;
  await page.goto(`/policies/${policy.id}`);
  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("button", { name: t.policies.addRule }).click();
  const sheet = page.getByRole("dialog", { name: t.policies.newRule });
  await sheet.getByLabel(t.policies.name, { exact: true }).fill(rule);
  await sheet.getByRole("combobox", { name: t.policies.hook }).click();
  await page.getByRole("option", { name: "sql", exact: true }).click();
  await sheet.getByRole("radio", { name: t.policies.ruleType.declarative }).click();
  await sheet.getByRole("button", { name: t.policies.addCondition }).click();
  await sheet.getByRole("radio", { name: t.policies.ruleType.builtin }).click();
  await sheet.getByLabel(t.policies.expression).fill("' OR '1'='1");
  await sheet.getByRole("button", { name: t.policies.addRule }).click();
  await expect(sheet).toBeHidden();

  await page.getByRole("radio", { name: t.policies.viewJson }).click();
  const rules = JSON.parse(await page.getByRole("textbox", { name: t.policies.viewJson }).inputValue()) as { name: string; when?: unknown }[];
  expect(rules.find((candidate) => candidate.name === rule)).not.toHaveProperty("when");
});

test("a rule that reads the server's URI says so, tests against what was recorded, and explains why it cannot be assigned", async ({
  page,
  seed,
  api: client,
}) => {
  const rule = { name: "Deny reports", hook: "request", type: "declarative" as const, action: "block" as const, uriSource: "container" as const };
  const { data: policy } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} container uri`,
      application_id: seed.application.id,
      rules: [{ ...rule, when: [{ field: "request.uri", op: "starts_with", value: "/reports" }] }],
    },
  });
  await page.goto(`/policies/${policy.id}`);
  await page.getByRole("row").filter({ hasText: rule.name }).getByRole("link").click();
  const sheet = page.getByRole("dialog", { name: rule.name });
  await expect(sheet.getByText(t.policies.uriSources.container)).toBeVisible();

  // The application's URI alone does not answer for the server's.
  await sheet.getByRole("radio", { name: t.policies.testSample }).click();
  await sheet.getByLabel(t.policies.attributes).fill('{"request.uri":"/reports"}');
  await sheet.getByRole("button", { name: t.policies.runTest }).click();
  await expect(sheet.getByText(t.policies.undecided, { exact: true })).toBeVisible();
  await expect(sheet.getByText(t.policies.uriNotRecorded)).toBeVisible();
  await sheet.getByLabel(t.policies.attributes).fill('{"container_uri":"/reports","uri_source":"container"}');
  await sheet.getByRole("button", { name: t.policies.runTest }).click();
  await expect(sheet.getByText(t.policies.matched, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: t.policies.assignAction }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: t.policies.assignWhere }).click();
  await page.getByRole("option", { name: seed.application.name, exact: true }).click();
  await expect(dialog.getByText(t.policies.readsContainerUri)).toBeVisible();
  await expect(dialog.getByRole("button", { name: t.policies.assignAction })).toBeDisabled();
});

test("a policy set to only log in one go says what that changed, and assigning it says what each instance will run", async ({ page, seed, api: client }) => {
  const options = { client, throwOnError: true } as const;
  const { data: created } = await createApplication({
    ...options,
    body: { name: `${seed.tag} logs first`, environments: [{ name: "production", kind: "production" }] },
  });
  const app = created.application;
  const agent = agentClient(app.id, created.secret);
  await agent.register({ environment_id: app.environments[0]!.id, hostname: `${seed.tag}-logs-first`, runtime: "java", version: "1.0.0" });
  const rules = ["sql_userinput", "sql_policy"].map((algorithm) => ({
    name: algorithm,
    hook: "sql",
    algorithm,
    action: "block" as const,
    severity: "high" as const,
  }));
  const { data: policy } = await createPolicy({ ...options, body: { name: `${seed.tag} logs first`, application_id: app.id, rules } });
  const scope = { kind: "application" as const, application_id: app.id };
  const draft = { scope, action: "assign" as const, policy_id: policy.id, version: 1, canary_percent: 100 };
  const { data: preview } = await previewPolicyAssignment({ ...options, body: draft });
  await createPolicyAssignment({ ...options, body: { ...draft, expected_revision: preview.revision } });

  await page.goto(`/policies/${policy.id}`);
  const running = page.getByRole("list", { name: t.policies.runsIn(app.name) });
  await expect(running).toContainText(t.policies.onInstances("1", "1"));

  await page.getByRole("button", { name: t.policies.editRules }).click();
  await page.getByRole("checkbox", { name: t.common.selectAll }).click();
  await page.getByRole("button", { name: t.policies.setTo(t.policies.ruleAction.log) }).click();
  await page.getByRole("button", { name: t.policies.saveVersion }).click();
  await page.getByRole("dialog", { name: t.policies.saveTitle }).getByRole("button", { name: t.policies.saveVersion }).click();
  await expect(page.getByRole("heading", { name: t.policies.version(2) })).toBeVisible();

  await page.getByRole("button", { name: t.policies.changesSince(1) }).click();
  const changes = page.getByRole("list", { name: t.policies.ruleChanges });
  await expect(changes.getByText(t.policies.fromTo(t.policies.action, t.policies.ruleAction.block, t.policies.ruleAction.log))).toHaveCount(2);

  // Saved is not running: the instance keeps version 1 until version 2 is assigned, and the dialog says so before it is.
  await expect(running.getByRole("link", { name: `${policy.name} v1` })).toBeVisible();
  await page.getByRole("button", { name: t.policies.updateTo(2) }).click();
  const dialog = page.getByRole("dialog", { name: t.policies.assignTitle(app.name) });
  await expect(dialog.getByText(t.policies.goFrom(1, t.policies.instances(1, "1")))).toBeVisible();
  await expect(dialog.getByRole("listitem").filter({ hasText: `${policy.name} v1` })).toContainText(`${policy.name} v2`);
  await dialog.getByRole("button", { name: t.policies.assignAction }).click();
  await expect(dialog).toBeHidden();
  await expect(running.getByRole("link", { name: `${policy.name} v2` })).toBeVisible();
});

test("testing a rule against an attack says which of its conditions the attack does not meet", async ({ page, seed, api: client }) => {
  const { data: policy } = await createPolicy({
    client,
    throwOnError: true,
    body: {
      name: `${seed.tag} other algorithm`,
      rules: [{ name: "Stacked statements only", hook: "sql", algorithm: "sql_policy", action: "block", severity: "high" }],
    },
  });
  await page.goto(`/policies/${policy.id}`);
  await page.getByRole("row").filter({ hasText: "Stacked statements only" }).getByRole("link").click();
  const sheet = page.getByRole("dialog", { name: "Stacked statements only" });
  await sheet.getByRole("radiogroup", { name: t.policies.testRecorded }).getByRole("radio").first().click();
  await sheet.getByRole("button", { name: t.policies.runTest }).click();
  await expect(sheet.getByText(t.policies.notMatched, { exact: true })).toBeVisible();
  await expect(sheet.getByRole("listitem").filter({ hasText: "sql_policy" })).toContainText(`${t.policies.eventHas} sql_userinput`);
});
