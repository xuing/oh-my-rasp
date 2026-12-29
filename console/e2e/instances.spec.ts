import type { Agent, AgentList } from "../src/api/gen/types.gen";
import { zAgent, zListAgentsResponse } from "../src/api/gen/zod.gen";
import { contract, expect, refetchInBackground, t, test } from "./fixtures";

test("the seeded host is listed online with its version and policy", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/instances`);
  const row = page.getByRole("row").filter({ hasText: seed.agent.hostname });
  await expect(row).toBeVisible();
  await expect(row.getByText(t.agents.status.online)).toBeVisible();
  await expect(row).toContainText("1.0.0");
  await expect(row).toContainText(seed.environment.name);
  await expect(row).toContainText(seed.policy.name);
});

test("a cancelled rename cannot be sent while its dialog fades out", async ({ page, seed }) => {
  const sent: string[] = [];
  page.on("request", (request) => void (request.method() === "PATCH" && sent.push(request.url())));
  await page.goto(`/apps/${seed.application.id}/instances?agent=${seed.agent.id}`);
  await page.getByRole("button", { name: t.instances.rename }).click();
  const dialog = page.getByRole("dialog", { name: t.instances.rename });
  await dialog.getByLabel(t.instances.alias).fill(`${seed.tag}-cancelled`);
  const submit = await dialog.getByRole("button", { name: t.instances.rename }).boundingBox();
  await page.addStyleTag({ content: "[data-state=closed] { animation-duration: 1s !important }" });
  await dialog.getByRole("button", { name: t.common.cancel }).click();

  const closing = page.locator("[role=dialog][data-state=closed]");
  await expect(closing).toBeVisible();
  await page.mouse.click(submit!.x + submit!.width / 2, submit!.y + submit!.height / 2);
  await expect(closing).toHaveCount(0);
  expect(sent).toEqual([]);
});

test("an instance opens from the keyboard, and its alias shows in the list", async ({ page, seed }) => {
  const alias = `${seed.tag}-alias`;
  await page.goto(`/apps/${seed.application.id}/instances`);
  const row = page.getByRole("row").filter({ hasText: seed.agent.hostname });

  await row.getByRole("link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/[?&]agent=/);
  const sheet = page.getByRole("dialog", { name: seed.agent.hostname });
  await expect(sheet).toContainText(t.instances.hostname);
  await expect(sheet).toContainText(seed.policy.name);

  const rename = async (value: string) => {
    await page.getByRole("button", { name: t.instances.rename }).click();
    const dialog = page.getByRole("dialog", { name: t.instances.rename });
    await dialog.getByLabel(t.instances.alias).fill(value);
    await dialog.getByRole("button", { name: t.instances.rename }).click();
    await expect(dialog).toBeHidden();
  };

  // A cancelled rename leaves nothing behind for the next one.
  await page.getByRole("button", { name: t.instances.rename }).click();
  let renaming = page.getByRole("dialog", { name: t.instances.rename });
  await renaming.getByLabel(t.instances.alias).fill(`${seed.tag}-discarded`);
  await renaming.getByRole("button", { name: t.common.cancel }).click();
  await expect(renaming).toBeHidden();
  await page.getByRole("button", { name: t.instances.rename }).click();
  renaming = page.getByRole("dialog", { name: t.instances.rename });
  await expect(renaming.getByLabel(t.instances.alias)).toHaveValue("");
  await renaming.getByRole("button", { name: t.common.cancel }).click();
  await expect(renaming).toHaveCount(0);

  await rename(alias);
  await expect(page.getByText(t.instances.renamed(seed.agent.hostname, alias))).toBeVisible();
  await expect(page.getByRole("dialog", { name: alias })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page).not.toHaveURL(/[?&]agent=/);
  const renamed = page.getByRole("row").filter({ hasText: alias });
  await expect(renamed).toBeVisible();
  await expect(renamed).toContainText(seed.agent.hostname);

  // Put the seeded host back as it was.
  await renamed.getByRole("link").click();
  await rename("");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("row").filter({ hasText: alias })).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: seed.agent.hostname })).toBeVisible();
});

test("an environment the application does not have is not found, never the whole application", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/instances?env=${seed.tag}-missing`);
  await expect(page.getByText(t.notFound.title)).toBeVisible();
  await expect(page.getByRole("table")).toHaveCount(0);
});

test("a removal confirmed for selected instances is withdrawn when a refresh drops one, and the row does not come back selected", async ({ page, seed }) => {
  // The list answers with the seeded instance and a copy of it under another id, until the copy is dropped.
  const ghostName = `${seed.tag} ghost`;
  let withGhost = true;
  await page.route(/\/api\/v1\/agents\?/, async (route) => {
    const response = await route.fetch();
    const list = (await response.json()) as AgentList;
    const [first] = list.items;
    const items = withGhost && first ? [...list.items, { ...first, id: `${first.id}-ghost`, display_name: ghostName }] : list.items;
    await route.fulfill({ response, json: contract(zListAgentsResponse, { items, total: items.length }) });
  });
  const removals: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/agents/batch-delete") removals.push(request.url());
  });
  await page.clock.install();
  await page.goto(`/apps/${seed.application.id}/instances`);
  const ghost = page.getByRole("row").filter({ hasText: ghostName });
  await ghost.getByRole("checkbox").check();
  await page.getByRole("button", { name: t.instances.delete, exact: true }).click();
  const confirm = page.getByRole("dialog", { name: t.instances.deleteTitle(1) });
  await expect(confirm).toBeVisible();

  withGhost = false;
  await refetchInBackground(page);
  await expect(ghost).toHaveCount(0);
  await expect(confirm).toBeHidden();
  expect(removals).toEqual([]);

  withGhost = true;
  await refetchInBackground(page);
  await expect(ghost.getByRole("checkbox")).not.toBeChecked();
  await expect(page.getByRole("button", { name: t.instances.delete, exact: true })).toHaveCount(0);
});

test("hook misses reported only as a count of suppressed ones still show", async ({ page, seed }) => {
  // The contract makes both parts optional; this agent reports only the ones it did not list one by one.
  await page.route(new RegExp(`/api/v1/agents/${seed.agent.id}$`), async (route) => {
    const response = await route.fetch();
    const agent = (await response.json()) as Agent;
    const runtime_state = { ...agent.runtime_state, hook_misses_suppressed: 7 };
    delete runtime_state.hook_misses_count;
    await route.fulfill({ response, json: contract(zAgent, { ...agent, runtime_state }) });
  });
  await page.goto(`/apps/${seed.application.id}/instances?agent=${seed.agent.id}`);
  const sheet = page.getByRole("dialog");
  await expect(sheet.getByText(t.instances.hookMissesSuppressedOnly("7"))).toBeVisible();
});
