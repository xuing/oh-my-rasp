import { expect, t, test } from "./fixtures";

test("the attack count and rankings reflect the seeded attack", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.overview, exact: true })).toBeVisible();

  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
  const severities = page.getByRole("list", { name: t.overview.bySeverity });
  await expect(severities.getByRole("listitem").filter({ hasText: t.events.severity.critical })).toContainText("1");
  await expect(page.getByRole("list", { name: t.overview.byHook }).getByRole("link", { name: "sql", exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: t.overview.byAlgorithm }).getByRole("link", { name: "sql_userinput", exact: true })).toBeVisible();
});

test("choosing an environment narrows the view to it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
  const environment = page.getByRole("combobox", { name: t.shell.environment });

  // The seeded agent and its attack are in staging; the application's default environment, production, has none.
  await environment.click();
  await page.getByRole("option", { name: "production", exact: true }).click();
  await expect(page).toHaveURL(/[?&]env=/);
  // Nothing runs there, so the page says how to connect the first instance, to this environment.
  await expect(page.getByRole("heading", { name: t.connect.title })).toBeVisible();
  await expect(page.getByText(`OHMYRASP_ENVIRONMENT_ID=${new URL(page.url()).searchParams.get("env")}`)).toBeVisible();

  await environment.click();
  await page.getByRole("option", { name: seed.environment.name, exact: true }).click();
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();

  await environment.click();
  await page.getByRole("option", { name: t.shell.allEnvironments, exact: true }).click();
  await expect(page).not.toHaveURL(/[?&]env=/);
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
});

test("a refresh an hour later still covers the last 24 hours", async ({ page, seed }) => {
  await page.clock.install();
  const starts: number[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.endsWith("/analytics/overview")) starts.push(Date.parse(url.searchParams.get("from") ?? ""));
  });
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(page.getByText(t.overview.ofAttacks("1"))).toBeVisible();
  await expect.poll(() => starts.length).toBeGreaterThan(0);
  const first = starts.at(-1) ?? Number.NaN;

  await page.clock.fastForward("01:00:00");
  await expect.poll(() => (starts.at(-1) ?? first) - first).toBeGreaterThanOrEqual(3_600_000);
});

test("a hook in the rankings opens its attacks over the same period", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview?range=7d`);
  await page.getByRole("list", { name: t.overview.byHook }).getByRole("link", { name: "sql", exact: true }).click();
  await expect(page).toHaveURL(/\/threats\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("range")).toBe("7d");
  expect(url.searchParams.get("hook")).toBe("sql");
  // Threats opens on attacks, so the link has no type to say, and the list shows the seeded one.
  expect(url.searchParams.get("type")).toBeNull();
  await expect(page.getByRole("row").filter({ hasText: seed.attack.message })).toBeVisible();
  await expect(page.getByRole("combobox", { name: t.time.range })).toHaveText(t.time.last7d);
});
