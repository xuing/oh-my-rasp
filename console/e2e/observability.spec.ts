import { zGetObservabilityAnalyticsResponse } from "../src/api/gen/zod.gen";
import { getObservabilityAnalytics } from "../src/api/gen/sdk.gen";
import { formatBytes, formatDuration, formatPercent } from "../src/i18n/format";
import { contract, expect, t, test } from "./fixtures";

test("every dataset shows its numbers, or says it is unavailable", async ({ page, seed, api: client }) => {
  const { data: report } = await getObservabilityAnalytics({
    client,
    throwOnError: true,
    query: { application_id: seed.application.id, from: new Date(Date.now() - 86_400_000).toISOString() },
  });
  const sections = [
    { title: t.observability.latency, dataset: report.detection_latency, empty: t.observability.noSamples },
    { title: t.observability.ruleCost, dataset: report.rule_overhead, empty: t.observability.noSamples },
    { title: t.observability.agentOverhead, dataset: report.agent_overhead, empty: t.observability.performanceEmpty },
    { title: t.observability.policyPerformance, dataset: report.policy_performance, empty: t.observability.performanceEmpty },
  ];

  await page.goto(`/apps/${seed.application.id}/observability`);
  await expect(page.getByRole("heading", { level: 1, name: t.nav.observability, exact: true })).toBeVisible();
  for (const { title, dataset, empty } of sections) {
    await expect(page.getByRole("heading", { level: 2, name: title, exact: true })).toBeVisible();
    // Samples can still be arriving, so a dataset that was empty a moment ago may show either.
    if (dataset.available) await expect(page.getByRole("table", { name: title, exact: true }).or(page.getByText(empty)).first()).toBeVisible();
  }
  const unavailable = sections.filter(({ dataset }) => !dataset.available).length;
  await expect(page.getByText(t.observability.unavailable)).toHaveCount(unavailable);
});

test("the time range can be changed", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/observability`);
  await page.getByRole("combobox", { name: t.time.range }).click();
  await page.getByRole("option", { name: t.time.last7d, exact: true }).click();
  await expect(page).toHaveURL(/[?&]range=7d/);
  await expect(page.getByRole("heading", { level: 2, name: t.observability.latency, exact: true })).toBeVisible();
});

test("each section shows the numbers it was given, and the rolling window moves forward on every refresh", async ({ page, seed }) => {
  const starts: number[] = [];
  await page.clock.install();
  await page.route(/\/api\/v1\/analytics\/observability\?/, async (route) => {
    const from = new URL(route.request().url()).searchParams.get("from");
    starts.push(Date.parse(from ?? ""));
    await route.fulfill({
      json: contract(zGetObservabilityAnalyticsResponse, {
        window: { from: from ?? "", to: new Date().toISOString() },
        detection_latency: {
          available: true,
          items: [{ hook: "sql", samples: 3, average_latency_us: 1500, p50_latency_us: 1200, p95_latency_us: 2500, max_latency_us: 4000 }],
        },
        rule_overhead: {
          available: true,
          items: [
            {
              hook: "sql",
              algorithm: "sql_userinput",
              policy_id: seed.policy.id,
              policy_name: seed.policy.name,
              policy_version: 1,
              executions: 10,
              blocked: 2,
              average_latency_us: 800,
              max_latency_us: 900,
            },
          ],
        },
        agent_overhead: {
          available: true,
          items: [
            {
              agent_id: seed.agent.id,
              samples: 5,
              cpu_overhead_pct: 2.5,
              memory_overhead_bytes: 32 * 1024 * 1024,
              hook_latency_p95_us: 900,
              rule_eval_p95_us: 300,
            },
          ],
        },
        policy_performance: {
          available: true,
          items: [{ policy_id: seed.policy.id, policy_version: 1, samples: 4, cpu_overhead_pct: 1.5, hook_latency_p95_us: 1100, rule_eval_p95_us: 450 }],
        },
      }),
    });
  });
  const us = (micros: number) => formatDuration("en", micros);
  const table = (name: string) => page.getByRole("table", { name, exact: true });

  await page.goto(`/apps/${seed.application.id}/observability`);
  for (const value of [us(1200), us(2500), us(4000)]) await expect(table(t.observability.latency)).toContainText(value);
  for (const value of [us(800), us(8000)]) await expect(table(t.observability.ruleCost)).toContainText(value);
  for (const value of [formatPercent("en", 0.025), formatBytes("en", 32 * 1024 * 1024), us(900), us(300)]) {
    await expect(table(t.observability.agentOverhead)).toContainText(value);
  }
  for (const value of [formatPercent("en", 0.015), us(1100), us(450)]) await expect(table(t.observability.policyPerformance)).toContainText(value);

  // A minute later the page refreshes, and the window starts a minute later too.
  await expect.poll(() => starts.length).toBe(1);
  await page.clock.fastForward("01:01");
  await expect.poll(() => starts.length).toBeGreaterThan(1);
  expect(starts.at(-1)! - starts[0]!).toBeGreaterThanOrEqual(60_000);
});
