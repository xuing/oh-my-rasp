import { getObservabilityAnalytics } from "../src/api/gen/sdk.gen";
import { adminClient } from "./api";
import { expect, t, test } from "./fixtures";

test("every dataset shows its numbers, or says it is unavailable", async ({ page, seed }) => {
  const { client } = await adminClient();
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
