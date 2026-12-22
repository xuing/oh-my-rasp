import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { expect, t, test } from "./fixtures";
import { pages } from "./pages";
import type { Seed } from "./seed";

/** Scans the page, or only the surface open over it: what lies behind one is dimmed and out of reach. */
async function expectAccessible(page: Page, where: string, surface?: string) {
  await page.waitForLoadState("networkidle");
  const scan = new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]);
  const { violations } = await (surface ? scan.include(surface) : scan).analyze();
  expect(
    violations.map((violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(" ")).join(" | ")}`),
    where,
  ).toEqual([]);
}

/** One of each kind of surface that opens over a page: what is read, what is filled in, and what is chosen from. */
const surfaces = (seed: Seed): { path: string; open: (page: Page) => Promise<void> }[] => {
  const press = (name: string) => (page: Page) => page.getByRole("button", { name, exact: true }).first().click();
  const follow = (row: string) => (page: Page) => page.getByRole("row").filter({ hasText: row }).getByRole("link").first().click();
  const app = `/apps/${seed.application.id}`;
  return [
    { path: `${app}/threats`, open: follow(seed.attack.message) },
    { path: `${app}/threats`, open: press(t.threats.instance) },
    { path: `${app}/instances`, open: follow(seed.agent.hostname) },
    { path: `${app}/software`, open: follow(seed.dependency.name) },
    { path: `${app}/protection`, open: press(t.policies.change) },
    { path: `/policies/${seed.policy.id}`, open: follow("Block SQL tautology") },
    { path: "/policies", open: press(t.policies.create) },
    { path: "/alerts", open: press(t.alerts.newRule) },
    { path: "/applications", open: press(t.applications.create) },
    { path: "/admin/users", open: press(t.users.addUser) },
  ];
};

for (const theme of ["light", "dark"] as const) {
  test.describe(`in the ${theme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((value) => localStorage.setItem("ohmyrasp.theme", value), theme);
    });

    test("every page passes an accessibility scan: landmarks, names, contrast, targets", async ({ page, seed }) => {
      for (const { path, name } of pages(seed.application.id)) {
        await page.goto(path);
        await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
        await expectAccessible(page, `${theme} ${path}`);
      }
    });

    for (const [screen, viewport] of Object.entries({ desk: { width: 1280, height: 720 }, phone: { width: 390, height: 844 } })) {
      test(`every kind of sheet and dialog passes the same scan at the width of a ${screen}`, async ({ page, seed }) => {
        await page.setViewportSize(viewport);
        for (const { path, open } of surfaces(seed)) {
          await page.goto(path);
          await open(page);
          const surface = page.getByRole("dialog");
          await expect(surface).toBeVisible();
          // Colours are blended while it fades in.
          await surface.evaluate((element) => Promise.all(element.getAnimations().map((animation) => animation.finished)));
          await expectAccessible(page, `${theme} ${screen}, over ${path}`, "[role=dialog]");
        }
      });
    }
  });
}
