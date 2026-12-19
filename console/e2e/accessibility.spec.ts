import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "./fixtures";
import { pages } from "./pages";

for (const theme of ["light", "dark"] as const) {
  test.describe(`in the ${theme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((value) => localStorage.setItem("ohmyrasp.theme", value), theme);
    });

    test("every page passes an accessibility scan: landmarks, names, contrast, targets", async ({ page, seed }) => {
      for (const { path, name } of pages(seed.application.id)) {
        await page.goto(path);
        await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
        await page.waitForLoadState("networkidle");
        const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
        expect(
          violations.map((violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(" ")).join(" | ")}`),
          `${theme} ${path}`,
        ).toEqual([]);
      }
    });
  });
}
