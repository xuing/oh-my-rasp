import type { Page } from "@playwright/test";
import { expect, t, test } from "./fixtures";
import { pages } from "./pages";

/** How far the page, or any table inside its scrolling wrapper, reaches past the screen's width. */
async function sidewaysOverflow(page: Page) {
  return page.evaluate(() => {
    const root = document.documentElement;
    const tables = [...document.querySelectorAll("table")].map((table) => table.scrollWidth - (table.parentElement?.clientWidth ?? table.scrollWidth));
    return Math.max(root.scrollWidth - root.clientWidth, ...tables);
  });
}

test("no page or table scrolls sideways on a phone", async ({ page, seed }) => {
  for (const { path, name } of pages(seed.application.id)) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect(await sidewaysOverflow(page), `${path} overflows by`).toBeLessThanOrEqual(0);
  }
});

test("on a phone a table row stacks its columns, and its name still opens it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(row.getByRole("button").or(row.getByRole("link")).first()).toBeInViewport();
  const width = await row.evaluate((element) => element.getBoundingClientRect().width);
  expect(width).toBeLessThanOrEqual(390);
  await row.getByText(seed.attack.message).click();
  await expect(page.getByRole("dialog")).toBeVisible();
});

test("the menu reaches every page on a phone and closes behind it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  for (const { path, name } of pages(seed.application.id)) {
    await page.getByRole("button", { name: t.nav.openMenu }).click();
    const menu = page.getByRole("dialog", { name: t.nav.openMenu });
    await menu.getByRole("link", { name, exact: true }).click();
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL((url) => url.pathname === path);
    await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
  }
});

test("the phone menu is a modal surface: announced as modal, and Escape gives focus back to the button that opened it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const open = page.getByRole("button", { name: t.nav.openMenu });
  await open.click();
  const menu = page.getByRole("dialog", { name: t.nav.openMenu });
  await expect(menu).toHaveAttribute("aria-modal", "true");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(open).toBeFocused();
});
