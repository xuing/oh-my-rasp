import type { Page } from "@playwright/test";
import { ja } from "../src/i18n/ja";
import { zh } from "../src/i18n/zh";
import { adminPages, appPages, organizationPages } from "../src/shell/nav";
import { expect, t, test } from "./fixtures";

const heading = (page: Page, name: string) => page.getByRole("heading", { level: 1, name, exact: true });

test("the console opens on the application used last", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  await expect(heading(page, t.nav.threats)).toBeVisible();

  await page.goto("/");
  await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/overview$`));
  await expect(heading(page, t.nav.overview)).toBeVisible();
});

test("links of the previous console redirect to their new place", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);

  await page.goto("/threats");
  await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/threats$`));
  await expect(heading(page, t.nav.threats)).toBeVisible();

  await page.goto("/access");
  await expect(page).toHaveURL(/\/admin\/users$/);
  await expect(heading(page, t.nav.users)).toBeVisible();
});

test("every page in the sidebar opens with its heading", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
  const destinations = [
    ...appPages.map(({ to, label }) => ({ path: to.replace("$appId", seed.application.id), name: label(t) })),
    ...[...organizationPages, ...adminPages].map(({ to, label }) => ({ path: to, name: label(t) })),
  ];
  expect(destinations).toHaveLength(appPages.length + organizationPages.length + adminPages.length);

  for (const { path, name } of destinations) {
    await sidebar.getByRole("link", { name, exact: true }).click();
    await expect(page).toHaveURL((url) => url.pathname === path);
    await expect(heading(page, name)).toBeVisible();
  }
});

test("the command menu opens with Ctrl+K and reaches a page", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(heading(page, t.nav.overview)).toBeVisible();

  await page.keyboard.press("Control+k");
  const menu = page.getByRole("dialog", { name: t.shell.commandMenu });
  await expect(menu).toBeVisible();
  await menu.getByRole("combobox").fill(t.nav.policies);
  await menu.getByRole("option", { name: t.nav.policies, exact: true }).click();

  await expect(menu).toBeHidden();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(heading(page, t.nav.policies)).toBeVisible();
});

test("switching the language relabels the sidebar, and switching back restores it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();

  await page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) }).click();
  await page.getByRole("menuitem", { name: t.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "简体中文" }).click();

  const chinese = page.getByRole("navigation", { name: zh.nav.sectionApplication, exact: true });
  await expect(chinese.getByRole("link", { name: zh.nav.policies, exact: true })).toBeVisible();
  await expect(heading(page, zh.nav.overview)).toBeVisible();
  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: new RegExp(`^${zh.shell.signedInAs("")}`) }).click();
  await page.getByRole("menuitem", { name: zh.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "English" }).click();

  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();
  await expect(heading(page, t.nav.overview)).toBeVisible();
});

test("switching the theme changes the document's theme class", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const chooseTheme = async (name: string) => {
    await page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) }).click();
    await page.getByRole("menuitem", { name: t.shell.theme }).click();
    await page.getByRole("menuitemradio", { name, exact: true }).click();
  };

  await chooseTheme(t.shell.themeDark);
  await expect(page.locator("html")).toHaveClass(/(^|\s)dark(\s|$)/);

  await chooseTheme(t.shell.themeLight);
  await expect(page.locator("html")).not.toHaveClass(/(^|\s)dark(\s|$)/);
});

test("in Japanese, enum labels, times and a failure all read in Japanese", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  await page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) }).click();
  await page.getByRole("menuitem", { name: t.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "日本語" }).click();

  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(row).toContainText(ja.events.severity.critical);
  await expect(row).not.toContainText(/ ago|just now/);

  // A read that fails explains itself in the reader's language too.
  await page.route(/\/api\/v1\/events\?/, (route) => route.fulfill({ status: 500, json: { error: "internal_error", message: "boom" } }));
  await page.reload();
  await expect(page.getByText(ja.errors.server)).toBeVisible();
});

test("an unknown page, however deep, is not found inside the shell, with navigation in reach", async ({ page }) => {
  for (const path of ["/no-such-page", "/no/such/page/at/all"]) {
    await page.goto(path);
    await expect(page.getByText(t.notFound.title)).toBeVisible();
    await expect(page.getByRole("link", { name: t.nav.applications, exact: true })).toBeVisible();
  }
});
