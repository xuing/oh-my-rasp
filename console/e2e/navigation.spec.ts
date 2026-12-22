import type { Page } from "@playwright/test";
import { createApplication, deleteApplication } from "../src/api/gen/sdk.gen";
import { ja } from "../src/i18n/ja";
import { zh } from "../src/i18n/zh";
import { pagePaths, pages } from "./pages";
import { adminPages, appPages, installationPages } from "../src/shell/nav";
import { expect, expectServerError, t, test } from "./fixtures";

const heading = (page: Page, name: string) => page.getByRole("heading", { level: 1, name, exact: true });

test("the console opens on the application used last", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/threats`);
  await expect(heading(page, t.nav.threats)).toBeVisible();

  await page.goto("/");
  await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/overview$`));
  await expect(heading(page, t.nav.overview)).toBeVisible();
});

test("links of the previous console redirect to their new place", async ({ page, seed }) => {
  // An application is the one used last once its page is shown.
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(heading(page, t.nav.overview)).toBeVisible();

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
  // The expected pages are listed independently of the navigation table, so removing one from both fails here.
  expect([...appPages, ...installationPages, ...adminPages].map(({ to }) => to).sort()).toEqual([...pagePaths].sort());
  for (const { path, name } of pages(seed.application.id)) {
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
  await menu.getByRole("combobox", { name: t.shell.search, exact: true }).fill(t.nav.policies);
  await menu.getByRole("option", { name: t.nav.policies, exact: true }).click();

  await expect(menu).toBeHidden();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(heading(page, t.nav.policies)).toBeVisible();
});

test("switching the language relabels the sidebar, and switching back restores it", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const sidebar = page.getByRole("navigation", { name: t.nav.sectionApplication, exact: true });
  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();

  await page.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
  await page.getByRole("menuitem", { name: t.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "简体中文" }).click();

  const chinese = page.getByRole("navigation", { name: zh.nav.sectionApplication, exact: true });
  await expect(chinese.getByRole("link", { name: zh.nav.policies, exact: true })).toBeVisible();
  await expect(heading(page, zh.nav.overview)).toBeVisible();
  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: new RegExp(`^${zh.shell.account} `) }).click();
  await page.getByRole("menuitem", { name: zh.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "English" }).click();

  await expect(sidebar.getByRole("link", { name: t.nav.policies, exact: true })).toBeVisible();
  await expect(heading(page, t.nav.overview)).toBeVisible();
});

test("switching the theme changes the document's theme class", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  const chooseTheme = async (name: string) => {
    await page.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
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
  await page.getByRole("button", { name: new RegExp(`^${t.shell.account} `) }).click();
  await page.getByRole("menuitem", { name: t.shell.language }).click();
  await page.getByRole("menuitemradio", { name: "日本語" }).click();

  const row = page.getByRole("row").filter({ hasText: seed.attack.message });
  await expect(row).toContainText(ja.events.severity.critical);
  await expect(row).not.toContainText(/ ago|just now/);

  // A read that fails explains itself in the reader's language too.
  await page.route(/\/api\/v1\/events\?/, (route) => route.fulfill({ status: 500, json: { error: "internal_error", message: "boom" } }));
  expectServerError(page, (response) => response.status() === 500 && /\/api\/v1\/events\?/.test(response.url()));
  await page.reload();
  await expect(page.getByText(ja.errors.server)).toBeVisible();
});

/** The shell's navigation is still there beside a not-found view, so the reader can go elsewhere. */
async function expectNotFoundInShell(page: Page) {
  await expect(page.getByText(t.notFound.title)).toBeVisible();
  await expect(page.getByRole("link", { name: t.nav.applications, exact: true })).toBeVisible();
}

test("an unknown page, however deep, is not found inside the shell, with navigation in reach", async ({ page }) => {
  for (const path of ["/no-such-page", "/no/such/page/at/all"]) {
    await page.goto(path);
    await expectNotFoundInShell(page);
  }
});

test("an application or environment the URL names but that does not exist is not found inside the shell", async ({ page, seed }) => {
  await page.goto("/apps/app_does_not_exist/overview");
  await expectNotFoundInShell(page);
  // A value the router reads as something other than text names no environment either; it never means "all of them".
  for (const env of ["env_does_not_exist", "123", "true", "", "%7B%7D"]) {
    await page.goto(`/apps/${seed.application.id}/protection?env=${env}`);
    await expectNotFoundInShell(page);
  }
});

test("an application deleted elsewhere while its page is open turns not found inside the shell at the next refresh", async ({ page, seed, api }) => {
  const { data: created } = await createApplication({
    client: api,
    throwOnError: true,
    body: { name: `${seed.tag} deleted while open`, environments: [{ name: "production", kind: "production" }] },
  });
  await page.clock.install();
  await page.goto(`/apps/${created.application.id}/overview`);
  await expect(heading(page, t.nav.overview)).toBeVisible();

  await deleteApplication({ client: api, throwOnError: true, path: { appID: created.application.id } });
  // The application list refreshes every minute.
  await page.clock.fastForward("01:01");
  await expectNotFoundInShell(page);
});

test("the command menu is a modal surface: announced as modal, and Escape gives focus back to where it was", async ({ page, seed }) => {
  await page.goto(`/apps/${seed.application.id}/overview`);
  await expect(heading(page, t.nav.overview)).toBeVisible();
  const search = page.getByRole("button", { name: new RegExp(`^${t.shell.commandMenu}`) });
  await search.click();
  const menu = page.getByRole("dialog", { name: t.shell.commandMenu });
  await expect(menu).toHaveAttribute("aria-modal", "true");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(search).toBeFocused();
});
