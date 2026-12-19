import { adminCredentials } from "./env";
import { expect, t, test } from "./fixtures";

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a protected link asks for sign-in, refuses a wrong password, then opens where it pointed", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/threats`);
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();

    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(`${password}-wrong`);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page.getByText(t.errors.invalidCredentials)).toBeVisible();

    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${seed.application.id}/threats`));
    await expect(page.getByRole("heading", { name: t.nav.threats })).toBeVisible();
  });
});

test.describe("signed in through the form", () => {
  // Its own session: signing out revokes the token, and the stored admin token is shared by every other test.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("signing out returns to the sign-in page and forgets the session", async ({ page, seed }) => {
    const { email, password } = adminCredentials();
    await page.goto(`/apps/${seed.application.id}/overview`);
    await page.getByLabel(t.auth.email).fill(email);
    await page.getByLabel(t.auth.password).fill(password);
    await page.getByRole("button", { name: t.auth.signIn }).click();
    await expect(page.getByRole("heading", { name: t.nav.overview })).toBeVisible();

    await page.getByRole("button", { name: new RegExp(`^${t.shell.signedInAs("")}`) }).click();
    await page.getByRole("menuitem", { name: t.auth.signOut }).click();
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
    await page.goto(`/apps/${seed.application.id}/overview`);
    await expect(page.getByRole("heading", { name: t.auth.title })).toBeVisible();
  });
});
