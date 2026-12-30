import { readFileSync } from "node:fs";
import type { z } from "zod";
import { test as base, type BrowserContext, expect, type Locator, type Page, type Response } from "@playwright/test";
import { en } from "../src/i18n/en";
import { adminClient, type Client, signOut } from "./api";
import { statePath } from "./env";
import { recordCreation } from "./owned";
import { reportAttack, type Reporter, reportIn, type Seed, startReporter } from "./seed";

/**
 * A routed answer, checked against the operation's generated response schema before it is served: a fixture the console
 * would reject as off-contract fails here, naming the member, instead of as a console error after the fact. Like the
 * client's own validation it only checks, and serves the value as written.
 */
export function contract<T>(schema: z.ZodType, value: T): T {
  schema.parse(value);
  return value;
}

/** The 5xx answers a test routes on purpose, per browser context; any other 5xx still fails the test. */
const expectedServerErrors = new WeakMap<BrowserContext, ((response: Response) => boolean)[]>();

/** Declares a 5xx the test produces itself (a routed failure), so the guard does not count it. */
export function expectServerError(page: Page, matches: (response: Response) => boolean) {
  const context = page.context();
  expectedServerErrors.set(context, [...(expectedServerErrors.get(context) ?? []), matches]);
}

/**
 * Every test fails on a console error, an uncaught page error or an undeclared 5xx answer from the API, in any tab of
 * its browser context. The console logs an error when a response does not match the generated contract, so this also
 * catches server/client drift. What the browser creates goes into the run's ownership ledger, as what `api` creates
 * does, and a creation the ledger cannot record fails the test.
 */
export const test = base.extend<{ seed: Seed; own: Reporter; attack: { message: string; source: string }; guard: void }, { api: Client }>({
  /** The suite's own client for setting up a test, one signed-in session per worker, ended when the worker is. */
  api: [
    async ({}, use) => {
      const { client, session } = await adminClient();
      await use(client);
      await signOut(session.token);
    },
    { scope: "worker" },
  ],
  /** The seeded application and its instance, which reports in as each test starts, as a running agent would. */
  seed: async ({}, use) => {
    const seed = JSON.parse(readFileSync(statePath("seed.json"), "utf8")) as Seed;
    await reportIn(seed);
    await use(seed);
  },
  /** An application of the test's own, for a test that reports events or changes them: the seeded one's are counted by others. */
  own: async ({ api, seed }, use, testInfo) => use(await startReporter(api, `${seed.tag} own ${testInfo.testId}`, `${seed.tag}-${testInfo.testId}`)),
  /** An attack on the test's own application. */
  attack: async ({ own, seed }, use) => use(await reportAttack(own, `${seed.tag} attack of its own`)),
  guard: [
    async ({ context }, use) => {
      const problems: string[] = [];
      const recordings: Promise<void>[] = [];
      context.on("response", (response) => {
        recordings.push(
          recordCreation(response.request().method(), response.url(), response.status(), () => response.json()).catch((error: unknown) => {
            problems.push(`ledger: ${error instanceof Error ? error.message : String(error)}`);
          }),
        );
        const expected = expectedServerErrors.get(context) ?? [];
        if (response.status() >= 500 && !expected.some((matches) => matches(response))) {
          problems.push(`${response.status()} ${response.request().method()} ${response.url()}`);
        }
      });
      context.on("console", (message) => {
        // Chrome logs every 4xx as "Failed to load resource"; expected refusals are part of the flows, and 5xx is caught above.
        if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) problems.push(`console: ${message.text()}`);
      });
      context.on("weberror", (error) => problems.push(`page: ${error.error().message}`));
      await use();
      await Promise.all(recordings);
      expect(problems, "console errors, page errors, undeclared 5xx responses or unrecorded creations").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect, en as t };

/**
 * Closes a dialog, a sheet or a menu with its button of this name or with "Escape", and waits until it is gone. One that
 * fades out is still on the page: its title and its buttons are found beside those of what opens next, and it takes the
 * next Escape.
 */
export async function close(surface: Locator, by: string) {
  await startClosing(surface, by);
  await expect(surface).toHaveCount(0);
}

/** Tries to close what has an edit that is not saved, and gives the question that is asked then. */
export async function closeUnsaved(surface: Locator, by: string) {
  await startClosing(surface, by);
  const question = surface.page().getByRole("dialog", { name: en.common.discardTitle });
  await expect(question).toBeVisible();
  return question;
}

/** The same without waiting, for a test of the moment in which it fades out. */
export async function startClosing(surface: Locator, by: string) {
  if (by === "Escape") await surface.page().keyboard.press("Escape");
  else await surface.getByRole("button", { name: by, exact: true }).click();
}

/**
 * Past the reads' staleTime and back to the tab: what is on screen refetches, as when an operator returns to it.
 * Needs `page.clock.install()` before the page loads.
 */
export async function refetchInBackground(page: Page) {
  await page.clock.fastForward("00:20");
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
}
