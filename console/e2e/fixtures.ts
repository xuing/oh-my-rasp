import { readFileSync } from "node:fs";
import { test as base, expect, type Page } from "@playwright/test";
import { en } from "../src/i18n/en";
import { adminClient, type Client, signOut } from "./api";
import { statePath } from "./env";
import { recordCreation } from "./owned";
import type { Seed } from "./seed";

/**
 * Every test fails on a console error, an uncaught page error or a 5xx answer from the API. The console logs an
 * error when a response does not match the generated contract, so this also catches server/client drift. What the
 * browser creates goes into the run's ownership ledger, as what `api` creates does.
 */
export const test = base.extend<{ seed: Seed; guard: void }, { api: Client }>({
  /** The suite's own client for setting up a test, one signed-in session per worker, ended when the worker is. */
  api: [
    async ({}, use) => {
      const { client, session } = await adminClient();
      await use(client);
      await signOut(session.token);
    },
    { scope: "worker" },
  ],
  seed: async ({}, use) => use(JSON.parse(readFileSync(statePath("seed.json"), "utf8")) as Seed),
  guard: [
    async ({ page }, use) => {
      const recordings: Promise<void>[] = [];
      page.on("response", (response) => {
        recordings.push(recordCreation(response.request().method(), response.url(), response.status(), () => response.json()));
      });
      const problems: string[] = [];
      page.on("console", (message) => {
        // Chrome logs every 4xx as "Failed to load resource"; expected refusals are part of the flows, and 5xx is caught below.
        if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) problems.push(`console: ${message.text()}`);
      });
      page.on("pageerror", (error) => problems.push(`page: ${error.message}`));
      page.on("response", (response) => response.status() >= 500 && problems.push(`${response.status()} ${response.request().method()} ${response.url()}`));
      await use();
      await Promise.all(recordings);
      expect(problems, "console errors, page errors or 5xx responses").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect, en as t };

/**
 * Past the reads' staleTime and back to the tab: what is on screen refetches, as when an operator returns to it.
 * Needs `page.clock.install()` before the page loads.
 */
export async function refetchInBackground(page: Page) {
  await page.clock.fastForward("00:20");
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
}
