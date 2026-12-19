import { readFileSync } from "node:fs";
import { test as base, expect } from "@playwright/test";
import { en } from "../src/i18n/en";
import { statePath } from "./env";
import type { Seed } from "./seed";

/**
 * Every test fails on a console error, an uncaught page error or a 5xx answer from the API. The console logs an
 * error when a response does not match the generated contract, so this also catches server/client drift.
 */
export const test = base.extend<{ seed: Seed; guard: void }>({
  seed: async ({}, use) => use(JSON.parse(readFileSync(statePath("seed.json"), "utf8")) as Seed),
  guard: [
    async ({ page }, use) => {
      const problems: string[] = [];
      page.on("console", (message) => {
        // Chrome logs every 4xx as "Failed to load resource"; expected refusals are part of the flows, and 5xx is caught below.
        if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) problems.push(`console: ${message.text()}`);
      });
      page.on("pageerror", (error) => problems.push(`page: ${error.message}`));
      page.on("response", (response) => response.status() >= 500 && problems.push(`${response.status()} ${response.request().method()} ${response.url()}`));
      await use();
      expect(problems, "console errors, page errors or 5xx responses").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect, en as t };
