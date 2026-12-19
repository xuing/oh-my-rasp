import { defineConfig, devices } from "@playwright/test";
import { baseURL, statePath } from "./e2e/env";

/**
 * The live suite drives the real console and API of a running stack (Compose locally and in CI). One worker:
 * the tests share the stack and the application the global setup seeds.
 */
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  globalSetup: "./e2e/global-setup.ts",
  globalTeardown: "./e2e/global-teardown.ts",
  use: {
    baseURL,
    storageState: statePath("admin.json"),
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
