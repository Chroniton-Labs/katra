import { defineConfig, devices } from "@playwright/test";

// Run through `task e2e`, which starts katra (web/e2e_test.go) and sets
// KATRATEST_E2E_URL. The tests share one Katra and its database, but each
// makes its own people and data (e2e/fixtures.ts), so they run in parallel:
// KATRATEST_E2E_WORKERS workers (a number, or a percentage of the cores);
// by default 3 in CI, whose e2e step has 3 CPUs, and half the cores locally.
const workers = process.env.KATRATEST_E2E_WORKERS;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  workers: workers ? (workers.endsWith("%") ? workers : Number(workers)) : process.env.CI ? 3 : "50%",
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? "line" : "list",
  use: {
    baseURL: process.env.KATRATEST_E2E_URL,
    trace: "retain-on-failure",
  },
  projects: [
    {
      // Chromium: the tests use its virtual authenticator (DevTools protocol).
      // Locally, the installed Chrome; in CI, the Playwright image's Chromium.
      name: "chromium",
      use: { ...devices["Desktop Chrome"], channel: process.env.CI ? undefined : "chrome" },
    },
  ],
});
