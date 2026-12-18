import { defineConfig, devices } from "@playwright/test";

// Run through `task e2e`, which starts katra (web/e2e_test.go) and sets
// KATRATEST_E2E_URL. The tests share one database, so they run in order.
export default defineConfig({
  testDir: "e2e",
  fullyParallel: false,
  workers: 1,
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
