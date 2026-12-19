import { defineConfig, devices } from "@playwright/test";

// The OpenID conformance suite against katra: run through `task conformance`,
// which starts katra and sets up its clients (web/conformance_test.go). One
// worker: the plans share one suite alias, so modules run one at a time.
//
// Katra's certificate is issued for this run by a private CA. Chromium is told
// to accept its public key (KATRATEST_CONFORMANCE_SPKI), so the login app has
// a valid certificate and WebAuthn works; ignoreHTTPSErrors covers the
// suite's own self-signed front.
const spki = process.env.KATRATEST_CONFORMANCE_SPKI;

export default defineConfig({
  testDir: "conformance",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  // A module can take minutes (oidcc-codereuse-30seconds waits on purpose).
  timeout: 10 * 60_000,
  reporter: process.env.CI ? "line" : "list",
  use: {
    ignoreHTTPSErrors: true,
    trace: "retain-on-failure",
  },
  projects: [
    {
      // Chromium: the virtual authenticator is a DevTools protocol feature.
      // Locally, the installed Chrome; in CI, the Playwright image's Chromium.
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        channel: process.env.CI ? undefined : "chrome",
        launchOptions: { args: spki ? [`--ignore-certificate-errors-spki-list=${spki}`] : [] },
      },
    },
  ],
});
