import { expect, test } from "@playwright/test";
import { enroll } from "./ada";

// The console (/console/) is an OIDC client of Katra: it sends Ada to sign in,
// comes back to the page she asked for, greets her from GET /me, and signs
// her out of Katra with RP-initiated logout. Named to run after login.spec.ts,
// which makes Ada the owner.
test.describe.configure({ mode: "serial" });

test("the console signs Ada in through Katra, greets her and signs her out", async ({ page }) => {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await enroll(page);
  await page.goto("/login/account");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  // Signed out of Katra, the console sends her to sign in, and back to the
  // page she opened.
  await page.goto("/console/apps");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/login/");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Apps" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/console/apps");

  await page.getByRole("link", { name: "Katra console home" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await expect(page.getByText("Your roles: Owner.")).toBeVisible();
  // The owner sees Admin.
  await expect(page.getByRole("navigation", { name: "Console" }).getByRole("link")).toHaveText(["Apps", "My account", "Admin"]);
  // Tokens are held in memory only; the sign-in's state is gone once used.
  expect(await page.evaluate(() => [localStorage.length, sessionStorage.length])).toEqual([0, 0]);

  // A new page load signs in again without asking, while the session lasts.
  // The page carries a nonce-based CSP that lets it call only Katra.
  const csp = (await page.reload())!.headers()["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[^']+'/);
  expect(csp).toContain("connect-src 'self'");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();

  // Signing out of the console signs out of Katra: Katra asks, as the
  // console holds no ID token to say who it is for, then returns to the
  // console, which needs a sign-in again.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign out of Katra?" })).toBeVisible();
  await expect(page.getByText("Katra console asked to sign you out of Katra.")).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.goto("/login/account");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(violations).toEqual([]);
});
