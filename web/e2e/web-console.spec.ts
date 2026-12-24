import { addAuthenticator, preferPasskeyButton } from "../conformance/katra";
import { enroll, expect, openTab, signOutFromConsole, test } from "./fixtures";

// The console (/console/) is an OIDC client of Katra: it sends Ada to sign in,
// comes back to the page she asked for, greets her from GET /me on Apps, its
// landing page, and signs her out of Katra with RP-initiated logout. Each
// test has its own Ada.

test("the console signs Ada in through Katra, greets her and signs her out", async ({ page, admin }) => {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await expect(page).toHaveTitle("Apps · Katra console");
  await signOutFromConsole(page);

  // Signed out of Katra, the console sends her to sign in, and back to the
  // page she opened.
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/login/");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/console/account");

  await page.getByRole("link", { name: "Katra console home" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  // An administrator sees Admin, which names her roles (the owner's are in
  // login.spec.ts); /apps leads to Apps.
  const nav = page.getByRole("navigation", { name: "Console" });
  await expect(nav.getByRole("link")).toHaveText(["Apps", "My account", "People", "Groups", "Invitations", "Roles", "Apps", "Access policies", "Service accounts", "Overview", "Audit log", "Settings"]);
  await nav.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByText("Your roles: Administrator.")).toBeVisible();
  await page.goto("/console/apps");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/console/");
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
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(violations).toEqual([]);
});

test("My account adds a second passkey and signs out everywhere else", async ({ page, browser, admin }) => {
  const authenticator = await enroll(page, (await admin.invite("Ada Lovelace")).link);

  // A second browser, signed in with a copy of the same passkey: another
  // session for Ada.
  const other = await browser.newContext();
  try {
    const elsewhere = await other.newPage();
    const copy = await addAuthenticator(elsewhere);
    await preferPasskeyButton(elsewhere);
    const { credentials } = await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: authenticator.id });
    for (const credential of credentials) {
      await copy.cdp.send("WebAuthn.addCredential", { authenticatorId: copy.id, credential });
    }
    await elsewhere.goto("/console/");
    await elsewhere.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(elsewhere.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();

    await page.goto("/console/");
    await page.getByRole("navigation", { name: "Console" }).getByRole("link", { name: "My account" }).click();
    await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
    await openTab(page, "Where you're signed in");
    const sessions = page.getByRole("list", { name: "Where you're signed in" }).getByRole("listitem");
    await expect(sessions).toHaveCount(2);
    await expect(sessions.filter({ hasText: "This browser" })).toHaveCount(1);

    // A second passkey, on a new authenticator: the first one already holds
    // a passkey for Ada, which the ceremony excludes.
    await authenticator.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: authenticator.id });
    await addAuthenticator(page);
    await openTab(page, "Sign-in methods");
    const passkeys = page.getByRole("list", { name: "Passkeys" }).getByRole("listitem");
    await expect(passkeys).toHaveCount(1);
    await page.getByRole("button", { name: "Add a passkey" }).click();
    await expect(page.getByText(/^Passkey added\./)).toBeVisible();
    await expect(passkeys).toHaveCount(2);

    // Signing out everywhere else keeps this browser and ends the other.
    await openTab(page, "Where you're signed in");
    await page.getByRole("button", { name: "Sign out everywhere else" }).click();
    await expect(page.getByText("Signed out 1 other session.")).toBeVisible();
    await expect(sessions).toHaveCount(1);
    await expect(sessions.first()).toContainText("This browser");
    await elsewhere.goto("/console/");
    await expect(elsewhere.getByRole("heading", { name: "Sign in" })).toBeVisible();
  } finally {
    await other.close();
  }
});
