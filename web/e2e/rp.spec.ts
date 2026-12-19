import { execFileSync } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";
import { addAuthenticator, preferPasskeyButton } from "../conformance/katra";

// A relying party on its own origin (testRP in web/e2e_test.go), with one
// application per signing algorithm, signs Ada in through Katra and logs her
// out again with RP-initiated logout.
test.describe.configure({ mode: "serial" });

const bin = process.env.KATRATEST_E2E_BIN ?? "";
const rp = process.env.KATRATEST_E2E_RP ?? "";

/**
 * A link that gives Ada a new passkey: login.spec.ts made her the owner, so
 * recover the account; run alone, this file makes her the owner first.
 */
function ownerLink(): string {
  const run = (...args: string[]) => execFileSync(bin, ["bootstrap", ...args], { env: process.env, encoding: "utf8", stdio: "pipe" });
  let out: string;
  try {
    out = run("--recover-owner", "--username", "ada");
  } catch {
    out = run("--username", "ada", "--display-name", "Ada Lovelace");
  }
  const m = out.match(/https?:\/\/\S+\/login\/invite#[A-Za-z0-9_-]+/);
  if (!m) throw new Error("no link in katra bootstrap's output");
  return m[0];
}

/** Ada, signed in to Katra with a passkey on this browser's authenticator. */
async function enroll(page: Page) {
  await addAuthenticator(page);
  await preferPasskeyButton(page);
  await page.goto(ownerLink());
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
}

async function signedOutOfKatra(page: Page) {
  await page.goto("/login/account");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
}

/** Signs in at the relying party's application; withPasskey when Katra will ask. */
async function signInAt(page: Page, app: string, alg: string, withPasskey: boolean) {
  await page.goto(`${rp}/${app}/`);
  await page.getByRole("link", { name: "Sign in with Katra" }).click();
  if (withPasskey) {
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  }
  await expect(page.getByText("Signed in as Ada Lovelace (ada)")).toBeVisible();
  const checks = page.getByRole("list", { name: "Checks" }).getByRole("listitem");
  await expect(checks).toHaveText([
    new RegExp(`^ID token signed with ${alg}, verified with key \\S+$`),
    "Nonce matched",
    "UserInfo names the same person",
    "Refreshed once: new ID token verified",
  ]);
}

async function logOutAt(page: Page) {
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByText("Signed out of Katra: state matched")).toBeVisible();
  await expect(page.getByText("Refresh after sign-out: refused (invalid_grant)")).toBeVisible();
}

test("a relying party signs in with a passkey under both algorithms, and logs out", async ({ page }) => {
  await enroll(page);
  await page.goto("/login/account");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  // The first sign-in asks for the passkey; the second rides the session.
  await signInAt(page, "rs256", "RS256", true);
  await signInAt(page, "mldsa", "ML-DSA-65", false);

  // This application logs out with a form POST. The id_token_hint names Ada,
  // so Katra does not ask, and returns with the state.
  await logOutAt(page);
  expect(new URL(page.url()).pathname).toBe("/mldsa/logged-out");
  // The session's other sign-in ended with it.
  await page.goto(`${rp}/rs256/check`);
  await expect(page.getByText("Refresh: refused (invalid_grant)")).toBeVisible();
  await signedOutOfKatra(page);

  // This one logs out with a link (GET).
  await signInAt(page, "rs256", "RS256", true);
  await logOutAt(page);
  expect(new URL(page.url()).pathname).toBe("/rs256/logged-out");
  await signedOutOfKatra(page);
});

test("Katra asks before a logout that does not say who it is for", async ({ page }) => {
  await enroll(page);

  await page.goto("/oauth2/logout");
  await expect(page.getByRole("heading", { name: "Sign out of Katra?" })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page).toHaveURL(/\/login\/account$/);
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();

  await page.goto("/oauth2/logout?state=only-state");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "You're signed out" })).toBeVisible();
  await signedOutOfKatra(page);

  // A post-logout redirect URI no application vouches for is never followed.
  await page.goto("/oauth2/logout?" + new URLSearchParams({ post_logout_redirect_uri: "https://evil.example/" }));
  await expect(page.getByRole("heading", { name: "This sign-out can't continue" })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("invalid_post_logout_redirect_uri");

  // Launching an application that cannot be launched: 404, and the error page.
  const res = await page.goto("/oauth2/launch/nobody");
  expect(res?.status()).toBe(404);
  await expect(page.getByRole("heading", { name: "This sign-in can't continue" })).toBeVisible();
});
