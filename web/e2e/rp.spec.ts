import type { Page } from "@playwright/test";
import { enroll, expect, type Person, signOutFromConsole, test } from "./fixtures";

// A relying party on its own origin (testRP in web/e2e_test.go), with one
// application per signing algorithm, signs Ada in through Katra and logs her
// out again with RP-initiated logout. Each test has its own Ada.

const rp = process.env.KATRATEST_E2E_RP ?? "";

async function signedOutOfKatra(page: Page) {
  await page.goto("/console/");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
}

/** Signs in at the relying party's application; withPasskey when Katra will ask. */
async function signInAt(page: Page, ada: Person, app: string, alg: string, withPasskey: boolean) {
  await page.goto(`${rp}/${app}/`);
  await page.getByRole("link", { name: "Sign in with Katra" }).click();
  if (withPasskey) {
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  }
  await expect(page.getByText(`Signed in as Ada Lovelace (${ada.username})`)).toBeVisible();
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

test("a relying party signs in with a passkey under both algorithms, and logs out", async ({ page, admin }) => {
  const ada = await admin.invite("Ada Lovelace");
  await enroll(page, ada.link);
  await page.goto("/console/");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await signOutFromConsole(page);

  // The first sign-in asks for the passkey; the second rides the session.
  await signInAt(page, ada, "rs256", "RS256", true);
  await signInAt(page, ada, "mldsa", "ML-DSA-65", false);

  // This application logs out with a form POST. The id_token_hint names Ada,
  // so Katra does not ask, and returns with the state.
  await logOutAt(page);
  expect(new URL(page.url()).pathname).toBe("/mldsa/logged-out");
  // The session's other sign-in ended with it.
  await page.goto(`${rp}/rs256/check`);
  await expect(page.getByText("Refresh: refused (invalid_grant)")).toBeVisible();
  await signedOutOfKatra(page);

  // This one logs out with a link (GET).
  await signInAt(page, ada, "rs256", "RS256", true);
  await logOutAt(page);
  expect(new URL(page.url()).pathname).toBe("/rs256/logged-out");
  await signedOutOfKatra(page);
});

test("Katra asks before a logout that does not say who it is for", async ({ page, admin }) => {
  // Signed in, launching an application that cannot be launched: 404, and
  // the error page.
  await enroll(page, (await admin.invite("Ada Lovelace")).link);
  const res = await page.goto("/oauth2/launch/nobody");
  expect(res?.status()).toBe(404);
  await expect(page.getByRole("heading", { name: "This sign-in can't continue" })).toBeVisible();

  await page.goto("/oauth2/logout");
  await expect(page.getByRole("heading", { name: "Sign out of Katra?" })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await expect(page).toHaveURL(/\/console\/$/);

  await page.goto("/oauth2/logout?state=only-state");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "You're signed out" })).toBeVisible();
  await signedOutOfKatra(page);

  // A post-logout redirect URI no application vouches for is never followed.
  await page.goto("/oauth2/logout?" + new URLSearchParams({ post_logout_redirect_uri: "https://evil.example/" }));
  await expect(page.getByRole("heading", { name: "This sign-out can't continue" })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("invalid_post_logout_redirect_uri");

  // Launching needs a Katra session: signed out, the browser signs in first.
  await page.goto("/oauth2/launch/nobody");
  await expect(page).toHaveURL(/\/login\/\?return_to=%2Foauth2%2Flaunch%2Fnobody$/);
});
