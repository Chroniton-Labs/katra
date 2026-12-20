// Ada, the person the browser tests share: login.spec.ts enrolls her as the
// owner; later files give this browser a passkey for her by recovering the
// account. Not a spec itself.

import { execFileSync } from "node:child_process";
import { expect, type Page } from "@playwright/test";
import { addAuthenticator, type Authenticator, preferPasskeyButton } from "../conformance/katra";

const bin = process.env.KATRATEST_E2E_BIN ?? "";

/**
 * A link that gives Ada a new passkey: login.spec.ts made her the owner, so
 * recover the account; run alone, a file makes her the owner first.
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

/**
 * Ada, signed in to Katra with a passkey on this browser's authenticator,
 * which it returns. The sign-in page offers the passkey through its button,
 * not autofill.
 */
export async function enroll(page: Page): Promise<Authenticator> {
  const authenticator = await addAuthenticator(page);
  await preferPasskeyButton(page);
  await page.goto(ownerLink());
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  return authenticator;
}

/**
 * Signs out of Katra from the console page the browser is on: the console's
 * Sign out, then Katra's confirmation. Ends on the sign-in page the console
 * sends a signed-out browser to.
 */
export async function signOutFromConsole(page: Page) {
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign out of Katra?" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
}
