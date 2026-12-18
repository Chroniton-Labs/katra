import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

// One database for the whole file: the owner enrolls, then recovers.
test.describe.configure({ mode: "serial" });

const bin = process.env.KATRATEST_E2E_BIN ?? "";

/** An invitation link from `katra bootstrap`, as an administrator gets one. */
function inviteLink(...args: string[]): string {
  const out = execFileSync(bin, ["bootstrap", ...args], { env: process.env, encoding: "utf8" });
  const m = out.match(/https?:\/\/\S+\/login\/invite#[A-Za-z0-9_-]+/);
  if (!m) throw new Error("no link in katra bootstrap's output");
  return m[0];
}

/** A platform authenticator with user verification, via Chrome DevTools. */
async function addAuthenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

function base32(s: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/\s/g, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  return Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
}

/** RFC 6238 with SHA-1, 6 digits, 30 seconds; offset in steps. */
function totp(secret: Buffer, offset = 0): string {
  const step = Math.floor(Date.now() / 30000) + offset;
  const msg = Buffer.alloc(8);
  msg.writeBigInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(msg).digest();
  const off = mac[mac.length - 1]! & 15;
  return String((mac.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const password = "correct horse battery staple";
let secret: Buffer;
let codes: string[] = [];

test("the owner enrolls with a passkey and signs back in with it", async ({ page }) => {
  await addAuthenticator(page);
  const link = inviteLink("--username", "ada", "--display-name", "Ada Lovelace");

  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Welcome, Ada Lovelace" })).toBeVisible();
  expect(new URL(page.url()).hash).toBe(""); // the token left the address bar

  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Passkeys" }).getByRole("listitem")).toHaveCount(1);

  // Signed out, the sign-in page offers the passkey through autofill; the
  // virtual authenticator answers at once, as a person picking it would.
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();

  // The link worked once.
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "This link can't be used" })).toBeVisible();
});

test("signs in with the passkey button where autofill is unavailable", async ({ page }) => {
  await addAuthenticator(page);
  await page.addInitScript(() => {
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;
  });
  // A new virtual authenticator holds no passkey: register one first.
  await page.goto(inviteLink("--recover-owner", "--username", "ada"));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.goto("/login/account");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();
});

test("the owner recovers with a password and an authenticator app", async ({ page }) => {
  await page.goto(inviteLink("--recover-owner", "--username", "ada"));
  await expect(page.getByRole("heading", { name: "Recover your account" })).toBeVisible();
  await page.getByRole("button", { name: "Use a password and authenticator app instead" }).click();

  await page.getByLabel("Choose a password").fill(password);
  await page.getByLabel("Type it again").fill(password);
  await page.getByText("Can't scan it?").click();
  secret = base32(await page.getByLabel("Setup key").innerText());
  await page.getByLabel("Code from the app").fill(totp(secret));
  await page.getByRole("button", { name: "Finish setting up" }).click();

  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  codes = await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").allInnerTexts();
  expect(codes).toHaveLength(10);
  const next = page.getByRole("button", { name: "Continue" });
  await expect(next).toBeDisabled();
  await page.getByText("I've saved these codes somewhere safe").click();
  await next.click();
  await expect(page.getByRole("heading", { name: "Password and authenticator app" })).toBeVisible();
  await expect(page.getByText("10 of 10 recovery codes left.")).toBeVisible();
});

test("signs in with a password and a code, or a recovery code", async ({ page }) => {
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toHaveText("That username and password don't match.");

  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Enter your code" })).toBeVisible();
  // Enrollment used this step's code, and codes work once: use the next one.
  await page.getByLabel("Code").fill(totp(secret, 1));
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();

  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[0]!.toLowerCase());
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();
});

test("return_to never leaves Katra", async ({ page }) => {
  await page.goto("/login/?return_to=" + encodeURIComponent("//evil.example/steal"));
  // Each test has a fresh browser context, so this one is signed out.
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[1]!);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(/\/login\/account$/);
});

test("manages passkeys and sessions from the account page", async ({ page }) => {
  await addAuthenticator(page);
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[2]!);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("7 of 10 recovery codes left.")).toBeVisible();

  const passkeys = page.getByRole("list", { name: "Passkeys" }).getByRole("listitem");
  const before = await passkeys.count();
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByText(/^Passkey added\./)).toBeVisible();
  await expect(passkeys).toHaveCount(before + 1);
  await passkeys.last().getByRole("button", { name: /^Remove/ }).click();
  await expect(page.getByText("Passkey removed.")).toBeVisible();
  await expect(passkeys).toHaveCount(before);

  // Earlier tests left sessions in other browsers.
  const sessions = page.getByRole("list", { name: "Where you're signed in" }).getByRole("listitem");
  await page.getByRole("button", { name: "Sign out everywhere else" }).click();
  await expect(page.getByText(/^Signed out \d+ other sessions?\./)).toBeVisible();
  await expect(sessions).toHaveCount(1);
  await expect(sessions.first()).toContainText("This browser");

  // New recovery codes replace the old ones.
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  await page.getByText("I've saved these codes somewhere safe").click();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("10 of 10 recovery codes left.")).toBeVisible();
});

test("pages carry a nonce-based CSP and run without violations", async ({ page }) => {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  const res = await page.goto("/login/");
  const csp = res!.headers()["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[^']+'/);
  expect(csp).toContain("frame-ancestors 'none'");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(violations).toEqual([]);
});
