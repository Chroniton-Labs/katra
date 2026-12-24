import { execFileSync } from "node:child_process";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import type { Browser, Page } from "@playwright/test";
import { type Admin, expect, openTab, type Person, signOutFromConsole, test } from "./fixtures";

// Signing in and managing one's own account. The owner, Ada, whom TestE2E
// made with `katra bootstrap`, is this file's alone; every other test makes
// its own person.

const bin = process.env.KATRATEST_E2E_BIN ?? "";

/** A link from `katra bootstrap`, as the operator gets one for the owner. */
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

/**
 * Sets up a password and an authenticator app from the invitation page the
 * browser is on, saving the recovery codes. Returns the app's secret, whose
 * current code this used, and the codes.
 */
async function setUpPasswordAndApp(page: Page): Promise<{ secret: Buffer; codes: string[] }> {
  await page.getByRole("button", { name: "Use a password and authenticator app instead" }).click();

  await page.getByLabel("Choose a password").fill(password);
  await page.getByLabel("Type it again").fill(password);
  await page.getByText("Can't scan it?").click();
  const secret = base32(await page.getByLabel("Setup key").innerText());
  await page.getByLabel("Code from the app").fill(totp(secret));
  await page.getByRole("button", { name: "Finish setting up" }).click();

  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const codes = await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").allInnerTexts();
  expect(codes).toHaveLength(10);
  const next = page.getByRole("button", { name: "Continue" });
  await expect(next).toBeDisabled();
  await page.getByText("I've saved these codes somewhere safe").click();
  await next.click();
  await expect(page.getByRole("heading", { name: "Password and authenticator app" })).toBeVisible();
  await expect(page.getByText("10 of 10 recovery codes left.")).toBeVisible();
  return { secret, codes };
}

/**
 * A new person who signs in with a password and an authenticator app, set
 * up in a browser of their own; with a passkey too, enrolled first, when
 * passkey is set (the password then comes from recovering the account).
 */
async function appPerson(browser: Browser, admin: Admin, options: { passkey?: boolean } = {}): Promise<{ person: Person; secret: Buffer; codes: string[] }> {
  const { link, ...person } = await admin.invite("Ada Lovelace");
  const context = await browser.newContext();
  try {
    let setUpLink = link;
    if (options.passkey) {
      const enrolling = await context.newPage();
      await addAuthenticator(enrolling);
      await enrolling.goto(link);
      await enrolling.getByRole("button", { name: "Create a passkey" }).click();
      await expect(enrolling.getByRole("heading", { name: "You're all set" })).toBeVisible();
      setUpLink = await admin.recoveryLink(person);
    }
    // A page of its own: from another invitation link, only the fragment
    // would change, and the page would not load again.
    const page = await context.newPage();
    await page.goto(setUpLink);
    return { person, ...(await setUpPasswordAndApp(page)) };
  } finally {
    await context.close();
  }
}

test.describe("the owner", () => {
  // There is one owner, made by `katra bootstrap` (TestE2E's link), who
  // enrolls and then recovers with `katra bootstrap --recover-owner`: in that
  // order, and in no other test.
  test.describe.configure({ mode: "serial" });

  test("the owner enrolls with a passkey and signs back in with it", async ({ page }) => {
    await addAuthenticator(page);
    const link = process.env.KATRATEST_E2E_OWNER_LINK ?? "";

    await page.goto(link);
    await expect(page.getByRole("heading", { name: "Welcome, Ada Lovelace" })).toBeVisible();
    expect(new URL(page.url()).hash).toBe(""); // the token left the address bar

    await page.getByRole("button", { name: "Create a passkey" }).click();
    await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
    // A backup passkey can wait. Going on leads the owner to the first steps
    // in the console, which signs in through the new session without asking.
    await page.getByRole("button", { name: "Skip for now" }).click();
    await page.getByRole("region", { name: "Getting started" }).getByRole("link", { name: "Add a backup passkey" }).click();
    await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Sign-in methods" })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("list", { name: "Passkeys" }).getByRole("listitem")).toHaveCount(1);

    // Signed out, the sign-in page offers the passkey through autofill; the
    // virtual authenticator answers at once, as a person picking it would.
    // Wait for the round trip itself, not the heading: a goto racing these
    // navigations is aborted.
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Sign out of Katra?" })).toBeVisible();
    await Promise.all([
      page.waitForURL((u) => u.pathname === "/login/"),
      page.getByRole("button", { name: "Sign out", exact: true }).click(),
    ]);
    await page.waitForURL((u) => u.pathname === "/console/");
    await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
    // The owner sees Admin, which names her roles.
    await page.getByRole("navigation", { name: "Console" }).getByRole("link", { name: "Overview" }).click();
    await expect(page.getByText("Your roles: Owner.")).toBeVisible();

    // The link worked once.
    await page.goto(link);
    await expect(page.getByRole("heading", { name: "This link can't be used" })).toBeVisible();
  });

  test("the owner recovers with a password and an authenticator app", async ({ page }) => {
    await page.goto(inviteLink("--recover-owner", "--username", "ada"));
    await expect(page.getByRole("heading", { name: "Recover your account" })).toBeVisible();
    await setUpPasswordAndApp(page);
  });
});

test("signs in with the passkey button where autofill is unavailable", async ({ page, admin }) => {
  await addAuthenticator(page);
  await page.addInitScript(() => {
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;
  });
  // A new virtual authenticator holds no passkey: register one first.
  await page.goto((await admin.invite("Ada Lovelace")).link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
  await signOutFromConsole(page);

  // One primary action; Enter in the username field carries it to the password.
  await expect(page.locator(".button-primary")).toHaveText(["Sign in with a passkey"]);
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Username").press("Enter");
  await expect(page.getByLabel("Username")).toHaveValue("ada");
  await expect(page.getByLabel("Password")).toBeFocused();
  await page.getByRole("button", { name: "Back to signing in with a passkey" }).click();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
});

test("offers autofill again after a passkey attempt that failed", async ({ page, admin }) => {
  await addAuthenticator(page);
  await page.goto((await admin.invite("Ada Lovelace")).link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.context().clearCookies();
  // Autofill never answers here, and the first press of the button is cancelled.
  await page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    const calls: string[] = [];
    let cancelled = false;
    Object.assign(window, { passkeyCalls: calls });
    navigator.credentials.get = (o) => {
      calls.push(o?.mediation ?? "");
      if (o?.mediation === "conditional") {
        return new Promise((_, reject) => o.signal?.addEventListener("abort", () => reject(new DOMException("", "AbortError"))));
      }
      if (cancelled) return get(o);
      cancelled = true;
      return Promise.reject(new DOMException("", "NotAllowedError"));
    };
  });
  const calls = () => page.evaluate(() => (window as unknown as { passkeyCalls: string[] }).passkeyCalls);
  await page.goto("/login/");
  await expect.poll(calls).toEqual(["conditional"]);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect.poll(calls).toEqual(["conditional", "optional", "conditional"]);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
});

test("adds a backup passkey straight after enrolling", async ({ page, admin }) => {
  await addAuthenticator(page);
  await page.goto((await admin.invite("Ada Lovelace")).link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  // The device that holds the first can't hold the second too.
  await page.getByRole("button", { name: "Add a backup passkey" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  // A security key, plugged in.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await page.getByRole("button", { name: "Add a backup passkey" }).click();
  await expect(page.getByText("Backup passkey added.")).toBeVisible();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("list", { name: "Passkeys" }).getByRole("listitem")).toHaveCount(2);
});

test("signs in with a password and a code, or a recovery code", async ({ page, browser, admin }) => {
  test.slow(); // appPerson sets her up in a browser of her own first
  const { person: ada, secret, codes } = await appPerson(browser, admin);
  await page.goto("/login/");
  await page.getByRole("button", { name: "Other ways to sign in" }).click();
  await page.getByLabel("Username").fill(ada.username);
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toHaveText("That username and password don't match.");

  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Enter your code" })).toBeVisible();
  // Enrollment used this step's code, and codes work once: use the next one.
  await page.getByLabel("Code").fill(totp(secret, 1));
  await page.getByRole("button", { name: "Continue" }).click();
  // With nowhere else to go, signing in ends at the console.
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await signOutFromConsole(page);

  await page.getByRole("button", { name: "Other ways to sign in" }).click();
  await page.getByLabel("Username").fill(ada.username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[0]!.toLowerCase());
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
});

test("return_to never leaves Katra", async ({ page, browser, admin }) => {
  test.slow(); // appPerson sets her up in a browser of her own first
  const { person: ada, codes } = await appPerson(browser, admin);
  await page.goto("/login/?return_to=" + encodeURIComponent("//evil.example/steal"));
  // Each test has a fresh browser context, so this one is signed out.
  await page.getByRole("button", { name: "Other ways to sign in" }).click();
  await page.getByLabel("Username").fill(ada.username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[0]!);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await expect(page).toHaveURL(/\/console\/$/);
});

test("manages passkeys, sessions and recovery codes from My account", async ({ page, browser, admin }) => {
  test.slow(); // appPerson sets her up in a browser of her own first
  const { person: ada, codes: first } = await appPerson(browser, admin, { passkey: true });
  await addAuthenticator(page);
  await page.goto("/login/");
  await page.getByRole("button", { name: "Other ways to sign in" }).click();
  await page.getByLabel("Username").fill(ada.username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(first[0]!);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("link", { name: "My account" }).click();
  await openTab(page, "Sign-in methods");
  await expect(page.getByText("9 of 10 recovery codes left.")).toBeVisible();

  // Ada holds a passkey, so a password and code sign-in is not enough to
  // change her own account: the console asks for a passkey.
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByText(/needs a passkey/)).toBeVisible();

  // Give this browser a passkey of hers, which signs her in with it.
  await page.goto(await admin.recoveryLink(ada));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();

  await openTab(page, "Sign-in methods");
  const passkeys = page.getByRole("list", { name: "Passkeys" }).getByRole("listitem");
  // Adding one is covered by web-console.spec.ts; here the newest of her two
  // goes again, and the passkey sign-in stays.
  await expect(passkeys).toHaveCount(2);
  await passkeys.last().getByRole("button", { name: /^Remove/ }).click();
  await expect(page.getByText("Passkey removed.")).toBeVisible();
  await expect(passkeys).toHaveCount(1);
  await passkeys.first().getByRole("button", { name: /^Rename/ }).click();
  await page.getByRole("textbox", { name: "New name" }).fill("Ada's key");
  await page.getByRole("button", { name: "Save the name" }).click();
  await expect(passkeys.first()).toContainText("Ada's key");

  // Recovering signed out every other session: sign in from another browser.
  const elsewhere = await browser.newContext({ baseURL: new URL(page.url()).origin });
  const other = await elsewhere.newPage();
  await other.goto("/login/");
  await other.getByRole("button", { name: "Other ways to sign in" }).click();
  await other.getByLabel("Username").fill(ada.username);
  await other.getByLabel("Password").fill(password);
  await other.getByRole("button", { name: "Continue" }).click();
  await other.getByRole("button", { name: /Use a recovery code/ }).click();
  await other.getByLabel("Recovery code").fill(first[1]!);
  await other.getByRole("button", { name: "Continue" }).click();
  await expect(other.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await elsewhere.close();
  await openTab(page, "Where you're signed in");
  await page.reload();
  const sessions = page.getByRole("list", { name: "Where you're signed in" }).getByRole("listitem");
  await page.getByRole("button", { name: "Sign out everywhere else" }).click();
  await expect(page.getByText(/^Signed out \d+ other sessions?\./)).toBeVisible();
  await expect(sessions).toHaveCount(1);
  await expect(sessions.first()).toContainText("This browser");

  // New recovery codes replace the old ones, once confirmed.
  await openTab(page, "Sign-in methods");
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await page.getByRole("button", { name: "Make new codes" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const codes = await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").allInnerTexts();
  expect(codes).toHaveLength(10);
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
  await expect(page.getByRole("heading", { name: "Sign in to Katra" })).toBeVisible();
  await expect(page.getByText(/to continue to/)).toHaveCount(0);
  expect(violations).toEqual([]);
});

/** The application's side: a page at its redirect URI, on a loopback address, for the test that uses it. */
const withApp = test.extend<{ appRedirect: string }>({
  appRedirect: async ({}, use) => {
    const srv = createServer((_, res) => res.end("back at the app"));
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const address = srv.address() as AddressInfo; // listening on TCP
    await use(`http://127.0.0.1:${address.port}/cb`);
    srv.close();
  },
});

withApp("an application signs people in through Katra, with consent and step-up", async ({ page, admin, appRedirect }) => {
  await addAuthenticator(page);
  await page.goto((await admin.invite("Ada Lovelace")).link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();

  const authorizeURL = (clientID: string, extra: Record<string, string> = {}) => {
    const challenge = createHash("sha256").update("e2e-verifier-0123456789-0123456789-0123456789").digest("base64url");
    return "/oauth2/authorize?" + new URLSearchParams({
      response_type: "code", client_id: clientID, redirect_uri: appRedirect, scope: "openid profile",
      state: "e2e-state", code_challenge: challenge, code_challenge_method: "S256", ...extra,
    });
  };
  const anyone = (await admin.post("access-policies", { name: "anyone", rules: [{ effect: "allow", everyone: true }] })).id;
  const keysOnly = (
    await admin.post("access-policies", {
      name: "keys-only",
      hardware_aaguids: [randomUUID()],
      rules: [{ effect: "allow", everyone: true, assurance: "hardware" }],
    })
  ).id;
  const photos = (
    await admin.post("applications", {
      name: "photos", display_name: "Photos", type: "spa", redirect_uris: [appRedirect], consent: "explicit", access_policy_id: anyone,
    })
  ).id;
  const vault = (
    await admin.post("applications", {
      name: "vault", display_name: "Vault", type: "spa", redirect_uris: [appRedirect], access_policy_id: keysOnly,
    })
  ).id;

  const backAtApp = () => {
    const u = new URL(page.url());
    expect(u.origin + u.pathname).toBe(appRedirect);
    expect(u.searchParams.get("state")).toBe("e2e-state");
    expect(u.searchParams.get("iss")).toBe(new URL(process.env.KATRATEST_E2E_URL!).origin);
    return u.searchParams;
  };

  // An explicit application asks first, and remembers the answer.
  await page.goto(authorizeURL(photos));
  await expect(page.getByRole("heading", { name: "Allow Photos?" })).toBeVisible();
  await expect(page.getByRole("listitem")).toHaveText(["Know who you are", "See your name and username"]);
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  await page.waitForURL((u) => u.href.startsWith(appRedirect));
  expect(backAtApp().get("code")).toMatch(/^[A-Za-z0-9_-]{43}$/);
  await page.goto(authorizeURL(photos));
  await page.waitForURL((u) => u.href.startsWith(appRedirect));
  expect(backAtApp().get("code")).toBeTruthy();

  // A policy that needs an approved security key: the sign-in page offers
  // passkeys only, and a passkey that is not one ends in a refusal, not a loop.
  await page.goto(authorizeURL(vault));
  await expect(page.getByText("to continue to Vault")).toBeVisible();
  await expect(page.getByText("needs a security key your administrator approved")).toBeVisible();
  await expect(page.getByLabel("Password")).toHaveCount(0);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await page.waitForURL((u) => u.href.startsWith(appRedirect));
  expect(backAtApp().get("error")).toBe("access_denied");

  // A redirect URI the application did not register is never followed.
  await page.goto(authorizeURL(photos, { redirect_uri: "https://evil.example/cb" }));
  await expect(page.getByRole("heading", { name: "This sign-in can't continue" })).toBeVisible();
  await expect(page.getByText("isn't set up to use")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("invalid_redirect_uri");
});
