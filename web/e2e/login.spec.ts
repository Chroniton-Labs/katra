import { execFileSync } from "node:child_process";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { signOutFromConsole } from "./ada";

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
  // Continuing goes to My account in the console, which signs in through
  // the new session without asking.
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
  await expect(page.locator(".facts")).toContainText("Ada Lovelace");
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
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
  await signOutFromConsole(page);

  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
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
  // With nowhere else to go, signing in ends at the console.
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await signOutFromConsole(page);

  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[0]!.toLowerCase());
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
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
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await expect(page).toHaveURL(/\/console\/$/);
});

test("manages passkeys, sessions and recovery codes from My account", async ({ page, browser }) => {
  await addAuthenticator(page);
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: /Use a recovery code/ }).click();
  await page.getByLabel("Recovery code").fill(codes[2]!);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("link", { name: "My account" }).click();
  await expect(page.getByText("7 of 10 recovery codes left.")).toBeVisible();

  // Ada holds passkeys, so a password and code sign-in is not enough to
  // change her own account: the console asks for a passkey.
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByText(/needs a passkey/)).toBeVisible();

  // Give this browser a passkey of hers, which signs her in with it.
  await page.goto(inviteLink("--recover-owner", "--username", "ada"));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();

  const passkeys = page.getByRole("list", { name: "Passkeys" }).getByRole("listitem");
  // Adding one is covered by web-console.spec.ts; here the newest goes again,
  // and the passkey sign-in stays.
  const before = await passkeys.count();
  await passkeys.last().getByRole("button", { name: /^Remove/ }).click();
  await expect(page.getByText("Passkey removed.")).toBeVisible();
  await expect(passkeys).toHaveCount(before - 1);

  // Recovering signed out every other session: sign in from another browser.
  const elsewhere = await browser.newContext({ baseURL: new URL(page.url()).origin });
  const other = await elsewhere.newPage();
  await other.goto("/login/");
  await other.getByLabel("Username").fill("ada");
  await other.getByLabel("Password").fill(password);
  await other.getByRole("button", { name: "Continue" }).click();
  await other.getByRole("button", { name: /Use a recovery code/ }).click();
  await other.getByLabel("Recovery code").fill(codes[3]!);
  await other.getByRole("button", { name: "Continue" }).click();
  await expect(other.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  await elsewhere.close();
  await page.reload();
  const sessions = page.getByRole("list", { name: "Where you're signed in" }).getByRole("listitem");
  await page.getByRole("button", { name: "Sign out everywhere else" }).click();
  await expect(page.getByText(/^Signed out \d+ other sessions?\./)).toBeVisible();
  await expect(sessions).toHaveCount(1);
  await expect(sessions.first()).toContainText("This browser");

  // New recovery codes replace the old ones, once confirmed.
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await page.getByRole("button", { name: "Make new codes" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  codes = await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").allInnerTexts();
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
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(violations).toEqual([]);
});

/** A management API token for a new app-manager service account. */
async function apiToken(request: APIRequestContext): Promise<string> {
  const out = execFileSync(bin, ["service-account", "create", "--name", "e2e-apps", "--role", "app-manager"], {
    env: process.env,
    encoding: "utf8",
  });
  const id = out.match(/client_id:\s+(\S+)/)?.[1];
  const secret = out.match(/client_secret:\s+(\S+)/)?.[1];
  if (!id || !secret) throw new Error("no credentials in katra service-account create's output");
  const res = await request.post("/oauth2/token", {
    headers: { Authorization: "Basic " + Buffer.from(`${id}:${secret}`).toString("base64") },
    form: { grant_type: "client_credentials", scope: "katra-api" },
  });
  expect(res.status()).toBe(200);
  return ((await res.json()) as { access_token: string }).access_token;
}

async function create(request: APIRequestContext, token: string, path: string, body: unknown): Promise<string> {
  const res = await request.post(`/api/v1/${path}`, { headers: { Authorization: `Bearer ${token}` }, data: body });
  expect(res.status(), await res.text()).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

/** The application's side: a page at its redirect URI, on a loopback address. */
async function appServer(): Promise<{ redirect: string; close: () => void }> {
  const srv = createServer((_, res) => res.end("back at the app"));
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  return { redirect: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/cb`, close: () => srv.close() };
}

let app: { redirect: string; close: () => void } | undefined;
let appRedirect = "";
test.afterAll(() => app?.close());

function authorizeURL(clientID: string, extra: Record<string, string> = {}): string {
  const challenge = createHash("sha256").update("e2e-verifier-0123456789-0123456789-0123456789").digest("base64url");
  return "/oauth2/authorize?" + new URLSearchParams({
    response_type: "code", client_id: clientID, redirect_uri: appRedirect, scope: "openid profile",
    state: "e2e-state", code_challenge: challenge, code_challenge_method: "S256", ...extra,
  });
}

test("an application signs people in through Katra, with consent and step-up", async ({ page, request }) => {
  await addAuthenticator(page);
  await page.goto(inviteLink("--recover-owner", "--username", "ada"));
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();

  app = await appServer();
  appRedirect = app.redirect;
  const token = await apiToken(request);
  const anyone = await create(request, token, "access-policies", { name: "anyone", rules: [{ effect: "allow", everyone: true }] });
  const keysOnly = await create(request, token, "access-policies", {
    name: "keys-only",
    hardware_aaguids: [randomUUID()],
    rules: [{ effect: "allow", everyone: true, assurance: "hardware" }],
  });
  const photos = await create(request, token, "applications", {
    name: "photos", display_name: "Photos", type: "spa", redirect_uris: [appRedirect], consent: "explicit", access_policy_id: anyone,
  });
  const vault = await create(request, token, "applications", {
    name: "vault", display_name: "Vault", type: "spa", redirect_uris: [appRedirect], access_policy_id: keysOnly,
  });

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
