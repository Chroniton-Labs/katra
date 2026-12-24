// What the browser tests share. Not a spec itself.
//
// The tests run in parallel against one Katra and one database, so none
// relies on another: each makes the people it needs through the management
// API, as the admin service account TestE2E (web/e2e_test.go) created, and
// they enroll through the login app with a virtual authenticator, the way a
// person would. Usernames are unique; other names are each test's own. The
// harness's relying party and its launcher entries are shared, read only.

import { randomBytes } from "node:crypto";
import { type APIRequestContext, type APIResponse, expect, type Page, test as base } from "@playwright/test";
import { addAuthenticator, type Authenticator, preferPasskeyButton } from "../conformance/katra";

export { expect };

/** A person a test made. */
export interface Person {
  id: string;
  username: string;
  displayName: string;
}

/** A name no other test uses: prefix and a random suffix. */
export function unique(prefix: string): string {
  return `${prefix}-${randomBytes(4).toString("hex")}`;
}

/** The management API, as the harness's admin service account. */
export class Admin {
  private token = "";
  private expires = 0;

  constructor(private readonly request: APIRequestContext) {}

  /** A client_credentials token, fetched again shortly before it expires. */
  private async bearer(): Promise<string> {
    if (Date.now() < this.expires) return this.token;
    const id = process.env.KATRATEST_E2E_CLIENT_ID ?? "";
    const secret = process.env.KATRATEST_E2E_CLIENT_SECRET ?? "";
    const res = await this.request.post("/oauth2/token", {
      headers: { Authorization: "Basic " + Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64") },
      form: { grant_type: "client_credentials", scope: "katra-api" },
    });
    expect(res.status(), "the admin service account's token").toBe(200);
    const body = (await res.json()) as { access_token: string; expires_in: number };
    this.token = body.access_token;
    this.expires = Date.now() + (body.expires_in - 60) * 1000;
    return this.token;
  }

  /** A request to /api/v1/<path>, with the token and headers. */
  async fetch(path: string, options: { method: string; headers?: Record<string, string>; data?: unknown }): Promise<APIResponse> {
    return this.request.fetch(`/api/v1/${path}`, {
      method: options.method,
      headers: { Authorization: `Bearer ${await this.bearer()}`, ...options.headers },
      data: options.data,
    });
  }

  /** Creates a resource: expects 201 and returns it. */
  async post<T = { id: string }>(path: string, body: unknown): Promise<T> {
    const res = await this.fetch(path, { method: "POST", data: body });
    expect(res.status(), await res.text()).toBe(201);
    return (await res.json()) as T;
  }

  /** A JSON merge patch over whatever version is current: expects 200. */
  async patch(path: string, body: unknown): Promise<void> {
    const res = await this.fetch(path, {
      method: "PATCH",
      headers: { "If-Match": "*", "Content-Type": "application/merge-patch+json" },
      data: JSON.stringify(body),
    });
    expect(res.status(), await res.text()).toBe(200);
  }

  /**
   * A new person with displayName, under a unique username (the display
   * name's first word, lower-cased, and a suffix), and the one-time link to
   * enroll with. role, if given, is granted before they enroll.
   */
  async invite(displayName: string, options: { role?: string } = {}): Promise<Person & { link: string }> {
    const username = unique(displayName.split(" ")[0]!.toLowerCase());
    const created = await this.post<{ user_id: string; url: string }>("invitations", {
      purpose: "enroll",
      user: { username, display_name: displayName },
    });
    if (options.role) await this.post("role-bindings", { subject: { type: "user", id: created.user_id }, role: options.role });
    return { id: created.user_id, username, displayName, link: created.url };
  }

  /** A one-time link that lets person recover their account. */
  async recoveryLink(person: Person): Promise<string> {
    return (await this.post<{ url: string }>("invitations", { purpose: "recover", user_id: person.id })).url;
  }
}

/**
 * Enrolls the person a link is for with a passkey on a new virtual
 * authenticator in page, which it returns: they end signed in to Katra. The
 * sign-in page offers the passkey through its button, not autofill.
 */
export async function enroll(page: Page, link: string): Promise<Authenticator> {
  const authenticator = await addAuthenticator(page);
  await preferPasskeyButton(page);
  await page.goto(link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page.getByRole("heading", { name: "You're all set" })).toBeVisible();
  return authenticator;
}

/** Ticks a React Aria checkbox or radio: its input is visually hidden inside its label, so press the label. */
export async function choose(page: Page, label: string) {
  await page.getByText(label, { exact: true }).click();
}

/** Shows the part of a page called name. */
export async function openTab(page: Page, name: string) {
  await page.getByRole("tab", { name, exact: true }).click();
}

/** The rows of the console table called name, without its header. */
export function tableRows(page: Page, name: string) {
  return page.getByRole("grid", { name, exact: true }).getByRole("rowgroup").last().getByRole("row");
}

/** Opens the Advanced section of an application's Settings tab, which may have opened itself. */
export async function openAdvanced(page: Page) {
  const advanced = page.locator("details", { has: page.locator("summary", { hasText: /^Advanced/ }) });
  if (!(await advanced.evaluate((d: HTMLDetailsElement) => d.open))) await advanced.locator("summary").click();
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

/** The tests' fixtures: admin, the management API, one per worker. */
export const test = base.extend<object, { admin: Admin }>({
  admin: [
    async ({ playwright }, use) => {
      const request = await playwright.request.newContext({ baseURL: process.env.KATRATEST_E2E_URL });
      await use(new Admin(request));
      await request.dispose();
    },
    { scope: "worker" },
  ],
});
