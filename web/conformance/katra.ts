// Katra's side of the browser: the synthetic person's passkey, and walking a
// flow through the login app the way a person would. Nothing here bypasses
// authentication: the person signs in with a passkey (a CDP virtual
// authenticator, as in web/e2e) every time the login app asks.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CDPSession, Page } from "@playwright/test";
import type { BrowserDriver, PendingUrl } from "./driver";

/** Buttons that answer a question Katra asks mid-flow: consent, or confirming a logout (/login/logout). */
const answers = /^(Allow|Sign out)$/;

export interface Authenticator {
  cdp: CDPSession;
  id: string;
}

/** A platform authenticator with user verification, via Chrome DevTools. */
export async function addAuthenticator(page: Page): Promise<Authenticator> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, id: authenticatorId };
}

function credentialFile(stateDir: string): string {
  return join(stateDir, "passkey.json");
}

/**
 * Gives the authenticator the synthetic person's passkey. The first call
 * enrolls them through the invitation link `katra bootstrap` prints, as an
 * owner would; later calls (a new browser per plan) restore the saved
 * credential.
 */
export async function ensurePerson(page: Page, a: Authenticator, bin: string, stateDir: string): Promise<void> {
  const file = credentialFile(stateDir);
  if (existsSync(file)) {
    const credentials: unknown[] = JSON.parse(readFileSync(file, "utf8"));
    for (const credential of credentials) {
      await a.cdp.send("WebAuthn.addCredential", { authenticatorId: a.id, credential } as never);
    }
    return;
  }
  const out = execFileSync(bin, ["bootstrap", "--username", "conformance", "--display-name", "Conformance Tester"], {
    env: process.env,
    encoding: "utf8",
  });
  const link = out.match(/https?:\/\/\S+\/login\/invite#[A-Za-z0-9_-]+/)?.[0];
  if (!link) throw new Error("no link in katra bootstrap's output");
  await page.goto(link);
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await page.getByRole("heading", { name: "You're all set" }).waitFor();
  await savePasskey(a, stateDir);
}

/**
 * Saves the passkey, with its signature counter, so a browser started later
 * presents a counter Katra has not seen yet.
 */
export async function savePasskey(a: Authenticator, stateDir: string): Promise<void> {
  const { credentials } = await a.cdp.send("WebAuthn.getCredentials", { authenticatorId: a.id });
  writeFileSync(credentialFile(stateDir), JSON.stringify(credentials), { mode: 0o600 });
}

/** The login app offers passkeys through autofill; turn that off so the button path is taken every time. */
export async function preferPasskeyButton(page: Page): Promise<void> {
  await page.addInitScript(() => {
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;
  });
}

export class KatraBrowser implements BrowserDriver {
  private shot: string | undefined;

  constructor(
    private readonly page: Page,
    private readonly katra: string,
    private readonly suite: string,
  ) {}

  async follow(u: PendingUrl): Promise<void> {
    this.shot = undefined;
    if (u.method.toUpperCase() === "POST") {
      // As the suite's log-detail page does: the query becomes the form body.
      const target = new URL(u.url);
      const fields = [...target.searchParams];
      target.search = "";
      await this.page.goto("about:blank");
      await this.page.evaluate(
        ({ action, fields }) => {
          const form = document.createElement("form");
          form.method = "POST";
          form.action = action;
          for (const [name, value] of fields) {
            const input = document.createElement("input");
            input.type = "hidden";
            input.name = name;
            input.value = value;
            form.appendChild(input);
          }
          document.body.appendChild(form);
          form.submit();
        },
        { action: target.href, fields },
      );
      await this.page.waitForURL((now) => now.href !== "about:blank");
    } else {
      await this.page.goto(u.url);
    }
    await this.settle();
  }

  async evidence(): Promise<string> {
    return this.shot ?? (await this.capture());
  }

  private async capture(): Promise<string> {
    const jpeg = await this.page.screenshot({ type: "jpeg", quality: 60 });
    return `data:image/jpeg;base64,${jpeg.toString("base64")}`;
  }

  /**
   * Follows the flow until it reaches the suite, or stops on a Katra page
   * that asks nothing (an error, or a page after logout). Signs in whenever
   * the login app asks, and answers consent or a logout confirmation.
   */
  private async settle(): Promise<void> {
    const page = this.page;
    for (let step = 0; step < 10; step++) {
      await page.waitForLoadState("load").catch(() => undefined);
      const here = new URL(page.url());
      if (here.origin === this.suite) {
        // The suite's authorization callback page (implicitCallback.html,
        // the one with #waiting) posts what it received back to the suite,
        // then adds #submission_complete. Its post-logout page
        // (resultCaptured.html) has nothing to post and never adds it.
        if ((await page.locator("#waiting").count()) > 0) {
          await page.locator("#submission_complete").waitFor({ state: "attached", timeout: 30_000 });
        }
        return;
      }
      if (here.origin !== this.katra) return;
      await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => undefined);
      if (page.url() !== here.href) continue;

      let act: (() => Promise<void>) | undefined;
      const signIn = page.getByRole("button", { name: "Sign in with a passkey" });
      const answer = page.getByRole("button", { name: answers });
      if (here.pathname.startsWith("/login") && here.searchParams.has("return_to") && (await signIn.isVisible())) {
        act = () => signIn.click();
      } else if (here.pathname !== "/login/account" && (await answer.count()) > 0) {
        act = () => answer.first().click();
      }
      this.shot = await this.capture();
      if (!act) return;
      try {
        await act();
        await page.waitForURL((now) => now.href !== here.href, { timeout: 20_000 });
      } catch {
        // The page moved on by itself, or showed an error: look again.
      }
    }
    throw new Error(`the flow did not settle; last page ${page.url()}`);
  }
}
