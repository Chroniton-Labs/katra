// How the console signs in: it is an OIDC client of Katra like any other, the
// built-in katra-console application (DESIGN.md sections 9 and 11). The
// authorization code flow with PKCE (S256) for scope katra-api alone, which
// gives an access token and a refresh token and no ID token; who signed in
// comes from GET /me.
//
// Tokens live in memory only, never in Web Storage: a page load signs in
// again, silently while the Katra session lasts. Only what the redirect round
// trip needs (the PKCE verifier, the state and the page to return to) sits in
// sessionStorage, and it is deleted when the browser comes back.

import type { Middleware } from "openapi-fetch";

/** The console's client ID: its fixed application ID (directory.ConsoleID). */
export const clientID = "00000000-0000-7000-8000-000000000001";
/** Where the console is served, and where people return after signing out. */
export const consolePath = "/console/";
/** The console's redirect URI's path (directory.ConsoleCallbackPath). */
export const callbackPath = "/console/callback";
/** The console's only scope: the management API. */
export const scope = "katra-api";

const pendingKey = "katra-console:sign-in";
const stepUpProblem = "urn:katra:problem:step-up-required";

/** What a step-up asks the authorization request to carry: a freshness, and a level unless any will do. */
export interface StepUp {
  acrValues?: string;
  maxAge: number;
}

/** A sign-in on its way through the authorization endpoint. */
export interface Pending {
  state: string;
  verifier: string;
  returnTo: string;
}

export function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** 256 random bits, base64url: a PKCE verifier (RFC 7636 section 4.1) or a state. */
export function randomToken(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

/** The S256 code challenge for verifier (RFC 7636 section 4.2). */
export async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

/** The authorization request, on Katra's origin. */
export function authorizeURL(origin: string, state: string, challenge: string, stepUp?: StepUp): string {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: clientID,
    redirect_uri: origin + callbackPath,
    scope,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (stepUp) {
    if (stepUp.acrValues !== undefined) params.set("acr_values", stepUp.acrValues);
    params.set("max_age", String(stepUp.maxAge));
  }
  return `${origin}/oauth2/authorize?${params}`;
}

/** RP-initiated logout, back to the console (its post-logout redirect URI). */
export function logoutURL(origin: string): string {
  const params = new URLSearchParams({ client_id: clientID, post_logout_redirect_uri: origin + consolePath });
  return `${origin}/oauth2/logout?${params}`;
}

/**
 * A console page to come back to after signing in: path, query and fragment,
 * under /console/ and not the callback. Anything else is the home page, so a
 * stored value can never send the browser elsewhere.
 */
export function returnPath(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith(consolePath) || value.includes("\\")) return consolePath;
  try {
    const u = new URL(value, "https://katra.invalid");
    const path = u.pathname + u.search + u.hash;
    if (u.origin !== "https://katra.invalid" || !u.pathname.startsWith(consolePath) || u.pathname === callbackPath) {
      return consolePath;
    }
    return path;
  } catch {
    return consolePath;
  }
}

type KeyValueStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export function savePending(storage: KeyValueStore, p: Pending): void {
  storage.setItem(pendingKey, JSON.stringify(p));
}

/** The pending sign-in, removed from storage: a state is good for one return. */
export function takePending(storage: KeyValueStore): Pending | null {
  const raw = storage.getItem(pendingKey);
  storage.removeItem(pendingKey);
  if (!raw) return null;
  try {
    const p: unknown = JSON.parse(raw);
    if (typeof p !== "object" || p === null) return null;
    const { state, verifier, returnTo } = p as Record<string, unknown>;
    if (typeof state !== "string" || typeof verifier !== "string" || !state || !verifier) return null;
    return { state, verifier, returnTo: returnPath(returnTo) };
  } catch {
    return null;
  }
}

/** Why a return to the callback cannot complete a sign-in. */
export type CallbackFailure = "state" | "issuer" | "refused";

export class SignInError extends Error {
  readonly reason: CallbackFailure | "token";
  constructor(reason: CallbackFailure | "token") {
    super(`console sign-in failed: ${reason}`);
    this.reason = reason;
  }
}

/**
 * Checks the authorization response against the sign-in this browser started:
 * the same state, from this issuer (RFC 9207), and a code. Returns the code.
 */
export function checkCallback(params: URLSearchParams, pending: Pending | null, issuer: string): string {
  const state = params.get("state");
  if (!pending || !state || state !== pending.state) throw new SignInError("state");
  if (params.get("iss") !== issuer) throw new SignInError("issuer");
  const code = params.get("code");
  if (params.has("error") || !code) throw new SignInError("refused");
  return code;
}

/**
 * How long until a token that lasts expiresIn seconds should be refreshed, in
 * milliseconds: a minute before it expires, but never in the first half of
 * its life.
 */
export function refreshDelay(expiresIn: number): number {
  const life = Math.max(0, expiresIn) * 1000;
  return Math.max(life - 60_000, life / 2);
}

/** The parameters a step-up-required problem asks to authorize with, or null. */
export function stepUpFrom(problem: unknown): StepUp | null {
  if (typeof problem !== "object" || problem === null) return null;
  const p = problem as Record<string, unknown>;
  if (p.type !== stepUpProblem) return null;
  const { acr_values: acrValues, max_age: maxAge } = p;
  if (typeof maxAge !== "number" || !Number.isInteger(maxAge) || maxAge < 0) return null;
  // Changes to one's own account name no level: any recent sign-in will do.
  if (acrValues === undefined) return { maxAge };
  if (typeof acrValues !== "string" || !acrValues) return null;
  return { acrValues, maxAge };
}

/** What the session needs from the browser, so tests can supply their own. */
export interface Env {
  /** Katra's origin, which is the console's and the issuer. */
  origin: string;
  /** The current page's path, query and fragment. */
  here(): string;
  /** A full-page navigation. */
  assign(url: string): void;
  storage: KeyValueStore;
  fetch: typeof fetch;
  now(): number;
  /** Runs fn after ms; returns a function that cancels it. */
  timer(fn: () => void, ms: number): () => void;
}

interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
}

/** A promise for a page that is going away. */
function leaving(): Promise<never> {
  return new Promise<never>(() => {});
}

/** Refresh a little early, so a token is never sent as it expires. */
const expirySkew = 30_000;

/** The signed-in console: its tokens, in memory, and how to renew them. */
export class Session {
  readonly #env: Env;
  #access = "";
  #refresh = "";
  #expiresAt = 0;
  #cancelTimer: (() => void) | null = null;
  #refreshing: Promise<string> | null = null;
  #redirecting = false;
  #leaveGuards: { ask: () => boolean }[] = [];

  constructor(env: Env) {
    this.#env = env;
  }

  /**
   * Sends the browser to sign in, to come back to the page it is on; with a
   * step-up, at the level and recency it asks for. Never resolves: the page
   * is going away.
   */
  async signIn(stepUp?: StepUp): Promise<never> {
    if (this.#redirecting) return leaving();
    this.#redirecting = true;
    this.#forget();
    const env = this.#env;
    const pending: Pending = { state: randomToken(), verifier: randomToken(), returnTo: returnPath(env.here()) };
    savePending(env.storage, pending);
    env.assign(authorizeURL(env.origin, pending.state, await pkceChallenge(pending.verifier), stepUp));
    return leaving();
  }

  /**
   * Completes a sign-in when the browser returns to the callback with params.
   * Returns the console page to go back to.
   */
  async complete(params: URLSearchParams): Promise<string> {
    const env = this.#env;
    const pending = takePending(env.storage);
    const code = checkCallback(params, pending, env.origin);
    this.#redirecting = false;
    this.#store(
      await this.#token({
        grant_type: "authorization_code",
        code,
        redirect_uri: env.origin + callbackPath,
        code_verifier: pending!.verifier,
        client_id: clientID,
      }),
    );
    return pending!.returnTo;
  }

  /** A current access token: refreshed first when it is about to expire. */
  async accessToken(): Promise<string> {
    if (!this.#access) return this.signIn();
    if (this.#env.now() >= this.#expiresAt - expirySkew) return this.refresh();
    return this.#access;
  }

  /**
   * Swaps the refresh token for new tokens (it rotates). If that fails, the
   * sign-in is over: sign in again, unless the page holds something the
   * person chooses to keep, in which case the refusal is thrown and the next
   * request tries (and asks) again.
   */
  refresh(): Promise<string> {
    this.#refreshing ??= (async () => {
      try {
        this.#store(await this.#token({ grant_type: "refresh_token", refresh_token: this.#refresh, client_id: clientID }));
        return this.#access;
      } catch (e) {
        if (this.#redirecting || this.mayLeave()) return this.signIn();
        throw e;
      } finally {
        this.#refreshing = null;
      }
    })();
    return this.#refreshing;
  }

  /**
   * While a page holds input that is not saved, ask is called before an API
   * answer takes the browser away to sign in again; it returns whether to
   * go. The latest guard still in place is the one asked, once. Returns a
   * function that removes this one.
   */
  guardLeaving(ask: () => boolean): () => void {
    const guard = { ask };
    this.#leaveGuards.push(guard);
    return () => {
      this.#leaveGuards = this.#leaveGuards.filter((g) => g !== guard);
    };
  }

  /** Whether the browser may leave to sign in again: nothing unsaved, or the person agrees to lose it. */
  mayLeave(): boolean {
    return this.#leaveGuards.at(-1)?.ask() ?? true;
  }

  /** Signs out of Katra (RP-initiated logout), which brings the browser back here. */
  signOut(): void {
    this.#redirecting = true;
    this.#forget();
    this.#env.assign(logoutURL(this.#env.origin));
  }

  async #token(form: Record<string, string>): Promise<TokenResponse> {
    const res = await this.#env.fetch("/oauth2/token", {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams(form),
    });
    if (!res.ok) throw new SignInError("token");
    const t = (await res.json()) as Partial<TokenResponse>;
    if (typeof t.access_token !== "string" || typeof t.expires_in !== "number") throw new SignInError("token");
    return { access_token: t.access_token, expires_in: t.expires_in, ...(t.refresh_token ? { refresh_token: t.refresh_token } : {}) };
  }

  #store(t: TokenResponse): void {
    this.#access = t.access_token;
    if (t.refresh_token) this.#refresh = t.refresh_token;
    this.#expiresAt = this.#env.now() + t.expires_in * 1000;
    this.#cancelTimer?.();
    // A refusal kept for the page is already handled: nothing awaits it here.
    this.#cancelTimer = this.#env.timer(() => void this.refresh().catch(() => {}), refreshDelay(t.expires_in));
  }

  #forget(): void {
    this.#cancelTimer?.();
    this.#cancelTimer = null;
    this.#access = this.#refresh = "";
    this.#expiresAt = 0;
  }
}

/**
 * The management API client's middleware: every request carries the access
 * token; a 401 means the sign-in is over, and a step-up-required problem asks
 * for a fresh passkey sign-in, so both sign in again and come back to this
 * page. Those requests never settle: the page is going away. When the page
 * holds unsaved input and the person chooses to stay, the response goes to
 * the caller instead.
 */
export function authMiddleware(session: Pick<Session, "accessToken" | "signIn" | "mayLeave">): Middleware {
  return {
    async onRequest({ request }) {
      request.headers.set("Authorization", `Bearer ${await session.accessToken()}`);
      return request;
    },
    async onResponse({ response }) {
      if (response.status === 401) return session.mayLeave() ? session.signIn() : response;
      if (response.status === 403 && response.headers.get("Content-Type")?.startsWith("application/problem+json")) {
        const stepUp = stepUpFrom(await response.clone().json().catch(() => null));
        if (stepUp) return session.mayLeave() ? session.signIn(stepUp) : response;
      }
      return response;
    },
  };
}
