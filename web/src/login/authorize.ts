// The authorization endpoint's side trips through the login app: signing in
// at the level an application's policy needs, the consent page and the error
// page (DESIGN.md section 7).

import { m } from "../messages";

/** Where the browser goes to carry on with a pending authorization request. */
export function resumePath(request: string): string {
  return `/oauth2/authorize/resume?${new URLSearchParams({ request })}`;
}

/**
 * The pending authorization request a sign-in goes back to, from the path it
 * returns to; "" when no application sent the person.
 */
export function requestOf(returnTo: string): string {
  const u = new URL(returnTo, "https://katra.invalid");
  return u.pathname === "/oauth2/authorize/resume" ? (u.searchParams.get("request") ?? "") : "";
}

/**
 * The passkey level a sign-in must reach, from the acr parameter the
 * authorization endpoint adds for a step-up; null when any method will do.
 */
export function passkeyLevel(acr: unknown): "passkey" | "hardware" | null {
  return acr === "passkey" || acr === "hardware" ? acr : null;
}

function lookup(table: object, key: unknown): string | undefined {
  if (typeof key !== "string" || !Object.hasOwn(table, key)) return undefined;
  const v: unknown = (table as Record<string, unknown>)[key];
  return typeof v === "string" ? v : undefined;
}

/** What the person is told about an error page reason. */
export function errorText(reason: unknown): string {
  return lookup(m.authError.reasons, reason) ?? m.authError.unknown;
}

/** What a scope lets an application do, in words. */
export function scopeText(scope: string): string {
  return lookup(m.consent.scopes, scope) ?? m.consent.scopeFallback(scope);
}
