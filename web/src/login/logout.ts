// RP-initiated logout's side trip through the login app: the person confirms
// a sign-out an application asked for (DESIGN.md section 7).

import { m } from "../messages";

/**
 * Where the browser goes once the person has signed out: back through the
 * logout endpoint when an application asked, so it can return there with its
 * state; otherwise the signed-out page.
 */
export function afterSignOut(request: string): string {
  return request ? `/oauth2/logout/resume?${new URLSearchParams({ request })}` : "/login/signed-out";
}

/** What the person is told about a refused logout request. */
export function logoutErrorText(reason: unknown): string {
  const reasons: Record<string, string> = m.logout.reasons;
  return typeof reason === "string" && Object.hasOwn(reasons, reason) ? reasons[reason]! : m.logout.unknown;
}
