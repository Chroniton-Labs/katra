// Pure helpers for My account: how its lists read.

import { m } from "../messages";
import type { components } from "./api.gen";

export type Credential = components["schemas"]["Credential"];
type Problem = components["schemas"]["Problem"];

/**
 * What to tell the person when adding a passkey is refused, or undefined
 * for the generic message. The API names each refusal by its problem type;
 * this only words it.
 */
export function addPasskeyRefusal(p: Problem | undefined): string | undefined {
  switch (p?.type) {
    case "urn:katra:problem:too-many-ceremonies":
      return m.account.tooManyCeremonies;
    case "urn:katra:problem:passkey-limit":
      return m.account.tooManyPasskeys;
    case "urn:katra:problem:passkey-registered":
      return m.webauthn.alreadyRegistered;
    case "urn:katra:problem:passkey-unverified":
      return m.account.notVerified;
  }
  return undefined;
}

/** What to tell the person when removing a passkey is refused, or undefined for the generic message. */
export function removePasskeyRefusal(p: Problem | undefined): string | undefined {
  return p?.type === "urn:katra:problem:last-sign-in-method" ? m.account.lastMethod : undefined;
}

/** A moment as people read it: "just now", "5 min ago", "3 h ago", "yesterday", "2 days ago", then a date after two weeks. */
export function when(iso: string | undefined, now: number): string {
  if (!iso) return m.time.never;
  const d = new Date(iso);
  const mins = Math.round((now - d.getTime()) / 60000);
  if (mins < 1) return m.time.justNow;
  if (mins < 60) return m.time.minutesAgo(mins);
  if (mins < 60 * 24) return m.time.hoursAgo(Math.round(mins / 60));
  if (mins < 60 * 24 * 14) return m.time.daysAgo(Math.round(mins / 60 / 24));
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** What a person's credentials add up to, for My account's sections. */
export interface Methods {
  passkeys: Credential[];
  password: boolean;
  authenticatorApp: boolean;
  /** Unused recovery codes, or null when there are none at all. */
  recoveryCodesLeft: number | null;
}

export function methods(credentials: Credential[]): Methods {
  const out: Methods = { passkeys: [], password: false, authenticatorApp: false, recoveryCodesLeft: null };
  for (const c of credentials) {
    switch (c.type) {
      case "passkey":
        out.passkeys.push(c);
        break;
      case "password":
        out.password = true;
        break;
      case "totp":
        out.authenticatorApp = true;
        break;
      case "recovery_codes":
        out.recoveryCodesLeft = c.unused_codes ?? 0;
        break;
    }
  }
  return out;
}

/**
 * Whether removing a passkey leaves a way to sign in, as the API's rule
 * has it: another passkey, or a password with an authenticator app.
 */
export function canRemovePasskey(ms: Methods): boolean {
  return ms.passkeys.length > 1 || (ms.password && ms.authenticatorApp);
}
