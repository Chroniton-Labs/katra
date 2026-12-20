// Pure helpers for My account: how its lists read.

import { m } from "../messages";
import type { components } from "./api.gen";

export type Credential = components["schemas"]["Credential"];

/** A moment as people read it: "just now", "5 min ago", "3 h ago", then a date. */
export function when(iso: string | undefined, now: number): string {
  if (!iso) return m.time.never;
  const d = new Date(iso);
  const mins = Math.round((now - d.getTime()) / 60000);
  if (mins < 1) return m.time.justNow;
  if (mins < 60) return m.time.minutesAgo(mins);
  if (mins < 60 * 24) return m.time.hoursAgo(Math.round(mins / 60));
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
