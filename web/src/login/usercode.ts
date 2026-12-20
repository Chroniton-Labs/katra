// The device flow's side of the login app (DESIGN.md section 7): a person
// types the user code a TV or CLI shows, then approves or denies it.

/** The 20 consonants user codes are made of (RFC 8628 section 6.1). */
const alphabet = "BCDFGHJKLMNPQRSTVWXZ";

/**
 * A user code as the device shows it, XXXX-XXXX, from what a person typed:
 * case, hyphens and spaces do not matter. null when it cannot be a code, so
 * a typo is caught before it counts against the attempts allowed.
 */
export function userCodeFrom(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const code = input.replace(/[\s-]/g, "").toUpperCase();
  if (code.length !== 8 || [...code].some((c) => !alphabet.includes(c))) return null;
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/** The device page, with the code filled in when there is one. */
export function devicePath(code: string | null): string {
  return code ? `/login/device?${new URLSearchParams({ code })}` : "/login/device";
}

/**
 * The sign-in page, back to the device page afterwards. step asks for a new
 * sign-in, at level acr when set, because the application's access policy
 * needs a stronger or more recent one.
 */
export function deviceSignInPath(code: string | null, step?: { acr?: string }): string {
  const q = new URLSearchParams({ return_to: devicePath(code) });
  if (step) {
    q.set("prompt", "login");
    if (step.acr) q.set("acr", step.acr);
  }
  return `/login/?${q}`;
}
