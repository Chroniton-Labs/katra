// The first secret of a new confidential application (DESIGN.md sections 5
// and 9): asked for once, right after the application is created, and shown
// once. A refused request does not undo the application, so the caller
// reports the failure and sends the person to make a secret on the page.

/** The result: the secret to show once, or a failure that leaves the application as it is. */
export type FirstSecret = { secret: string } | { failed: true };

/** The first secret made by the add flow, handed to the application's page in memory: never Web Storage or the URL. */
let handoff: { applicationId: string; first: FirstSecret } | null = null;

/** Holds first for the page of applicationId to show. */
export function handOffFirstSecret(applicationId: string, first: FirstSecret): void {
  handoff = { applicationId, first };
}

/** The handed-off first secret of applicationId, or null. Reading leaves it; forgetFirstSecret clears it once the page has it. */
export function peekFirstSecret(applicationId: string): FirstSecret | null {
  return handoff?.applicationId === applicationId ? handoff.first : null;
}

/** Drops the handed-off first secret of applicationId. */
export function forgetFirstSecret(applicationId: string): void {
  if (handoff?.applicationId === applicationId) handoff = null;
}

/** Asks for the first secret with add (the one POST /keys request). A response without a secret is a failure too. */
export async function requestFirstSecret(add: () => Promise<{ secret?: string }>): Promise<FirstSecret> {
  try {
    const k = await add();
    return k.secret ? { secret: k.secret } : { failed: true };
  } catch {
    return { failed: true };
  }
}
