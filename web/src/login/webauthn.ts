// WebAuthn between the browser and the login API, in the JSON encoding of
// ../ui/webauthn.

import { api, ApiError } from "./api";
import { m } from "../messages";
import { Cancelled, credentialJSON, creationOptions, type JSONObject, passkeysSupported, requestOptions } from "../ui/webauthn";

export async function conditionalSupported(): Promise<boolean> {
  return passkeysSupported() && (await PublicKeyCredential.isConditionalMediationAvailable?.()) === true;
}

function browserError(e: unknown): Error {
  if (e instanceof DOMException) {
    switch (e.name) {
      case "NotAllowedError":
      case "AbortError":
        return new Cancelled(m.webauthn.cancelledTryAgain);
      case "InvalidStateError":
        return new ApiError(0, "passkey_exists", m.webauthn.alreadyRegistered);
      case "SecurityError":
        return new ApiError(0, "passkey_origin", m.webauthn.wrongOrigin);
    }
  }
  return e instanceof Error ? e : new Error(String(e));
}

export interface RegisteredPasskey {
  user: { id: string; username: string; display_name: string };
  passkey: { id: string; algorithm: number; post_quantum: boolean; synced: boolean };
}

/** Creates a passkey for the person in the current enrollment flow. */
export function registerPasskey(nickname = ""): Promise<RegisteredPasskey> {
  return create("register", nickname);
}

/** Creates a second passkey for the person who just signed in with one. */
export function registerBackup(): Promise<Pick<RegisteredPasskey, "passkey">> {
  return create("backup", m.invite.backupName);
}

async function create<T>(kind: "register" | "backup", nickname: string): Promise<T> {
  const opts = await api<JSONObject>(`passkey/${kind}/begin`, {});
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
  } catch (e) {
    throw browserError(e);
  }
  if (!cred) throw new Cancelled(m.webauthn.cancelled);
  return api<T>(`passkey/${kind}/finish`, { credential: credentialJSON(cred as PublicKeyCredential), nickname });
}

/**
 * Signs in with a passkey. conditional waits for the person to pick one from
 * the username field's autofill, until signal aborts it; elsewhere asks for
 * one on another device, which browsers that know hints act on. picked is
 * called once the browser has given a passkey, before Katra checks it.
 */
export async function signInWithPasskey(
  options: { conditional?: boolean; signal?: AbortSignal; elsewhere?: boolean; picked?: () => void } = {},
): Promise<{ user: RegisteredPasskey["user"] }> {
  const conditional = options.conditional ?? false;
  const opts = await api<JSONObject>("passkey/signin/begin", { conditional });
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.get({
      publicKey: { ...requestOptions(opts), ...(options.elsewhere ? { hints: ["hybrid"] } : {}) },
      mediation: conditional ? "conditional" : "optional",
      signal: options.signal,
    });
  } catch (e) {
    throw browserError(e);
  }
  if (!cred) throw new Cancelled(m.webauthn.cancelled);
  options.picked?.();
  return api("passkey/signin/finish", { credential: credentialJSON(cred as PublicKeyCredential) });
}
