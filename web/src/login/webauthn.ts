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
export async function registerPasskey(nickname = ""): Promise<RegisteredPasskey> {
  const opts = await api<JSONObject>("passkey/register/begin", {});
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
  } catch (e) {
    throw browserError(e);
  }
  if (!cred) throw new Cancelled(m.webauthn.cancelled);
  return api<RegisteredPasskey>("passkey/register/finish", { credential: credentialJSON(cred as PublicKeyCredential), nickname });
}

/**
 * Signs in with a passkey. With a signal and conditional set, it waits for the
 * person to pick a passkey from the username field's autofill.
 */
export async function signInWithPasskey(conditional: boolean, signal?: AbortSignal): Promise<{ user: RegisteredPasskey["user"] }> {
  const opts = await api<JSONObject>("passkey/signin/begin", { conditional });
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.get({
      publicKey: requestOptions(opts),
      mediation: conditional ? "conditional" : "optional",
      signal,
    });
  } catch (e) {
    throw browserError(e);
  }
  if (!cred) throw new Cancelled(m.webauthn.cancelled);
  return api("passkey/signin/finish", { credential: credentialJSON(cred as PublicKeyCredential) });
}
