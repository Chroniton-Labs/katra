// WebAuthn's JSON encoding, shared by the login app and the console. Katra
// speaks the WebAuthn JSON encoding (base64url for binary fields); these
// functions convert to and from the browser's ArrayBuffers by hand, so they
// work in browsers without PublicKeyCredential.parseCreationOptionsFromJSON.
// Nothing here talks to an API.

export type JSONObject = Record<string, unknown>;

export function toBase64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((d: JSONObject) => ({ ...(d as object), id: fromBase64url(d.id as string) }) as PublicKeyCredentialDescriptor);
}

export function creationOptions(json: JSONObject): PublicKeyCredentialCreationOptions {
  const pk = json.publicKey as JSONObject;
  const user = pk.user as JSONObject;
  return {
    ...(pk as object),
    challenge: fromBase64url(pk.challenge as string),
    user: { ...(user as object), id: fromBase64url(user.id as string) },
    excludeCredentials: descriptors(pk.excludeCredentials),
  } as PublicKeyCredentialCreationOptions;
}

export function requestOptions(json: JSONObject): PublicKeyCredentialRequestOptions {
  const pk = json.publicKey as JSONObject;
  return {
    ...(pk as object),
    challenge: fromBase64url(pk.challenge as string),
    allowCredentials: descriptors(pk.allowCredentials),
  } as PublicKeyCredentialRequestOptions;
}

export function credentialJSON(c: PublicKeyCredential): JSONObject {
  const base = {
    id: c.id,
    rawId: toBase64url(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: c.getClientExtensionResults(),
  };
  const r = c.response;
  if ("attestationObject" in r) {
    const a = r as AuthenticatorAttestationResponse;
    return {
      ...base,
      response: {
        clientDataJSON: toBase64url(a.clientDataJSON),
        attestationObject: toBase64url(a.attestationObject),
        transports: a.getTransports?.() ?? [],
      },
    };
  }
  const a = r as AuthenticatorAssertionResponse;
  return {
    ...base,
    response: {
      clientDataJSON: toBase64url(a.clientDataJSON),
      authenticatorData: toBase64url(a.authenticatorData),
      signature: toBase64url(a.signature),
      userHandle: a.userHandle ? toBase64url(a.userHandle) : undefined,
    },
  };
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && "PublicKeyCredential" in window && !!navigator.credentials;
}

/** A WebAuthn call the person cancelled or that timed out: not worth an alarm. */
export class Cancelled extends Error {}
