// Client keys (DESIGN.md sections 5 and 9): which kind a client holds, how
// long the old secrets keep working when one is rotated, and a pasted
// public key as the JWK the API takes.

import { m } from "../../messages";
import type { components } from "../api.gen";
import type { AuthMethod, SigningAlgorithm } from "./applications";

export type Key = components["schemas"]["Key"];
export type CreatedKey = components["schemas"]["CreatedKey"];
export type KeyKind = components["schemas"]["KeyKind"];

/**
 * The kind of key an application authenticating with method holds: a secret
 * for client_secret_basic, public keys for private_key_jwt, none for a
 * public client.
 */
export function keyKindFor(method: AuthMethod | undefined): KeyKind | null {
  if (method === "client_secret_basic") return "secret";
  if (method === "private_key_jwt") return "public_key";
  return null;
}

/** How long the other secrets keep working after a rotation, in seconds; the API allows up to 30 days. */
export const keepPrevious = {
  now: 0,
  hour: 3600,
  day: 86400,
  week: 7 * 86400,
  month: 30 * 86400,
} as const;

export type KeepPrevious = keyof typeof keepPrevious;

/** The members only a private JWK has (RFC 7518 section 6, and ML-DSA's "priv"). */
const privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/** Whether v, or any object or array nested in it, has a private member. */
function hasPrivate(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(hasPrivate);
  if (typeof v !== "object" || v === null) return false;
  return Object.entries(v).some(([k, x]) => privateMembers.includes(k) || hasPrivate(x));
}

/**
 * The public key a person pasted, as a JWK whose "alg" is alg. Only its
 * shape is checked here: a single JWK (an object with a string "kty", not a
 * JWK Set), no private part anywhere in it (which must never leave the
 * application, so it is not sent), and an "alg" of its own, if it has one,
 * that agrees. The API checks the key itself.
 */
export function publicJwk(text: string, alg: SigningAlgorithm): { jwk: Record<string, unknown> } | { error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { error: m.admin.keys.notJwk };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return { error: m.admin.keys.notJwk };
  const jwk = parsed as Record<string, unknown>;
  if (hasPrivate(jwk)) return { error: m.admin.keys.privateKey };
  if ("keys" in jwk || typeof jwk.kty !== "string") return { error: m.admin.keys.notJwk };
  if (jwk.alg !== undefined && jwk.alg !== alg) return { error: m.admin.keys.algMismatch(String(jwk.alg), alg) };
  return { jwk: { ...jwk, alg } };
}
