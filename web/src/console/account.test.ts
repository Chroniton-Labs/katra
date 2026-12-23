import { describe, expect, it } from "vitest";
import { m } from "../messages";
import { addPasskeyRefusal, canRemovePasskey, type Credential, methods, removePasskeyRefusal, when } from "./account";

describe("addPasskeyRefusal", () => {
  const problem = (type: string, status: number, field?: string) => ({
    type: `urn:katra:problem:${type}`,
    title: type,
    status,
    ...(field ? { errors: [{ field, reason: "…" }] } : {}),
  });

  it("words each refusal by the type the API gives it", () => {
    expect(addPasskeyRefusal(problem("too-many-ceremonies", 429))).toBe(m.account.tooManyCeremonies);
    expect(addPasskeyRefusal(problem("passkey-limit", 409))).toBe(m.account.tooManyPasskeys);
    expect(addPasskeyRefusal(problem("passkey-registered", 409))).toBe(m.webauthn.alreadyRegistered);
    expect(addPasskeyRefusal(problem("passkey-unverified", 422))).toBe(m.account.notVerified);
  });

  it("leaves other refusals to the generic message, field errors included", () => {
    expect(addPasskeyRefusal(problem("invalid", 422, "credential"))).toBeUndefined();
    expect(addPasskeyRefusal(problem("invalid", 422, "nickname"))).toBeUndefined();
    expect(addPasskeyRefusal(problem("forbidden", 403))).toBeUndefined();
    expect(addPasskeyRefusal(undefined)).toBeUndefined();
  });

  it("words removing the last way to sign in, and nothing else, by its type", () => {
    expect(removePasskeyRefusal(problem("last-sign-in-method", 409))).toBe(m.account.lastMethod);
    expect(removePasskeyRefusal(problem("invalid", 422, "credential_id"))).toBeUndefined();
  });
});

const now = Date.parse("2026-12-19T12:00:00Z");
const at = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();

describe("when", () => {
  it.each([
    [undefined, "never"],
    [at(0), "just now"],
    [at(5), "5 min ago"],
    [at(59), "59 min ago"],
    [at(180), "3 h ago"],
    [at(60 * 26), "yesterday"],
    [at(60 * 24 * 3), "3 days ago"],
  ])("%s → %s", (iso, want) => {
    expect(when(iso, now)).toBe(want);
  });
  it("gives a date after two weeks", () => {
    expect(when(at(60 * 24 * 15), now)).not.toMatch(/ago|now/);
  });
});

function cred(type: Credential["type"], extra: Partial<Credential> = {}): Credential {
  return { id: crypto.randomUUID(), type, nickname: "", create_time: at(10), ...extra };
}

describe("methods", () => {
  it("sorts credentials into what My account shows", () => {
    const ms = methods([cred("passkey"), cred("password"), cred("recovery_codes", { unused_codes: 7 }), cred("passkey")]);
    expect(ms.passkeys).toHaveLength(2);
    expect(ms.password).toBe(true);
    expect(ms.authenticatorApp).toBe(false);
    expect(ms.recoveryCodesLeft).toBe(7);
    expect(methods([]).recoveryCodesLeft).toBeNull();
  });
});

describe("canRemovePasskey", () => {
  it.each([
    [[cred("passkey")], false],
    [[cred("passkey"), cred("passkey")], true],
    [[cred("passkey"), cred("password")], false],
    [[cred("passkey"), cred("password"), cred("totp")], true],
    [[cred("passkey"), cred("recovery_codes", { unused_codes: 10 })], false],
  ])("%#", (creds, want) => {
    expect(canRemovePasskey(methods(creds))).toBe(want);
  });
});
