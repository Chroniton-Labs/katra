import { describe, expect, it } from "vitest";
import { canRemovePasskey, type Credential, methods, when } from "./account";

const now = Date.parse("2026-12-19T12:00:00Z");
const at = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();

describe("when", () => {
  it.each([
    [undefined, "never"],
    [at(0), "just now"],
    [at(5), "5 min ago"],
    [at(59), "59 min ago"],
    [at(180), "3 h ago"],
  ])("%s → %s", (iso, want) => {
    expect(when(iso, now)).toBe(want);
  });
  it("gives a date after a day", () => {
    expect(when(at(60 * 24 * 3), now)).not.toMatch(/ago|now/);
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
