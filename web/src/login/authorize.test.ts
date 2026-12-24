import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./api";
import { errorText, passkeyLevel, requestOf, resumePath, scopeText } from "./authorize";
import { m } from "../messages";

describe("resumePath", () => {
  it("is a Katra path that survives safeReturnTo with the handle intact", () => {
    const p = resumePath("a+b/c=d&e");
    expect(p.startsWith("/oauth2/authorize/resume?")).toBe(true);
    expect(safeReturnTo(p)).toBe(p);
    expect(new URL(p, "https://katra.invalid").searchParams.get("request")).toBe("a+b/c=d&e");
  });
});

describe("passkeyLevel", () => {
  it("keeps only passkey levels", () => {
    expect(passkeyLevel("passkey")).toBe("passkey");
    expect(passkeyLevel("hardware")).toBe("hardware");
    expect(passkeyLevel("mfa")).toBeNull();
    expect(passkeyLevel(undefined)).toBeNull();
    expect(passkeyLevel(["passkey"])).toBeNull();
  });
});

describe("errorText", () => {
  it("explains known reasons and never echoes the slug", () => {
    expect(errorText("request_expired")).toBe(m.authError.reasons.request_expired);
    for (const r of ["invalid_grant", "toString", "__proto__", "", undefined, 3]) {
      expect(errorText(r)).toBe(m.authError.unknown);
    }
  });
});

describe("scopeText", () => {
  it("describes known scopes", () => {
    expect(scopeText("email")).toBe(m.consent.scopes.email);
    expect(scopeText("constructor")).toBe(m.consent.scopeFallback("constructor"));
  });
});

describe("requestOf", () => {
  it("finds the request only in the authorization endpoint's own return path", () => {
    expect(requestOf(resumePath("a+b/c"))).toBe("a+b/c");
    expect(requestOf("/console/?request=abc")).toBe("");
    expect(requestOf("/login/consent?request=abc")).toBe("");
    expect(requestOf("/oauth2/authorize/resume")).toBe("");
  });
});
