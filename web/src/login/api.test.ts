import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./api";
import { describeAgent } from "./device";
import { fromBase64url, toBase64url } from "./webauthn";

describe("safeReturnTo", () => {
  it("keeps paths on Katra", () => {
    expect(safeReturnTo("/login/account")).toBe("/login/account");
    expect(safeReturnTo("/authorize?client_id=x&state=y#z")).toBe("/authorize?client_id=x&state=y#z");
  });
  it.each([
    "//evil.example/x",
    "https://evil.example/",
    "javascript:alert(1)",
    "/\\evil.example",
    "/.//evil.example",
    "/..//evil.example",
    "/%2e//evil.example",
    "/a/..//evil.example",
    "\\\\evil.example",
    "evil.example",
    "",
    undefined,
    42,
  ])("refuses %s", (v) => {
    expect(safeReturnTo(v)).toBe("/login/account");
  });
});

describe("base64url", () => {
  it("round-trips every length and byte", () => {
    for (let n = 0; n < 40; n++) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255);
      const s = toBase64url(bytes);
      expect(s).not.toMatch(/[+/=]/);
      expect(new Uint8Array(fromBase64url(s))).toEqual(bytes);
    }
  });
  it("matches the RFC 4648 alphabet", () => {
    expect(toBase64url(new Uint8Array([0xfb, 0xff]))).toBe("-_8");
  });
});

describe("describeAgent", () => {
  it.each([
    ["Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", "Safari on iOS"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge on Windows"],
    ["Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36", "Chrome on Android"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", "Safari on macOS"],
    ["curl/8.0", "Unknown device"],
  ])("%s", (ua, want) => {
    expect(describeAgent(ua)).toBe(want);
  });
});
