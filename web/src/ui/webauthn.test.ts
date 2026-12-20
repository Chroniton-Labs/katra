import { describe, expect, it } from "vitest";
import { fromBase64url, toBase64url } from "./webauthn";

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
