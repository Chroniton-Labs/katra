import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { keepPrevious, keyKindFor, publicJwk } from "./keys";

describe("keyKindFor", () => {
  it("follows the application's authentication method", () => {
    expect(keyKindFor("client_secret_basic")).toBe("secret");
    expect(keyKindFor("private_key_jwt")).toBe("public_key");
    expect(keyKindFor("none")).toBeNull();
    expect(keyKindFor(undefined)).toBeNull();
  });
});

describe("keepPrevious", () => {
  it("never offers more than the API's 30 days", () => {
    expect(Math.max(...Object.values(keepPrevious))).toBe(2592000);
    expect(keepPrevious.now).toBe(0);
  });
});

describe("publicJwk", () => {
  const ed = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };

  it("sets the chosen algorithm on the key", () => {
    expect(publicJwk(JSON.stringify(ed), "EdDSA")).toEqual({ jwk: { ...ed, alg: "EdDSA" } });
    expect(publicJwk(JSON.stringify({ ...ed, alg: "EdDSA" }), "EdDSA")).toEqual({ jwk: { ...ed, alg: "EdDSA" } });
  });

  it("refuses a key whose own algorithm says otherwise", () => {
    expect(publicJwk(JSON.stringify({ ...ed, alg: "EdDSA" }), "ML-DSA-65")).toEqual({ error: m.admin.keys.algMismatch("EdDSA", "ML-DSA-65") });
  });

  it("never sends a private key", () => {
    expect(publicJwk(JSON.stringify({ ...ed, d: "secret" }), "EdDSA")).toEqual({ error: m.admin.keys.privateKey });
    expect(publicJwk(JSON.stringify({ kty: "AKP", alg: "ML-DSA-65", pub: "x", priv: "y" }), "ML-DSA-65")).toEqual({ error: m.admin.keys.privateKey });
  });

  it("refuses what isn't a JSON object, such as PEM", () => {
    expect(publicJwk("-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----", "EdDSA")).toEqual({ error: m.admin.keys.notJwk });
    expect(publicJwk("[]", "EdDSA")).toEqual({ error: m.admin.keys.notJwk });
    expect(publicJwk("null", "EdDSA")).toEqual({ error: m.admin.keys.notJwk });
  });
});
