import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { type Application, appBody, appValuesOf, newAppValues, toSeconds, withType } from "./applications";

function body(v: ReturnType<typeof newAppValues>) {
  const b = appBody(v);
  if ("errors" in b) throw new Error(JSON.stringify(b.errors));
  return b.body;
}

describe("a new application's request, by type", () => {
  it("makes a web application confidential, with PKCE required and a secret", () => {
    const b = body({ ...newAppValues("web"), name: "wiki", redirect_uris: " https://wiki.example.com/cb \n\n http://127.0.0.1:8080/cb " });
    expect(b).toMatchObject({
      name: "wiki",
      type: "web",
      token_endpoint_auth_method: "client_secret_basic",
      require_pkce: true,
      grant_types: ["authorization_code"],
      redirect_uris: ["https://wiki.example.com/cb", "http://127.0.0.1:8080/cb"],
      signing_algorithm: "ML-DSA-65",
      access_token_lifetime: 600,
      id_token_lifetime: 600,
      refresh_token_lifetime: 30 * 86400,
    });
    // An empty display name is left out, so the API uses the name.
    expect(b.display_name).toBeUndefined();
  });

  it("makes spa and native applications public clients that always use PKCE", () => {
    for (const type of ["spa", "native"] as const) {
      const b = body({ ...newAppValues(type), name: "app", redirect_uris: "https://app.example.com/cb", require_pkce: false });
      expect(b.token_endpoint_auth_method).toBe("none");
      // Only a web application says whether it requires PKCE; the others always do.
      expect(b.require_pkce).toBeUndefined();
    }
    expect(body({ ...newAppValues("native"), name: "app" }).grant_types).toEqual(["authorization_code", "refresh_token"]);
    expect(body({ ...newAppValues("spa"), name: "app" }).grant_types).toEqual(["authorization_code"]);
  });

  it("gives a device application the device grant and no redirect URIs", () => {
    const b = body({ ...newAppValues("device"), name: "tv", redirect_uris: "https://left.over/cb", post_logout_redirect_uris: "https://left.over/" });
    expect(b.grant_types).toEqual(["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"]);
    expect(b.redirect_uris).toEqual([]);
    expect(b.post_logout_redirect_uris).toEqual([]);
    expect(b.token_endpoint_auth_method).toBe("none");
  });

  it("lets a web application turn PKCE off, and keeps private_key_jwt", () => {
    const b = body({ ...newAppValues("web"), name: "legacy", auth_method: "private_key_jwt", require_pkce: false });
    expect(b.require_pkce).toBe(false);
    expect(b.token_endpoint_auth_method).toBe("private_key_jwt");
  });

  it("lists scopes in a stable order, whatever order they were ticked in", () => {
    const b = body({ ...newAppValues("spa"), name: "app", scopes: ["groups", "email", "openid"] });
    expect(b.scopes).toEqual(["openid", "email", "groups"]);
  });

  it("refuses lifetimes that aren't positive numbers, on their fields", () => {
    const b = appBody({ ...newAppValues("web"), name: "x", access_token_minutes: "soon", refresh_token_hours: "0" });
    expect(b).toEqual({ errors: { access_token_lifetime: m.admin.applications.lifetimeInvalid, refresh_token_lifetime: m.admin.applications.lifetimeInvalid } });
  });
});

describe("withType", () => {
  it("makes a public client of a web application, and gives it a secret back", () => {
    const web = { ...newAppValues("web"), auth_method: "private_key_jwt" as const, require_pkce: false };
    const spa = withType(web, "spa");
    expect(spa).toMatchObject({ type: "spa", auth_method: "none", require_pkce: true });
    expect(withType(spa, "web")).toMatchObject({ type: "web", auth_method: "client_secret_basic", require_pkce: true });
    // A web application keeps its own method.
    expect(withType(web, "web").auth_method).toBe("private_key_jwt");
  });
});

describe("appValuesOf", () => {
  it("reads an application back into the request it came from", () => {
    const a: Application = {
      id: "0190d2c4-0000-7000-8000-000000000001",
      etag: '"1"',
      create_time: "2026-01-01T00:00:00Z",
      update_time: "2026-01-01T00:00:00Z",
      client_id: "0190d2c4-0000-7000-8000-000000000001",
      icon_url: "/icons/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.png",
      icon_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      name: "wiki",
      display_name: "Wiki",
      description: "",
      labels: { team: "ops" },
      type: "web",
      redirect_uris: ["https://wiki.example.com/cb"],
      post_logout_redirect_uris: [],
      grant_types: ["authorization_code", "refresh_token"],
      scopes: ["openid", "offline_access"],
      token_endpoint_auth_method: "client_secret_basic",
      signing_algorithm: "RS256",
      access_token_lifetime: 90,
      id_token_lifetime: 600,
      refresh_token_lifetime: 3600,
      consent: "explicit",
      require_pkce: false,
      access_policy_id: "0190d2c4-0000-7000-8000-000000000002",
      visible_groups: [],
      launch_url: "https://wiki.example.com/",
      initiate_login_uri: "",
      category: "Docs",
      show_in_launcher: true,
      disabled: true,
    };
    const v = appValuesOf(a);
    expect(v).toMatchObject({ access_token_minutes: "1.5", refresh_token_hours: "1", enabled: false, refresh_tokens: true, labels: "team=ops" });
    // The icon is not one of its fields: it has a request of its own.
    const { id, etag, create_time, update_time, client_id, icon_url, icon_sha256, ...fields } = a;
    expect(body(v)).toEqual(fields);
  });
});

describe("toSeconds", () => {
  it("rounds to whole seconds and refuses what isn't positive", () => {
    expect(toSeconds("2.5", 60)).toBe(150);
    expect(toSeconds(" 720 ", 3600)).toBe(720 * 3600);
    expect(toSeconds("", 60)).toBeUndefined();
    expect(toSeconds("-1", 60)).toBeUndefined();
    expect(toSeconds("0.001", 60)).toBeUndefined();
  });
});
