import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./api";
import { afterSignOut, logoutErrorText } from "./logout";
import { m } from "../messages";

describe("afterSignOut", () => {
  it("resumes an application's request at the logout endpoint, intact", () => {
    const p = afterSignOut("a+b/c=d&e.f");
    expect(p.startsWith("/oauth2/logout/resume?")).toBe(true);
    expect(safeReturnTo(p)).toBe(p);
    expect(new URL(p, "https://katra.invalid").searchParams.get("request")).toBe("a+b/c=d&e.f");
  });

  it("shows the signed-out page when no application asked", () => {
    expect(afterSignOut("")).toBe("/login/signed-out");
  });
});

describe("logoutErrorText", () => {
  it("explains known reasons and never echoes the slug", () => {
    expect(logoutErrorText("invalid_post_logout_redirect_uri")).toBe(m.logout.reasons.invalid_post_logout_redirect_uri);
    for (const r of ["invalid_grant", "toString", "__proto__", "hasOwnProperty", "", undefined, 3]) {
      expect(logoutErrorText(r)).toBe(m.logout.unknown);
    }
  });
});
