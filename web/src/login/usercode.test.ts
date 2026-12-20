import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./api";
import { devicePath, deviceSignInPath, userCodeFrom } from "./usercode";

describe("userCodeFrom", () => {
  it("reads codes however they were typed", () => {
    for (const typed of ["WDJB-MJHT", "wdjbmjht", " wdjb - MJHT ", "WD JB MJ HT"]) {
      expect(userCodeFrom(typed)).toBe("WDJB-MJHT");
    }
  });

  it("refuses what cannot be a code", () => {
    for (const typed of ["", "WDJB-MJH", "WDJB-MJHTB", "WDJB-MJH1", "AEIO-UAEI", "ＷＤＪＢ-ＭＪＨＴ", undefined, ["WDJBMJHT"]]) {
      expect(userCodeFrom(typed)).toBeNull();
    }
  });
});

describe("deviceSignInPath", () => {
  it("returns to the device page with the code, through safeReturnTo", () => {
    const u = new URL(deviceSignInPath("WDJB-MJHT"), "https://katra.invalid");
    expect(u.pathname).toBe("/login/");
    expect(u.searchParams.has("prompt")).toBe(false);
    const back = u.searchParams.get("return_to");
    expect(back).toBe(devicePath("WDJB-MJHT"));
    expect(safeReturnTo(back)).toBe(back);
    expect(new URL(back!, "https://katra.invalid").searchParams.get("code")).toBe("WDJB-MJHT");
  });

  it("asks for a new sign-in at the level a step-up needs", () => {
    const u = new URL(deviceSignInPath(null, { acr: "passkey" }), "https://katra.invalid");
    expect(u.searchParams.get("prompt")).toBe("login");
    expect(u.searchParams.get("acr")).toBe("passkey");
    expect(u.searchParams.get("return_to")).toBe("/login/device");
    expect(new URL(deviceSignInPath(null, {}), "https://katra.invalid").searchParams.has("acr")).toBe(false);
  });
});
