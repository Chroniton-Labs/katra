import { describe, expect, it } from "vitest";
import { safeReturnTo } from "./api";

describe("safeReturnTo", () => {
  it("keeps paths on Katra", () => {
    expect(safeReturnTo("/console/account")).toBe("/console/account");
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
    expect(safeReturnTo(v)).toBe("/console/");
  });
});
