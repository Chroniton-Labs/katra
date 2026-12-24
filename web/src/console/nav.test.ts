import { describe, expect, it } from "vitest";
import { navFor } from "./nav";

const paths = (...roles: Parameters<typeof navFor>[0]) => navFor(roles).flatMap((g) => g.items.map((i) => i.to));

describe("navFor", () => {
  it("shows a member only their own pages", () => {
    expect(paths()).toEqual(["/", "/account"]);
  });

  it("shows the audit log only to roles that read it", () => {
    expect(paths("app-manager")).toContain("/admin/people");
    expect(paths("app-manager")).not.toContain("/admin/audit");
    for (const role of ["auditor", "admin", "owner"] as const) expect(paths(role)).toContain("/admin/audit");
  });
});
