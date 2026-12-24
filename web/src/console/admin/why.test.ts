import { describe, expect, it } from "vitest";
import type { components } from "../api.gen";
import { why } from "./why";

const access = (over: Partial<components["schemas"]["ApplicationAccess"]>): components["schemas"]["ApplicationAccess"] => ({
  application: { id: "a", name: "Grafana" },
  outcome: "allowed",
  rule: 2,
  groups: [],
  ...over,
});

describe("why", () => {
  it("names the rule, whom it matched by, and what it asks of the sign-in", () => {
    expect(why(access({}))).toBe("Rule 2 allows everyone");
    expect(why(access({ groups: [{ id: "g", name: "Engineering" }], assurance: "passkey", max_age: 3600 }))).toBe("Rule 2 allows Engineering; needs a passkey and a sign-in in the last 1 hour");
  });

  it("asks only for a recent sign-in when that is all the rule wants", () => {
    expect(why(access({ max_age: 3600 }))).toBe("Rule 2 allows everyone; needs a sign-in in the last 1 hour");
  });

  it("says why not, without requirements that don't matter then", () => {
    expect(why(access({ outcome: "denied", groups: [{ id: "g", name: "Guests" }], assurance: "passkey" }))).toBe("Rule 2 denies Guests");
    expect(why(access({ outcome: "no-policy", rule: undefined }))).toContain("nobody");
  });
});
