import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { type AccessPolicy, admitsPeople, moveRule, newRule, policyBody, policyField, policyValuesOf, type Rule, rulesForPeople, type RuleValues, ruleBody } from "./policies";

const group = "0190d2c4-0000-7000-8000-00000000000a";
const robot = "0190d2c4-0000-7000-8000-00000000000b";

describe("who a policy admits", () => {
  const policy = (...rules: Rule[]) => ({ rules }) as AccessPolicy;
  const machines: Rule = { effect: "allow", service_accounts: [robot] };
  const staff: Rule = { effect: "allow", groups: [group] };
  const nobody: Rule = { effect: "deny", everyone: true };

  it("leaves out rules for service accounts only, and those after one for everyone", () => {
    expect(rulesForPeople(policy(machines, staff, nobody, staff))).toEqual([staff, nobody]);
  });

  it("admits no one without an allow rule that can reach people", () => {
    expect(admitsPeople(policy())).toBe(false);
    expect(admitsPeople(policy(machines))).toBe(false);
    expect(admitsPeople(policy(nobody, staff))).toBe(false);
    expect(admitsPeople(policy(staff, nobody))).toBe(true);
  });
});

describe("moveRule", () => {
  const rules = ["a", "b", "c"];

  it("moves a rule up or down one place", () => {
    expect(moveRule(rules, 1, -1)).toEqual(["b", "a", "c"]);
    expect(moveRule(rules, 1, 1)).toEqual(["a", "c", "b"]);
    expect(moveRule(rules, 0, 2)).toEqual(["b", "c", "a"]);
  });

  it("leaves the rules as they are when a rule can't move that far", () => {
    expect(moveRule(rules, 0, -1)).toEqual(rules);
    expect(moveRule(rules, 2, 1)).toEqual(rules);
    expect(moveRule(rules, 5, -1)).toEqual(rules);
  });

  it("never changes the list it was given", () => {
    moveRule(rules, 0, 1);
    expect(rules).toEqual(["a", "b", "c"]);
  });
});

describe("ruleBody", () => {
  const rule = (r: Partial<RuleValues>): RuleValues => ({ ...newRule("k"), ...r });

  it("names everyone, or the groups and service accounts", () => {
    expect(ruleBody(rule({ everyone: true, groups: [group] }))).toEqual({ effect: "allow", everyone: true });
    expect(ruleBody(rule({ groups: [group], service_accounts: [robot] }))).toEqual({ effect: "allow", groups: [group], service_accounts: [robot] });
  });

  it("sends requirements with an allow rule only", () => {
    expect(ruleBody(rule({ everyone: true, assurance: "passkey", max_age_minutes: "90" }))).toEqual({
      effect: "allow",
      everyone: true,
      assurance: "passkey",
      max_age: 5400,
    });
    expect(ruleBody(rule({ effect: "deny", groups: [group], assurance: "passkey", max_age_minutes: "90" }))).toEqual({ effect: "deny", groups: [group] });
  });

  it("refuses a max age that isn't a positive number", () => {
    expect(ruleBody(rule({ everyone: true, max_age_minutes: "an hour" }))).toEqual({ error: m.admin.policies.maxAgeInvalid });
  });
});

describe("policyBody", () => {
  it("puts a rule's error on that rule", () => {
    const v = { ...policyValuesOf(policy()), rules: [newRule("a"), { ...newRule("b"), everyone: true, max_age_minutes: "x" }] };
    expect(policyBody(v)).toEqual({ errors: { "rules[1]": m.admin.policies.maxAgeInvalid } });
  });

  it("refuses an AAGUID that isn't one", () => {
    const v = { ...policyValuesOf(policy()), hardware_aaguids: "0bb43545-fd2c-4185-87dd-feb0b2916ace\nyubikey" };
    expect(policyBody(v)).toEqual({ errors: { hardware_aaguids: m.admin.policies.aaguidInvalid("yubikey") } });
  });

  it("reads a policy back into the request it came from, rules in order", () => {
    const p = policy();
    const b = policyBody(policyValuesOf(p));
    const { id, etag, create_time, update_time, ...fields } = p;
    expect(b).toEqual({ body: fields });
  });

  it("sends the rules in their new order once moved", () => {
    const v = policyValuesOf(policy());
    const b = policyBody({ ...v, rules: moveRule(v.rules, 1, -1) });
    expect("body" in b && b.body.rules?.map((r) => r.effect)).toEqual(["allow", "deny"]);
  });
});

describe("policyField", () => {
  it("shows a rule's refusal on the rule, and other fields on theirs", () => {
    expect(policyField("rules[3]")).toBe("rules[3]");
    expect(policyField("name")).toBe("name");
    expect(policyField("rules")).toBeUndefined();
  });
});

function policy(): AccessPolicy {
  return {
    id: "0190d2c4-0000-7000-8000-000000000001",
    etag: '"3"',
    create_time: "2026-01-01T00:00:00Z",
    update_time: "2026-01-01T00:00:00Z",
    name: "staff",
    description: "Staff only",
    labels: {},
    hardware_aaguids: [],
    require_post_quantum: true,
    rules: [
      { effect: "deny", service_accounts: [robot] },
      { effect: "allow", groups: [group], assurance: "mfa", max_age: 3600 },
    ],
  };
}
