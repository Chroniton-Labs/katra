// Access policies as the Admin pages edit them (DESIGN.md section 5): a
// form's values, its ordered rules (moved up and down), and the request the
// form stands for. The API checks every rule; this only shapes what was
// typed into what the contract takes.

import { m } from "../../messages";
import type { components } from "../api.gen";
import { lines, toSeconds } from "./applications";
import { formatLabels, parseLabels } from "./resource";

export type AccessPolicy = components["schemas"]["AccessPolicy"];
export type AccessPolicyFields = components["schemas"]["AccessPolicyFields"];
export type Rule = components["schemas"]["Rule"];
export type Assurance = components["schemas"]["Assurance"];
export type RuleEffect = components["schemas"]["RuleEffect"];

/** A rule as the form holds it. key tells rules apart while they move; it is not sent. */
export interface RuleValues {
  key: string;
  effect: RuleEffect;
  everyone: boolean;
  groups: string[];
  service_accounts: string[];
  /** "" for any sign-in. */
  assurance: Assurance | "";
  /** "" for none. */
  max_age_minutes: string;
}

export interface PolicyValues {
  name: string;
  description: string;
  labels: string;
  require_post_quantum: boolean;
  /** One AAGUID a line. */
  hardware_aaguids: string;
  rules: RuleValues[];
}

/** A new rule: allow, nobody named yet. */
export function newRule(key: string): RuleValues {
  return { key, effect: "allow", everyone: false, groups: [], service_accounts: [], assurance: "", max_age_minutes: "" };
}

export function ruleValuesOf(r: Rule, key: string): RuleValues {
  return {
    key,
    effect: r.effect,
    everyone: r.everyone ?? false,
    groups: r.groups ?? [],
    service_accounts: r.service_accounts ?? [],
    assurance: r.assurance ?? "",
    max_age_minutes: r.max_age === undefined ? "" : String(r.max_age / 60),
  };
}

/** The values of a policy as read; its rules keyed by position. */
export function policyValuesOf(p: AccessPolicy): PolicyValues {
  return {
    name: p.name,
    description: p.description ?? "",
    labels: formatLabels(p.labels),
    require_post_quantum: p.require_post_quantum ?? false,
    hardware_aaguids: (p.hardware_aaguids ?? []).join("\n"),
    rules: (p.rules ?? []).map((r, i) => ruleValuesOf(r, `r${i}`)),
  };
}

export function newPolicyValues(): PolicyValues {
  return { name: "", description: "", labels: "", require_post_quantum: false, hardware_aaguids: "", rules: [] };
}

/** rules with the one at index moved by delta places (-1: up), or unchanged when it can't move that far. */
export function moveRule<T>(rules: readonly T[], index: number, delta: number): T[] {
  const to = index + delta;
  const out = [...rules];
  if (index < 0 || index >= rules.length || to < 0 || to >= rules.length) return out;
  const [moved] = out.splice(index, 1);
  out.splice(to, 0, moved as T);
  return out;
}

/** The form field (and API field) a rule's errors land on. */
export function ruleField(index: number): string {
  return `rules[${index}]`;
}

/**
 * The rule r stands for: everyone, or the groups and service accounts it
 * names; requirements only on an allow rule (a deny rule has none).
 */
export function ruleBody(r: RuleValues): Rule | { error: string } {
  const rule: Rule = { effect: r.effect };
  if (r.everyone) rule.everyone = true;
  else {
    if (r.groups.length > 0) rule.groups = r.groups;
    if (r.service_accounts.length > 0) rule.service_accounts = r.service_accounts;
  }
  if (r.effect === "allow") {
    if (r.assurance) rule.assurance = r.assurance;
    if (r.max_age_minutes.trim()) {
      const s = toSeconds(r.max_age_minutes, 60);
      if (s === undefined) return { error: m.admin.policies.maxAgeInvalid };
      rule.max_age = s;
    }
  }
  return rule;
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The policy v stands for, every writable field set, or messages for the fields that can't be read. */
export function policyBody(v: PolicyValues): { body: AccessPolicyFields } | { errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const labels = parseLabels(v.labels);
  if ("error" in labels) errors.labels = labels.error;
  const aaguids = lines(v.hardware_aaguids);
  const notUUID = aaguids.find((a) => !uuidPattern.test(a));
  if (notUUID !== undefined) errors.hardware_aaguids = m.admin.policies.aaguidInvalid(notUUID);
  const rules: Rule[] = [];
  v.rules.forEach((r, i) => {
    const b = ruleBody(r);
    if ("error" in b) errors[ruleField(i)] = b.error;
    else rules.push(b);
  });
  if ("error" in labels || Object.keys(errors).length > 0) return { errors };
  return {
    body: {
      name: v.name.trim(),
      description: v.description.trim(),
      labels: labels.labels,
      require_post_quantum: v.require_post_quantum,
      hardware_aaguids: aaguids.map((a) => a.toLowerCase()),
      rules,
    },
  };
}

/**
 * The rules that can decide for a person, in order: one naming only service
 * accounts never does, nor does any after a rule that matches everyone.
 */
export function rulesForPeople(p: AccessPolicy): Rule[] {
  const rules = (p.rules ?? []).filter((r) => r.everyone || (r.groups ?? []).length > 0);
  const everyone = rules.findIndex((r) => r.everyone);
  return everyone < 0 ? rules : rules.slice(0, everyone + 1);
}

/** Whether p has a rule that lets people in, whatever it requires of their sign-in. */
export function admitsPeople(p: AccessPolicy): boolean {
  return rulesForPeople(p).some((r) => r.effect === "allow");
}

/** The form fields of a policy that show their own errors, for an API field. */
export function policyField(apiField: string): string | undefined {
  if (/^rules\[\d+\]$/.test(apiField)) return apiField;
  return ["name", "description", "labels", "hardware_aaguids"].includes(apiField) ? apiField : undefined;
}
