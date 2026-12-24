import { m } from "../../messages";
import type { components } from "../api.gen";
import { durationText } from "./settings";

export type AppAccess = components["schemas"]["ApplicationAccess"];

export const names = (refs: readonly { name: string }[]) => refs.map((r) => r.name);

const t = m.admin.access;

/** Why an app opens or doesn't, and what it asks of the sign-in. */
export function why(a: AppAccess): string {
  const reason = t.why[a.outcome](a.rule ?? 0, names(a.groups));
  if (a.outcome !== "allowed") return reason;
  const needs = [a.assurance && t.assurance[a.assurance], a.max_age !== undefined && t.within(durationText(a.max_age))].filter((n) => !!n) as string[];
  return needs.length > 0 ? reason + t.needs(needs) : reason;
}
