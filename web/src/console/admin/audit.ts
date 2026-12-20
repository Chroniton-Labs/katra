// The audit log as the Admin pages read it (DESIGN.md sections 9 and 15):
// a filter form's values as the API's query, and an event's parts as a
// person reads them. The API's filters are exact; this only shapes what
// was typed.

import { m } from "../../messages";
import type { components, operations } from "../api.gen";
import type { Subject } from "./resource";

export type AuditEvent = components["schemas"]["AuditEvent"];
export type ActorType = components["schemas"]["ActorType"];
export type AuditResult = components["schemas"]["AuditResult"];
export type AuditQuery = NonNullable<operations["listAuditEvents"]["parameters"]["query"]>;

export const actorTypes: readonly ActorType[] = ["user", "service_account", "system", "anonymous"];
export const auditResults: readonly AuditResult[] = ["success", "failure", "denied"];

/**
 * The kinds of target the log records that the console has a page for, or
 * names: the filter offers them, and an event links to its target's page.
 */
export const targetTypes = ["user", "group", "service_account", "application", "access_policy", "link", "icon", "grant", "session", "settings", "api"] as const;
export type TargetType = (typeof targetTypes)[number];

/** A filter form's values, as typed. "" is no filter. */
export interface AuditFilter {
  actor_type: ActorType | "";
  /** A person or service account, for those actor types. */
  actor_id: string;
  action: string;
  target_type: string;
  target_id: string;
  result: AuditResult | "";
  /** A datetime-local value: the person's own time, to the minute. */
  since: string;
  until: string;
}

export const emptyFilter: AuditFilter = {
  actor_type: "",
  actor_id: "",
  action: "",
  target_type: "",
  target_id: "",
  result: "",
  since: "",
  until: "",
};

/** Whether an actor of this type is someone the API names by ID. */
export function namesActor(type: ActorType | ""): type is "user" | "service_account" {
  return type === "user" || type === "service_account";
}

/** A datetime-local value as an instant, or undefined when it is not one. */
function instant(local: string): string | undefined {
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/**
 * The query a filter stands for, or messages for the fields that can't be
 * read. A time is the person's own, sent as an instant; until must come
 * after since (the range is [since, until)).
 */
export function auditQuery(f: AuditFilter): { query: AuditQuery } | { errors: Record<string, string> } {
  const t = m.admin.audit;
  const errors: Record<string, string> = {};
  const query: AuditQuery = {};
  if (f.actor_type) {
    query.actor_type = f.actor_type;
    if (namesActor(f.actor_type) && f.actor_id) query.actor_id = f.actor_id;
  }
  if (f.action.trim()) query.action = f.action.trim();
  if (f.target_type.trim()) query.target_type = f.target_type.trim();
  if (f.target_id.trim()) query.target_id = f.target_id.trim();
  if (f.result) query.result = f.result;
  for (const key of ["since", "until"] as const) {
    if (!f[key]) continue;
    const at = instant(f[key]);
    if (at === undefined) errors[key] = t.badTime;
    else query[key] = at;
  }
  if (query.since && query.until && query.until <= query.since) errors.until = t.untilBeforeSince;
  return Object.keys(errors).length > 0 ? { errors } : { query };
}

/** When an event happened, to the second, in the person's locale. */
export function eventTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

/** The badge tone for an outcome. */
export function resultTone(r: AuditResult): "good" | "warn" | "bad" {
  return r === "success" ? "good" : r === "failure" ? "warn" : "bad";
}

/** The person or service account who acted, when the event names one. */
export function actorSubject(a: AuditEvent["actor"]): Subject | undefined {
  return namesActor(a.type) && a.id ? { type: a.type, id: a.id } : undefined;
}

/** A change recorded as { from, to }. */
function isChange(v: unknown): v is { from: unknown; to: unknown } {
  return typeof v === "object" && v !== null && !Array.isArray(v) && Object.keys(v).length === 2 && "from" in v && "to" in v;
}

/**
 * One recorded detail as text: a change as "old → new", a list joined by
 * commas, anything else structured as JSON. Never longer than it was
 * recorded.
 */
export function detailText(v: unknown): string {
  if (isChange(v)) return m.admin.audit.change(detailText(v.from), detailText(v.to));
  if (v === null || v === undefined) return m.admin.audit.empty;
  if (Array.isArray(v)) return v.length === 0 ? m.admin.audit.empty : v.map(detailText).join(", ");
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** An event's details as label and text pairs, sorted by label. */
export function detailEntries(details: AuditEvent["details"]): [string, string][] {
  return Object.entries(details ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => [k, detailText(v)]);
}

/** What the event's target is called: the name it recorded, else its ID. */
export function targetLabel(e: AuditEvent): string {
  const name = (e.details as Record<string, unknown> | undefined)?.name;
  return typeof name === "string" && name ? name : e.target.id;
}
