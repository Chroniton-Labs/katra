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
export const targetTypes = ["user", "group", "service_account", "application", "access_policy", "link", "grant", "session", "settings", "api"] as const;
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

/** v with what each ID in it is called now put before the ID. */
function named(v: unknown, names: AuditEvent["names"]): unknown {
  if (typeof v === "string") return names[v] ? `${names[v]} (${v})` : v;
  if (Array.isArray(v)) return v.map((x) => named(x, names));
  return v;
}

/** An event's details as label and text pairs, sorted by label, with names beside IDs. */
export function detailEntries(details: AuditEvent["details"], names: AuditEvent["names"] = {}): [string, string][] {
  return Object.entries(details ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => [k, detailText(named(v, names))]);
}

/** What the event's target is called: its name now, the name it recorded, else its ID. */
export function targetLabel(e: AuditEvent): string {
  const known = e.names[e.target.id];
  if (known) return known;
  const name = (e.details as Record<string, unknown> | undefined)?.name;
  return typeof name === "string" && name ? name : e.target.id;
}

export type AuditCategory = NonNullable<AuditQuery["category"]>;
export const auditCategories: readonly (AuditCategory | "all")[] = ["all", "sign-ins", "refusals", "changes", "post-quantum-gaps"];

/** The event as a sentence, by name; the exact record stays beside it. */
export function sentence(e: AuditEvent): string {
  const t = m.admin.audit;
  const recorded = e.details as Record<string, unknown> | undefined;
  const text = (key: string) => (typeof recorded?.[key] === "string" ? (recorded[key] as string) : "");
  const isResource = (targetTypes as readonly string[]).includes(e.target.type);
  const said = {
    who: e.actor.type === "system" ? t.katra : e.actor.id ? (e.names[e.actor.id] ?? t.someone) : t.someone,
    what: e.names[e.target.id] ?? (text("name") || text("username") || (e.target.type === "grant" ? "" : isResource ? t.gone : e.target.id)),
    self: !!e.actor.id && e.actor.id === e.target.id,
    other: (key: string) => e.names[text(key)] ?? "",
    said: text,
  };
  const ok = e.result === "success";
  return (ok ? t.did : t.didNot)[e.action]?.(said) ?? t.otherwise(said, e.action, ok);
}

/** Events in the order given, split where the day changes in the person's own time. */
export function byDay<T extends { id: string; time: string }>(events: readonly T[]): { day: string; events: T[] }[] {
  const days: { day: string; events: T[] }[] = [];
  for (const e of events) {
    const day = new Date(e.time).toLocaleDateString(undefined, { dateStyle: "full" });
    const last = days.at(-1);
    if (last?.day === day) last.events.push(e);
    else days.push({ day, events: [e] });
  }
  return days;
}

/** When within its day an event happened. */
export function timeOfDay(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, { timeStyle: "short" });
}
