// The pure parts of the Admin section's resource pattern (DESIGN.md section
// 9): what an API problem means for a form, If-Match from a resource's
// etag, JSON Merge Patch (RFC 7386) between what was read and what was
// edited, labels as text, and which writes the caller's roles allow.

import { m } from "../../messages";
import type { components } from "../api.gen";

export type Problem = components["schemas"]["Problem"];
export type Role = components["schemas"]["Role"];
export type Subject = components["schemas"]["Subject"];
export type SubjectType = components["schemas"]["SubjectType"];

const problemPrefix = "urn:katra:problem:";

/** The stable name of a problem's type ("name-taken"), or "" when it is not one of Katra's. */
export function problemKind(p: Problem | undefined): string {
  return p?.type.startsWith(problemPrefix) ? p.type.slice(problemPrefix.length) : "";
}

/** What to tell the person about a problem that no form field explains. */
export function problemMessage(p: Problem | undefined): string {
  const t = m.admin.problems;
  switch (problemKind(p)) {
    case "forbidden":
      return t.forbidden;
    case "not-found":
      return t.notFound;
    case "version-mismatch":
      return t.changed;
    case "precondition-required":
      return t.preconditionRequired;
    case "name-taken":
      return t.nameTaken;
    case "email-taken":
      return t.emailTaken;
    case "in-use":
      return t.inUse;
    case "reserved":
      return t.reserved;
    case "step-up-required":
      return t.stepUp;
    case "unauthorized":
      return t.signedOut;
    case "too-large":
      return t.tooLarge;
    case "unsupported-media-type":
      return t.unsupportedMediaType;
    case "invalid":
      return (p?.errors ?? []).map((e) => t.invalidField(e.field, e.reason)).join(" ") || t.invalid;
    default:
      return t.failed;
  }
}

/** A refusal shown on a form: messages by form field, and one for the form as a whole. */
export interface FormErrors {
  fields: Record<string, string>;
  form: string;
}

/**
 * Maps a problem onto a form. fieldOf names the form field for an API field
 * (a 422's errors, and "name" or "email" for name-taken and email-taken), or
 * undefined when the form has no such field; what no field explains goes to
 * the form as a whole. A 422's reasons are shown as the API wrote them.
 */
export function formErrors(p: Problem | undefined, fieldOf: (apiField: string) => string | undefined): FormErrors {
  const out: FormErrors = { fields: {}, form: "" };
  const kind = problemKind(p);
  const onField = (apiField: string, message: string) => {
    const f = fieldOf(apiField);
    if (f === undefined) out.form = [out.form, message].filter(Boolean).join(" ");
    else out.fields[f] = out.fields[f] ? `${out.fields[f]} ${message}` : message;
  };
  if (kind === "invalid" && p?.errors?.length) {
    for (const e of p.errors) onField(e.field, fieldOf(e.field) === undefined ? m.admin.problems.invalidField(e.field, e.reason) : e.reason);
  } else if (kind === "name-taken") {
    onField("name", m.admin.problems.nameTaken);
  } else if (kind === "email-taken") {
    onField("email", m.admin.problems.emailTaken);
  } else {
    out.form = problemMessage(p);
  }
  return out;
}

/** Whether a problem says the resource changed since it was read. */
export function isStale(p: Problem | undefined): boolean {
  return problemKind(p) === "version-mismatch";
}

/**
 * The If-Match header for a write to a resource read with etag. It never
 * falls back to "*": a write the console sends is always for the version
 * the person saw.
 */
export function ifMatch(etag: string | undefined): { "If-Match": string } {
  if (!etag || !/^"[^"]*"$/.test(etag)) throw new Error("a strong etag is needed for If-Match");
  return { "If-Match": etag };
}

/** A PATCH's body is a JSON Merge Patch. */
export const mergePatchJSON = { "Content-Type": "application/merge-patch+json" } as const;

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json | undefined };

function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * The JSON Merge Patch (RFC 7386) that turns before into after: changed
 * members with their new value, removed ones as null, objects patched
 * member by member, and arrays replaced whole. Members set to undefined
 * count as absent. Empty when nothing changed.
 */
export function mergePatch(before: JsonObject, after: JsonObject): Record<string, Json> {
  const out: Record<string, Json> = {};
  for (const [k, b] of Object.entries(before)) {
    if (b !== undefined && after[k] === undefined) out[k] = null;
  }
  for (const [k, a] of Object.entries(after)) {
    if (a === undefined) continue;
    const b = before[k];
    if (isObject(a) && isObject(b)) {
      const inner = mergePatch(b, a);
      if (Object.keys(inner).length > 0) out[k] = inner;
    } else if (JSON.stringify(a) !== JSON.stringify(b)) {
      out[k] = a;
    }
  }
  return out;
}

/** Labels as a person edits them: one key=value a line, sorted by key. */
export function formatLabels(labels: Record<string, string> | undefined): string {
  return Object.entries(labels ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/**
 * Labels from what a person typed: one key=value a line (blank lines
 * ignored, spaces around keys and values trimmed). The API checks the keys'
 * and values' rules; this only checks the shape.
 */
export function parseLabels(text: string): { labels: Record<string, string> } | { error: string } {
  const labels: Record<string, string> = {};
  for (const [i, raw] of text.split("\n").entries()) {
    const line = raw.trim();
    if (!line) continue;
    const eq = line.indexOf("=");
    const key = eq < 0 ? "" : line.slice(0, eq).trim();
    if (!key) return { error: m.admin.labels.badLine(i + 1) };
    if (key in labels) return { error: m.admin.labels.duplicate(key) };
    labels[key] = line.slice(eq + 1).trim();
  }
  return { labels };
}

/**
 * The writes a caller's roles allow, as the API's authorization table has
 * them. Any role reads everything (the audit log takes auditor, admin or
 * owner). The API still decides, from the target as it is now.
 */
export interface Writes {
  /** People, their credentials, sessions, grants and invitations; groups and their members. */
  people: boolean;
  /** The same for people who hold a role (directly or through a group) and groups that hold one. */
  administrators: boolean;
  /** People who hold owner, and invitations for them. */
  owners: boolean;
  /** Marking a person's email address verified (owner for an owner). */
  verifyEmail: boolean;
  /** Role bindings other than owner. */
  roleBindings: boolean;
  /** Owner bindings. */
  ownerBindings: boolean;
  /** Service accounts and their keys. */
  serviceAccounts: boolean;
  /** Applications, their keys and icons, access policies, links and their icons. */
  applications: boolean;
  /** Reading the audit log. */
  auditLog: boolean;
  /** The installation's settings. */
  settings: boolean;
}

export function writes(roles: readonly Role[]): Writes {
  const has = (...any: Role[]) => any.some((r) => roles.includes(r));
  return {
    people: has("owner", "admin", "user-manager"),
    administrators: has("owner", "admin"),
    owners: has("owner"),
    verifyEmail: has("owner", "admin"),
    roleBindings: has("owner", "admin"),
    ownerBindings: has("owner"),
    serviceAccounts: has("owner", "admin"),
    applications: has("owner", "admin", "app-manager"),
    auditLog: has("owner", "admin", "auditor"),
    settings: has("owner", "admin"),
  };
}

/**
 * The name of the console application and its access policy: both are
 * built into Katra (the API answers reserved to any change), and no other
 * resource can take the name.
 */
export const builtInName = "katra-console";

/** Whether r is the console application or its access policy. */
export function isBuiltIn(r: { name?: string }): boolean {
  return r.name === builtInName;
}

/** Whether w may change a person who holds targetRoles (as far as the console knows them). */
export function canChangePerson(w: Writes, targetRoles: readonly Role[]): boolean {
  if (targetRoles.includes("owner")) return w.owners;
  if (targetRoles.length > 0) return w.administrators;
  return w.people;
}

/** Whether w may mark the email address of a person who holds targetRoles verified. */
export function canVerifyEmail(w: Writes, targetRoles: readonly Role[]): boolean {
  return targetRoles.includes("owner") ? w.owners : w.verifyEmail && canChangePerson(w, targetRoles);
}

/** Whether w may change a group, or who is in it; holdsRole when it holds a role. */
export function canChangeGroup(w: Writes, holdsRole: boolean): boolean {
  return holdsRole ? w.administrators : w.people;
}

/** Whether w may grant or revoke role. */
export function canManageRole(w: Writes, role: Role): boolean {
  return role === "owner" ? w.ownerBindings : w.roleBindings;
}

/** The roles a subject can be granted: owner only to a person. */
export function grantableRoles(type: SubjectType): Role[] {
  const all: Role[] = ["owner", "admin", "user-manager", "app-manager", "auditor"];
  return type === "user" ? all : all.filter((r) => r !== "owner");
}

/** A moment as a date and time in the person's locale. */
export function dateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** "user:<id>": a subject as one string, for keys and caches. */
export function subjectKey(s: Subject): string {
  return `${s.type}:${s.id}`;
}

/**
 * A form's values after the record behind them changed from was to is: each
 * field that was not touched follows the record. conflict when a touched one
 * changed in the record too, to something else.
 */
export function rebase<V>(values: V, was: V, is: V): { values: V; conflict: boolean } {
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  const next = { ...values };
  let conflict = false;
  for (const k of Object.keys(is as object) as (keyof V)[]) {
    if (same(values[k], was[k])) next[k] = is[k];
    else if (!same(was[k], is[k]) && !same(values[k], is[k])) conflict = true;
  }
  return { values: next, conflict };
}
