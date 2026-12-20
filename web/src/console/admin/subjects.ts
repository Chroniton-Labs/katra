// People, groups and service accounts as the Admin pages name them: role
// bindings, group members and invitations hold only IDs, so their names are
// looked up (once per page load, until a change is saved), and the pickers
// search them by name.

import { m } from "../../messages";
import type { components } from "../api.gen";
import { api } from "../client";
import { all, must } from "./hooks";
import { type Subject, type SubjectType, subjectKey } from "./resource";

export type RoleBinding = components["schemas"]["RoleBinding"];

/** Every role binding: there are few. */
export function allRoleBindings(): Promise<RoleBinding[]> {
  return all(async (page_token) => must(await api.GET("/role-bindings", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } })));
}

/** The roles bound to s directly (not through a group). */
export async function directRoles(s: Subject): Promise<RoleBinding["role"][]> {
  return (await allRoleBindings()).filter((b) => b.subject.type === s.type && b.subject.id === s.id).map((b) => b.role);
}

/** A subject as a list shows it: what to call it, a second line, and its username or name. */
export interface SubjectInfo extends Subject {
  name: string;
  detail: string;
  handle: string;
}

const cache = new Map<string, Promise<SubjectInfo>>();

/** Forget the names looked up so far: something was renamed or deleted. */
export function forgetSubjects() {
  cache.clear();
}

function person(u: { id: string; username: string; display_name?: string; email?: string }): SubjectInfo {
  return {
    type: "user",
    id: u.id,
    name: u.display_name || u.username,
    detail: u.display_name ? u.username : (u.email ?? ""),
    handle: u.username,
  };
}

function named(type: SubjectType, r: { id: string; name: string; description?: string }): SubjectInfo {
  return { type, id: r.id, name: r.name, detail: r.description ?? "", handle: r.name };
}

async function lookUp(s: Subject): Promise<SubjectInfo> {
  const gone = { ...s, name: m.admin.subjects.gone, detail: "", handle: "" };
  if (s.type === "user") {
    const res = await api.GET("/users/{user_id}", { params: { path: { user_id: s.id } } });
    return res.response.status === 404 ? gone : person(must(res));
  }
  const res =
    s.type === "group"
      ? await api.GET("/groups/{group_id}", { params: { path: { group_id: s.id } } })
      : await api.GET("/service-accounts/{service_account_id}", { params: { path: { service_account_id: s.id } } });
  return res.response.status === 404 ? gone : named(s.type, must(res));
}

/** The name of a subject, looked up once. */
export function describeSubject(s: Subject): Promise<SubjectInfo> {
  const key = subjectKey(s);
  let p = cache.get(key);
  if (!p) {
    p = lookUp(s);
    cache.set(key, p);
    p.catch(() => cache.delete(key));
  }
  return p;
}

/** Up to this many of each kind are read for a picker to search through. */
const pickerPage = 200;

/** One kind's candidates for a picker: its first page, and whether more exist. */
async function firstPage(type: SubjectType, name?: string): Promise<{ items: SubjectInfo[]; more: boolean }> {
  const query = { page_size: pickerPage, ...(name !== undefined ? { name } : {}) };
  if (type === "user") {
    const page = must(await api.GET("/users", { params: { query } }));
    return { items: page.items.map(person), more: !!page.next_page_token };
  }
  const page =
    type === "group"
      ? must(await api.GET("/groups", { params: { query } }))
      : must(await api.GET("/service-accounts", { params: { query } }));
  return { items: page.items.map((r) => named(type, r)), more: !!page.next_page_token };
}

function fold(s: string): string {
  return s.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();
}

/** The candidates whose name or second line contains query, ignoring case and accents. */
export function matchSubjects(candidates: SubjectInfo[], query: string): SubjectInfo[] {
  const q = fold(query.trim());
  if (!q) return candidates;
  return candidates.filter((c) => fold(`${c.name} ${c.detail} ${c.handle}`).includes(q));
}

type KindPage = { type: SubjectType; items: SubjectInfo[]; more: boolean };

/**
 * A picker's search: the first pages of the kinds it offers, read once,
 * searched as the person types. When a kind has more than its first page
 * holds, a query that matches none of its names exactly is also asked of
 * the API, whose name filter is exact.
 */
export class SubjectSearch {
  #pages: Promise<KindPage[]> | null = null;
  constructor(readonly types: readonly SubjectType[]) {}

  async search(query: string): Promise<SubjectInfo[]> {
    this.#pages ??= Promise.all(this.types.map(async (type) => ({ type, ...(await firstPage(type)) })));
    let pages: KindPage[];
    try {
      pages = await this.#pages;
    } catch (e) {
      this.#pages = null;
      throw e;
    }
    const found = matchSubjects(
      pages.flatMap((p) => p.items),
      query,
    );
    const q = query.trim();
    const partial = pages.filter((p) => p.more && !p.items.some((i) => i.handle.toLowerCase() === q.toLowerCase()));
    if (q && partial.length > 0) {
      const exact = await Promise.all(partial.map((p) => firstPage(p.type, p.type === "user" ? q : q.toLowerCase())));
      for (const e of exact.flatMap((x) => x.items)) {
        if (!found.some((f) => f.type === e.type && f.id === e.id)) found.push(e);
      }
    }
    return found;
  }
}
