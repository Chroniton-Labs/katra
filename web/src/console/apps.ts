// Pure helpers for the Apps page: searching the launcher, sorting it,
// grouping it by category, and the person's pins.

import type { components } from "./api.gen";

export type LauncherEntry = components["schemas"]["LauncherEntry"];

/** One category's tiles; category "" holds the uncategorized. */
export interface Section {
  category: string;
  entries: LauncherEntry[];
}

/**
 * The entries whose name, description or category contains every word of
 * query, ignoring case and accents. An empty query keeps them all.
 */
export function filterApps(entries: LauncherEntry[], query: string): LauncherEntry[] {
  const words = fold(query).split(/\s+/).filter(Boolean);
  if (words.length === 0) return entries;
  return entries.filter((e) => {
    const text = fold(`${e.display_name} ${e.description} ${e.category}`);
    return words.every((w) => text.includes(w));
  });
}

/**
 * Groups entries by category, keeping the order the API gives (by category,
 * then name). The uncategorized come last.
 */
export function groupByCategory(entries: LauncherEntry[]): Section[] {
  const sections = new Map<string, LauncherEntry[]>();
  for (const e of entries) {
    const list = sections.get(e.category);
    if (list) list.push(e);
    else sections.set(e.category, [e]);
  }
  const out = [...sections].map(([category, list]) => ({ category, entries: list }));
  return [...out.filter((s) => s.category !== ""), ...out.filter((s) => s.category === "")];
}

export const launcherSorts = ["category", "name", "recent"] as const;
export type LauncherSort = (typeof launcherSorts)[number];

/** entries by name, or the most recently used first (those never used last, by name). */
export function sortApps(entries: LauncherEntry[], sort: "name" | "recent"): LauncherEntry[] {
  const byName = (a: LauncherEntry, b: LauncherEntry) => a.display_name.localeCompare(b.display_name, undefined, { sensitivity: "base" });
  const used = (e: LauncherEntry) => (e.last_use_time ? Date.parse(e.last_use_time) : 0);
  return [...entries].sort(sort === "name" ? byName : (a, b) => used(b) - used(a) || byName(a, b));
}

/** The categories entries are in, in the API's order. */
export function categoriesOf(entries: LauncherEntry[]): string[] {
  return [...new Set(entries.map((e) => e.category).filter(Boolean))];
}

/** entries split into the pinned, in the order of pins, and the rest. */
export function splitPinned(entries: LauncherEntry[], pins: readonly string[]): { pinned: LauncherEntry[]; rest: LauncherEntry[] } {
  const byID = new Map(entries.map((e) => [e.id, e]));
  return {
    pinned: pins.flatMap((id) => byID.get(id) ?? []),
    rest: entries.filter((e) => !pins.includes(e.id)),
  };
}

/** pins with moved taken out and put before or after target, in the order they had. */
export function placePins(pins: readonly string[], moved: ReadonlySet<string>, target: string, position: "before" | "after"): string[] {
  const kept = pins.filter((id) => !moved.has(id));
  const at = kept.indexOf(target);
  if (at < 0) return [...pins];
  const to = position === "before" ? at : at + 1;
  return [...kept.slice(0, to), ...pins.filter((id) => moved.has(id)), ...kept.slice(to)];
}

/** Up to two letters standing for a name, for a tile with no icon. */
export function initials(name: string): string {
  const [first = "", second] = name.trim().split(/[\s\-_.]+/u).filter(Boolean);
  const letters = second === undefined ? [...first].slice(0, 2) : [[...first][0], [...second][0]];
  return letters.join("").toLocaleUpperCase();
}

/** s lower-cased without accents, for matching what a person typed. */
export function fold(s: string): string {
  return s.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();
}
