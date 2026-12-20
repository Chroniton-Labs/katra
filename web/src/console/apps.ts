// Pure helpers for the Apps page: searching the launcher and grouping it by
// category.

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
