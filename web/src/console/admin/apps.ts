// The Admin section's Apps list (DESIGN.md section 11): applications and
// links, which stay separate resources in the API, as one list a person
// filters by name and kind and sorts.

import type { components } from "../api.gen";
import { fold } from "../apps";
import { isBuiltIn } from "./resource";

type Application = components["schemas"]["Application"];
type Link = components["schemas"]["Link"];

export type AppKind = "application" | "link";
export type KindFilter = "all" | AppKind;
export const kindFilters: readonly KindFilter[] = ["all", "application", "link"];
export type AppSort = "name-asc" | "name-desc" | "kind";
export const appSorts: readonly AppSort[] = ["name-asc", "name-desc", "kind"];

/** One row of the list: an application or a link. */
export interface AppRow {
  kind: AppKind;
  id: string;
  name: string;
  /** What the row is called: the display name, or the name without one. */
  label: string;
  iconUrl: string | null;
  /** A tile in Apps is not wanted: show_in_launcher is off. */
  hidden: boolean;
  /** An application people cannot sign in to. */
  disabled: boolean;
  /** The console itself. */
  builtIn: boolean;
  /** An application's type; a link's URL. */
  application?: Application["type"];
  url?: string;
}

/** The rows for applications and links, in no particular order. */
export function appRows(applications: readonly Application[], links: readonly Link[]): AppRow[] {
  return [
    ...applications.map(
      (a): AppRow => ({
        kind: "application",
        id: a.id,
        name: a.name,
        label: a.display_name || a.name,
        iconUrl: a.icon_url,
        hidden: !(a.show_in_launcher ?? true),
        disabled: a.disabled ?? false,
        builtIn: isBuiltIn(a),
        application: a.type,
      }),
    ),
    ...links.map(
      (l): AppRow => ({
        kind: "link",
        id: l.id,
        name: l.name,
        label: l.display_name || l.name,
        iconUrl: l.icon_url,
        hidden: !(l.show_in_launcher ?? true),
        disabled: false,
        builtIn: false,
        url: l.url,
      }),
    ),
  ];
}

/**
 * The rows of kind (all for both) whose name or display name contains
 * every word of query, ignoring case and accents. An empty query keeps
 * them all.
 */
export function filterAppRows(rows: readonly AppRow[], query: string, kind: KindFilter): AppRow[] {
  const words = fold(query).split(/\s+/).filter(Boolean);
  return rows.filter((r) => {
    if (kind !== "all" && r.kind !== kind) return false;
    const text = fold(`${r.label} ${r.name}`);
    return words.every((w) => text.includes(w));
  });
}

const collator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

function byName(a: AppRow, b: AppRow): number {
  return collator.compare(a.label, b.label) || collator.compare(a.name, b.name) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/** The rows in order: by what they are called, either way, or applications first and then links, each by name. */
export function sortAppRows(rows: readonly AppRow[], sort: AppSort): AppRow[] {
  const out = [...rows];
  switch (sort) {
    case "name-asc":
      return out.sort(byName);
    case "name-desc":
      return out.sort((a, b) => byName(b, a));
    case "kind":
      return out.sort((a, b) => (a.kind === b.kind ? byName(a, b) : a.kind === "application" ? -1 : 1));
  }
}
