import { describe, expect, it } from "vitest";
import { categoriesOf, filterApps, groupByCategory, initials, type LauncherEntry, placePins, sortApps, splitPinned } from "./apps";

function entry(display_name: string, category = "", description = ""): LauncherEntry {
  return {
    kind: "application",
    id: display_name,
    display_name,
    description,
    category,
    icon_url: null,
    open_url: `https://${display_name}.example/`,
    signs_in: true,
    last_use_time: null,
  };
}

const entries = [
  entry("Grafana", "Monitoring", "Dashboards for the lab"),
  entry("Prometheus", "Monitoring"),
  entry("Proxmox", "Servers", "Virtual machines"),
  entry("Jellyfin", "", "Films and TV"),
  entry("Café wiki", ""),
];

describe("filterApps", () => {
  const names = (q: string) => filterApps(entries, q).map((e) => e.display_name);

  it("keeps everything for an empty query", () => {
    expect(names("")).toHaveLength(entries.length);
    expect(names("   ")).toHaveLength(entries.length);
  });

  it("matches the name, description and category, ignoring case", () => {
    expect(names("PROX")).toEqual(["Proxmox"]);
    expect(names("dashboards")).toEqual(["Grafana"]);
    expect(names("monitoring")).toEqual(["Grafana", "Prometheus"]);
  });

  it("needs every word, in any field", () => {
    expect(names("monitoring lab")).toEqual(["Grafana"]);
    expect(names("films music")).toEqual([]);
  });

  it("ignores accents", () => {
    expect(names("cafe")).toEqual(["Café wiki"]);
  });
});

describe("groupByCategory", () => {
  it("keeps the API's order and puts the uncategorized last", () => {
    const sections = groupByCategory([entries[3]!, entries[0]!, entries[1]!, entries[4]!, entries[2]!]);
    expect(sections.map((s) => [s.category, s.entries.map((e) => e.display_name)])).toEqual([
      ["Monitoring", ["Grafana", "Prometheus"]],
      ["Servers", ["Proxmox"]],
      ["", ["Jellyfin", "Café wiki"]],
    ]);
  });

  it("has no sections for no entries", () => {
    expect(groupByCategory([])).toEqual([]);
  });
});

describe("sortApps", () => {
  it("sorts by name, or by last use with the never used after it", () => {
    const names = (l: LauncherEntry[]) => l.map((e) => e.display_name);
    const used = [entry("b"), { ...entry("C"), last_use_time: "2026-12-01T00:00:00Z" }, { ...entry("d"), last_use_time: "2026-12-02T00:00:00Z" }, entry("A")];
    expect(names(sortApps(used, "name"))).toEqual(["A", "b", "C", "d"]);
    expect(names(sortApps(used, "recent"))).toEqual(["d", "C", "A", "b"]);
  });
});

describe("pins", () => {
  it("puts the pinned first in their own order, skipping what is gone", () => {
    const { pinned, rest } = splitPinned(entries, ["Proxmox", "gone", "Grafana"]);
    expect(pinned.map((e) => e.id)).toEqual(["Proxmox", "Grafana"]);
    expect(rest.map((e) => e.id)).toEqual(["Prometheus", "Jellyfin", "Café wiki"]);
    expect(categoriesOf(entries)).toEqual(["Monitoring", "Servers"]);
  });

  it("moves pins before or after another", () => {
    expect(placePins(["a", "b", "c"], new Set(["a"]), "c", "after")).toEqual(["b", "c", "a"]);
    expect(placePins(["a", "b", "c"], new Set(["c"]), "a", "before")).toEqual(["c", "a", "b"]);
    expect(placePins(["a", "b"], new Set(["a"]), "a", "after")).toEqual(["a", "b"]);
  });
});

describe("initials", () => {
  it.each([
    ["Grafana", "GR"],
    ["Home Assistant", "HA"],
    ["  the-wiki ", "TW"],
    ["Émile", "ÉM"],
    ["", ""],
  ])("%s → %s", (name, want) => {
    expect(initials(name)).toBe(want);
  });
});
