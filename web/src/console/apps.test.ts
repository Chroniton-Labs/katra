import { describe, expect, it } from "vitest";
import { filterApps, groupByCategory, initials, type LauncherEntry } from "./apps";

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
