import { describe, expect, it } from "vitest";
import type { components } from "../api.gen";
import { appRows, filterAppRows } from "./apps";

type Application = components["schemas"]["Application"];
type Link = components["schemas"]["Link"];

const meta = { etag: '"1"', create_time: "2026-01-01T00:00:00Z", update_time: "2026-01-01T00:00:00Z", icon_url: null, icon_sha256: null };

function app(id: string, name: string, extra: Partial<Application> = {}): Application {
  return { ...meta, id, client_id: id, name, type: "web", ...extra };
}

function link(id: string, name: string, extra: Partial<Link> = {}): Link {
  return { ...meta, id, name, url: `https://${name}.example/`, audience: { everyone: true }, ...extra };
}

const rows = appRows(
  [
    app("a1", "wiki", { display_name: "Wiki", icon_url: "/icons/ab.png" }),
    app("a2", "katra-console", { display_name: "Katra console", type: "spa" }),
    app("a3", "media", { disabled: true, show_in_launcher: false }),
  ],
  [link("l1", "router", { display_name: "Röuter" }), link("l2", "nas", { show_in_launcher: false })],
);

const labels = (r: { label: string }[]) => r.map((x) => x.label);

describe("appRows", () => {
  it("marks each row as an application or a link, called by its display name or its name", () => {
    expect(rows.map((r) => [r.kind, r.label])).toEqual([
      ["application", "Wiki"],
      ["application", "Katra console"],
      ["application", "media"],
      ["link", "Röuter"],
      ["link", "nas"],
    ]);
    const wiki = rows[0]!;
    expect(wiki).toMatchObject({ iconUrl: "/icons/ab.png", application: "web", hidden: false, disabled: false, builtIn: false });
    expect(rows[1]!.builtIn).toBe(true);
    expect(rows[2]).toMatchObject({ hidden: true, disabled: true, iconUrl: null });
    expect(rows[4]).toMatchObject({ hidden: true, url: "https://nas.example/" });
  });
});

describe("filterAppRows", () => {
  it("keeps the rows whose name or display name holds every word, ignoring case and accents", () => {
    expect(labels(filterAppRows(rows, "", "all"))).toHaveLength(5);
    expect(labels(filterAppRows(rows, "ROUTER", "all"))).toEqual(["Röuter"]);
    expect(labels(filterAppRows(rows, "katra cons", "all"))).toEqual(["Katra console"]);
    expect(labels(filterAppRows(rows, "katra-console", "all"))).toEqual(["Katra console"]);
    expect(filterAppRows(rows, "nothing like it", "all")).toEqual([]);
  });

  it("keeps one kind when asked", () => {
    expect(labels(filterAppRows(rows, "", "link"))).toEqual(["Röuter", "nas"]);
    expect(labels(filterAppRows(rows, "a", "application"))).toEqual(["Katra console", "media"]);
    expect(labels(filterAppRows(rows, "a", "all"))).toEqual(["Katra console", "media", "nas"]);
    expect(filterAppRows(rows, "wiki", "link")).toEqual([]);
  });
});

