import { describe, expect, it } from "vitest";
import { sortRows, type TableColumn } from "./tables";

interface R { id: string; n: number }
const columns: TableColumn<R>[] = [
  { id: "name", title: "Name", cell: (r) => r.id, sort: (r) => r.id },
  { id: "n", title: "N", cell: (r) => r.n, sort: (r) => r.n },
  { id: "plain", title: "Plain", cell: (r) => r.id },
];
const rows: R[] = [{ id: "wiki 10", n: 2 }, { id: "Émile", n: 10 }, { id: "wiki 9", n: 1 }];
const ids = (by: Parameters<typeof sortRows>[2]) => sortRows(rows, columns, by).map((r) => r.id);

describe("sortRows", () => {
  it("sorts names as people read them, and numbers as numbers, either way", () => {
    expect(ids({ column: "name", direction: "ascending" })).toEqual(["Émile", "wiki 9", "wiki 10"]);
    expect(ids({ column: "n", direction: "descending" })).toEqual(["Émile", "wiki 10", "wiki 9"]);
  });

  it("keeps the list's order for no column, or one that can't be sorted", () => {
    expect(ids(undefined)).toEqual(rows.map((r) => r.id));
    expect(ids({ column: "plain", direction: "ascending" })).toEqual(rows.map((r) => r.id));
  });
});
