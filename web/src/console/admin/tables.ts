// What a console table shows, and its order. Pure: DataTable.tsx draws it.

import type { ReactNode } from "react";
import type { SortDescriptor } from "react-aria-components";

export interface TableColumn<T> {
  id: string;
  title: string;
  cell: (row: T) => ReactNode;
  /** What to sort by; a column without it can't be sorted. */
  sort?: (row: T) => string | number;
}

const collator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

export function sortRows<T>(rows: readonly T[], columns: readonly TableColumn<T>[], by: SortDescriptor | undefined): T[] {
  const key = columns.find((c) => c.id === by?.column)?.sort;
  if (!key) return [...rows];
  const sorted = [...rows].sort((a, b) => {
    const [x, y] = [key(a), key(b)];
    return typeof x === "number" && typeof y === "number" ? x - y : collator.compare(String(x), String(y));
  });
  return by?.direction === "descending" ? sorted.reverse() : sorted;
}
