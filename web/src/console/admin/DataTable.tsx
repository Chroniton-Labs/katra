// The console's tables (DESIGN.md section 11): a page of resources with
// sortable columns and a menu of actions on each row; on a phone each row is
// a card. Sorting is offered once every row is loaded: part of a list in
// order would pass for the whole.

import { useState } from "react";
import { Button as AriaButton, Cell, Column, type Key, Menu, MenuItem, MenuTrigger, Popover, Row, type SortDescriptor, Table, TableBody, TableHeader } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { ConfirmDialog } from "./components";
import { type Paged, problemOf, useActions } from "./hooks";
import { isStale, problemKind } from "./resource";
import { sortRows, type TableColumn } from "./tables";

export interface RowAction<T> {
  id: string;
  label: string;
  /** Does it; a string is what to say afterwards. */
  run: (row: T) => Promise<string | void> | void;
  /** Asks first; typed has the row's name typed to confirm. */
  confirm?: (row: T) => { title: string; body: string; label: string; typed?: boolean };
  /** What to say about a refusal, when the usual words won't do. */
  explain?: (e: unknown) => string | undefined;
}

export function DataTable<T extends { id: string }>({
  label,
  rows,
  columns,
  complete,
  nameOf,
  actions,
  reload,
  initialSort,
}: {
  label: string;
  rows: readonly T[];
  /** The first names the row. */
  columns: readonly TableColumn<T>[];
  /** Whether rows are all there are. */
  complete: boolean;
  nameOf: (row: T) => string;
  actions?: (row: T) => RowAction<T>[];
  reload: () => void;
  /** The column it starts sorted by; otherwise the order rows came in. */
  initialSort?: string;
}) {
  const [by, setBy] = useState<SortDescriptor | undefined>(initialSort ? { column: initialSort, direction: "ascending" } : undefined);
  const [asking, setAsking] = useState<{ row: T; action: RowAction<T> }>();
  const doing = useActions();
  const shown = complete ? sortRows(rows, columns, by) : [...rows];
  const perform = (action: RowAction<T>, row: T) =>
    void doing.run(
      action.id,
      async () => action.run(row),
      (e) => {
        const p = problemOf(e);
        if (isStale(p) || problemKind(p) === "not-found") reload();
        return isStale(p) ? m.admin.table.changed : action.explain?.(e);
      },
    );
  const start = (action: RowAction<T>, row: T) => {
    if (action.confirm) setAsking({ row, action });
    else perform(action, row);
  };
  const question = asking?.action.confirm?.(asking.row);
  return (
    <>
      <Alert>{doing.error}</Alert>
      <Alert tone="success">{doing.notice}</Alert>
      {complete && rows.length > 1 && (
        // Cards have no headers to sort by.
        <div className="table-sort">
          <SelectField
            label={m.admin.table.sortBy}
            value={by ? `${by.column}:${by.direction}` : ""}
            onChange={(v) => {
              const [column, direction] = v.split(":");
              setBy(column ? { column, direction: direction === "descending" ? "descending" : "ascending" } : undefined);
            }}
            options={[
              ...(initialSort ? [] : [{ value: "", label: m.admin.table.unsorted }]),
              ...columns
                .filter((c) => c.sort)
                .flatMap((c) => [
                  { value: `${c.id}:ascending`, label: m.admin.table.ascending(c.title) },
                  { value: `${c.id}:descending`, label: m.admin.table.descending(c.title) },
                ]),
            ]}
          />
        </div>
      )}
      <Table aria-label={label} className="table" sortDescriptor={complete ? by : undefined} onSortChange={setBy}>
        <TableHeader>
          {[
            ...columns.map((c, i) => (
              <Column key={c.id} id={c.id} isRowHeader={i === 0} allowsSorting={complete && !!c.sort} className="table-column">
                {({ sortDirection }) => (
                  <>
                    {c.title}
                    {sortDirection && <span aria-hidden="true">{sortDirection === "ascending" ? " ▲" : " ▼"}</span>}
                  </>
                )}
              </Column>
            )),
            ...(actions
              ? [
                  <Column key="actions" id="actions" className="table-column">
                    <span className="sr-only">{m.admin.table.actions}</span>
                  </Column>,
                ]
              : []),
          ]}
        </TableHeader>
        <TableBody>
          {shown.map((row) => (
            <Row key={row.id} id={row.id} className="table-row">
              {[
                ...columns.map((c) => (
                  <Cell key={c.id} className="table-cell">
                    <span className="table-label" aria-hidden="true">
                      {c.title}
                    </span>
                    <div>{c.cell(row)}</div>
                  </Cell>
                )),
                ...(actions
                  ? [
                      <Cell key="actions" className="table-cell table-actions">
                        <RowMenu name={nameOf(row)} actions={actions(row)} onAction={(a) => start(a, row)} />
                      </Cell>,
                    ]
                  : []),
              ]}
            </Row>
          ))}
        </TableBody>
      </Table>
      {asking && question && (
        <ConfirmDialog
          isOpen
          onOpenChange={(open) => open || setAsking(undefined)}
          title={question.title}
          body={<p>{question.body}</p>}
          confirmLabel={question.label}
          typed={question.typed ? nameOf(asking.row) : undefined}
          onConfirm={() => perform(asking.action, asking.row)}
        />
      )}
    </>
  );
}

function RowMenu<T>({ name, actions, onAction }: { name: string; actions: RowAction<T>[]; onAction: (a: RowAction<T>) => void }) {
  return (
    <MenuTrigger>
      <AriaButton className="row-menu" aria-label={m.admin.table.menu(name)}>
        ⋯
      </AriaButton>
      <Popover placement="bottom end" className="menu-popover">
        <Menu
          className="menu"
          aria-label={m.admin.table.menu(name)}
          onAction={(key: Key) => {
            const a = actions.find((x) => x.id === key);
            if (a) onAction(a);
          }}
        >
          {actions.map((a) => (
            <MenuItem key={a.id} id={a.id} className="menu-item">
              {a.label}
            </MenuItem>
          ))}
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}

/** Copying a row's ID, for its menu. */
export function copyId<T extends { id: string }>(): RowAction<T> {
  return {
    id: "copy",
    label: m.admin.table.copyId,
    run: async (row) => {
      await navigator.clipboard.writeText(row.id);
      return m.admin.table.copiedId;
    },
    explain: () => m.admin.table.copyFailed,
  };
}

/** A paged list as a table: its state, the rows, and Load more. */
export function PagedTable<T extends { id: string }>({
  paged,
  empty,
  ...table
}: Omit<Parameters<typeof DataTable<T>>[0], "rows" | "complete" | "reload"> & { paged: Paged<T>; empty: string }) {
  const n = paged.items.length;
  return (
    <>
      <p className="muted" role="status">
        {paged.status === "loading" ? m.console.loading : paged.status === "ready" ? (n === 0 ? empty : m.admin.table.count(n, paged.more)) : ""}
      </p>
      {paged.error && (
        <Alert>
          {paged.error}
          <div className="row">
            <Button variant="secondary" className="button-inline" onPress={() => paged.reload()}>
              {m.admin.retry}
            </Button>
          </div>
        </Alert>
      )}
      {n > 0 && <DataTable {...table} rows={paged.items} complete={!paged.more} reload={paged.reload} />}
      {paged.more && paged.status === "ready" && (
        <Button variant="secondary" className="button-inline" isPending={paged.loadingMore} onPress={paged.loadMore}>
          {m.admin.loadMore}
        </Button>
      )}
    </>
  );
}
