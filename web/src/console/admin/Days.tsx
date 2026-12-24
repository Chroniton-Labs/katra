// A paged list of events under a heading for each day.

import type { ReactNode } from "react";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { byDay } from "./audit";
import type { Paged } from "./hooks";

export function Days<T extends { id: string; time: string }>({
  paged,
  label,
  empty,
  children,
}: {
  paged: Paged<T>;
  label: string;
  empty: string;
  children: (e: T) => ReactNode;
}) {
  return (
    <section aria-label={label}>
      <p className="muted" role="status">
        {paged.status === "loading" ? m.console.loading : paged.status === "ready" && paged.items.length === 0 ? empty : ""}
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
      {byDay(paged.items).map((d) => (
        <section key={d.day} aria-label={d.day}>
          <h2 className="event-day">{d.day}</h2>
          <ul className="events">{d.events.map(children)}</ul>
        </section>
      ))}
      {paged.more && paged.status === "ready" && (
        <Button variant="secondary" className="button-inline" isPending={paged.loadingMore} onPress={paged.loadMore}>
          {m.admin.loadMore}
        </Button>
      )}
    </section>
  );
}
