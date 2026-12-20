// Apps, the console's landing page (DESIGN.md section 11): a tile for
// everything the person can open, grouped by category, with search ("/"
// focuses it). Tiles are plain links, so they open in this tab, and a
// middle-click or the context menu opens them elsewhere.

import { type RefObject, useCallback, useEffect, useId, useRef, useState } from "react";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { filterApps, groupByCategory, initials, type LauncherEntry } from "../apps";
import { api, type Caller, nameOf } from "../client";
import { ConsolePage } from "../Shell";

type State = { status: "loading" } | { status: "failed" } | { status: "ready"; entries: LauncherEntry[] };

async function load(): Promise<LauncherEntry[] | undefined> {
  try {
    const { data } = await api.GET("/me/apps");
    return data?.items;
  } catch {
    return undefined;
  }
}

/** "/" focuses search unless the person is typing somewhere already. */
function useSlashFocus(target: RefObject<HTMLInputElement | null>) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
      const at = e.target instanceof HTMLElement ? e.target : null;
      if (at && (at.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(at.tagName))) return;
      e.preventDefault();
      target.current?.focus();
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [target]);
}

export function Apps({ caller }: { caller: Caller }) {
  const [state, setState] = useState<State>({ status: "loading" });
  const [query, setQuery] = useState("");
  const search = useRef<HTMLInputElement>(null);
  useSlashFocus(search);

  const refresh = useCallback(async () => {
    setState({ status: "loading" });
    const entries = await load();
    setState(entries ? { status: "ready", entries } : { status: "failed" });
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <ConsolePage title={m.console.apps.title} heading={m.console.apps.greeting(nameOf(caller))}>
      <p className="lead">{m.console.apps.lead}</p>
      {state.status === "loading" && <p role="status">{m.console.loading}</p>}
      {state.status === "failed" && (
        <Alert>
          {m.console.apps.loadFailed}
          <div className="row">
            <Button variant="secondary" className="button-inline" onPress={() => void refresh()}>
              {m.console.apps.retry}
            </Button>
          </div>
        </Alert>
      )}
      {state.status === "ready" &&
        (state.entries.length === 0 ? (
          <p>{m.console.apps.noneYet}</p>
        ) : (
          <Launcher entries={state.entries} query={query} onQuery={setQuery} search={search} />
        ))}
    </ConsolePage>
  );
}

function Launcher({
  entries,
  query,
  onQuery,
  search,
}: {
  entries: LauncherEntry[];
  query: string;
  onQuery: (q: string) => void;
  search: RefObject<HTMLInputElement | null>;
}) {
  const id = useId();
  const shown = filterApps(entries, query);
  const sections = groupByCategory(shown);
  const headed = sections.some((s) => s.category !== "");
  return (
    <>
      <div role="search" className="field apps-search">
        <label htmlFor={`${id}-q`}>{m.console.apps.searchLabel}</label>
        <input
          id={`${id}-q`}
          ref={search}
          type="search"
          value={query}
          onChange={(e) => onQuery(e.target.value)}
          aria-describedby={`${id}-hint`}
          autoComplete="off"
          spellCheck={false}
        />
        <span id={`${id}-hint`} className="muted">
          {m.console.apps.searchHint}
        </span>
      </div>
      <p className="sr-only" role="status">
        {query.trim() ? m.console.apps.results(shown.length) : ""}
      </p>
      {shown.length === 0 && <p>{m.console.apps.noMatch(query.trim())}</p>}
      {sections.map((s, i) => {
        const heading = `${id}-s${i}`;
        return (
          <section key={s.category} className="apps-section" aria-labelledby={headed ? heading : undefined}>
            {headed && <h2 id={heading}>{s.category || m.console.apps.uncategorized}</h2>}
            <ul className="tiles" aria-labelledby={headed ? heading : undefined} aria-label={headed ? undefined : m.console.apps.title}>
              {s.entries.map((e) => (
                <li key={`${e.kind}-${e.id}`}>
                  <Tile entry={e} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </>
  );
}

function Tile({ entry }: { entry: LauncherEntry }) {
  return (
    <a className="tile" href={entry.open_url}>
      {entry.icon_url ? (
        <img className="tile-icon" src={entry.icon_url} alt="" width={64} height={64} loading="lazy" />
      ) : (
        <span className="tile-icon tile-initials" aria-hidden="true">
          {initials(entry.display_name)}
        </span>
      )}
      <span className="tile-name">{entry.display_name}</span>
      {entry.description && <span className="tile-description">{entry.description}</span>}
      {!entry.signs_in && <span className="tile-note">{m.console.apps.notThroughKatra}</span>}
    </a>
  );
}
