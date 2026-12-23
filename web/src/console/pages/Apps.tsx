// Apps, the console's landing page (DESIGN.md section 11): a tile for
// everything the person can open, what they pinned first, in their own
// order, then the rest by category, name or last use, with search ("/"
// focuses it). Tiles are plain links, so they open in this tab, and a
// middle-click or the context menu opens them elsewhere.

import { type RefObject, useCallback, useEffect, useId, useRef, useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  Button as AriaButton,
  GridList,
  GridListItem,
  type Key,
  Menu,
  MenuItem,
  MenuTrigger,
  Popover,
  ToggleButton,
  ToggleButtonGroup,
  useDragAndDrop,
} from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { when } from "../account";
import { problemKind, writes } from "../admin/resource";
import { categoriesOf, filterApps, groupByCategory, initials, type LauncherEntry, type LauncherSort, launcherSorts, placePins, sortApps, splitPinned } from "../apps";
import { api, type Caller, nameOf } from "../client";
import { PinSaver } from "../pins";
import { ConsolePage } from "../Shell";

const t = m.console.apps;

type State = { status: "loading" } | { status: "failed" } | { status: "ready"; entries: LauncherEntry[]; pins: string[] };

async function load(): Promise<State> {
  try {
    // A pin saved on the way here must be in what this reads.
    await saver.settled();
    const { data } = await api.GET("/me/apps");
    if (data) return { status: "ready", entries: data.items, pins: data.pinned };
  } catch {
    // Shown as failed, with a way to try again.
  }
  return { status: "failed" };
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
    setState(await load());
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const canAdd = writes(caller.roles).applications;
  const some = state.status === "ready" && state.entries.length > 0;
  return (
    <ConsolePage title={t.title} heading={t.greeting(nameOf(caller))} beside={some && <Search query={query} onQuery={setQuery} input={search} />}>
      {state.status === "loading" && <p role="status">{m.console.loading}</p>}
      {state.status === "failed" && (
        <Alert>
          {t.loadFailed}
          <div className="row">
            <Button variant="secondary" className="button-inline" onPress={() => void refresh()}>
              {t.retry}
            </Button>
          </div>
        </Alert>
      )}
      {state.status === "ready" &&
        (some ? (
          <Launcher entries={state.entries} initialPins={state.pins} query={query} canManage={canAdd} />
        ) : canAdd ? (
          <>
            <p>{t.noneAdmin}</p>
            <p>
              <Link to="/admin/apps/new" className="button button-primary button-inline">
                {t.addFirst}
              </Link>
            </p>
          </>
        ) : (
          <p>{t.noneYet}</p>
        ))}
    </ConsolePage>
  );
}

function Search({ query, onQuery, input }: { query: string; onQuery: (q: string) => void; input: RefObject<HTMLInputElement | null> }) {
  return (
    <div role="search" className="field apps-search">
      <input
        ref={input}
        type="search"
        value={query}
        onChange={(e) => onQuery(e.target.value)}
        aria-label={t.searchLabel}
        placeholder={t.searchHint}
        autoComplete="off"
        spellCheck={false}
      />
    </div>
  );
}

const saver = new PinSaver(async (pinned) => {
  try {
    // keepalive: opening an app right after pinning must not cancel it.
    const { data, error } = await api.PUT("/me/launcher", { body: { pinned }, keepalive: true });
    return data ?? { refused: error };
  } catch {
    return { refused: undefined };
  }
});
window.addEventListener("pagehide", () => saver.flush());

/** The person's pins, changed at once here and then saved. A failure shows what was last saved again. */
function usePins(initial: string[]) {
  const [pins, setPins] = useState(initial);
  const [error, setError] = useState("");
  const saved = useRef(initial);
  const change = (next: string[]) => {
    setPins(next);
    setError("");
    saver.save(next, (r) => {
      if ("pinned" in r) {
        saved.current = r.pinned;
        return;
      }
      setPins(saved.current);
      setError(problemKind(r.refused) === "pin-limit" ? t.pinLimit : r.refused ? t.pinRefused : t.pinFailed);
    });
  };
  return { pins, error, change };
}

type Act = (action: Action, entry: LauncherEntry) => void;
type Action = "pin" | "unpin" | "earlier" | "later" | "newTab" | "copy" | "manage";

function Launcher({ entries, initialPins, query, canManage }: { entries: LauncherEntry[]; initialPins: string[]; query: string; canManage: boolean }) {
  const id = useId();
  const navigate = useNavigate();
  const { pins, error, change } = usePins(initialPins);
  const [sort, setSort] = useState<LauncherSort>("category");
  const [category, setCategory] = useState("");
  const [said, setSaid] = useState("");
  // Pinning moves a tile between two lists, taking the focused menu button
  // with it: focus follows the tile, or goes to the message if it is gone.
  const root = useRef<HTMLDivElement>(null);
  const message = useRef<HTMLParagraphElement>(null);
  const follow = useRef("");
  useEffect(() => {
    const entry = follow.current;
    follow.current = "";
    if (!entry) return;
    // After the closing menu has tried to give focus back.
    const timer = window.setTimeout(() => {
      const button = root.current?.querySelector<HTMLElement>(`[data-entry="${CSS.escape(entry)}"] .tile-menu`);
      (button ?? message.current)?.focus();
    }, 100);
    return () => window.clearTimeout(timer);
  }, [pins]);

  const categories = categoriesOf(entries);
  const matching = filterApps(entries, query).filter((e) => !category || e.category === category);
  const { pinned, rest } = splitPinned(matching, pins);
  const sections = sort === "category" ? groupByCategory(rest) : rest.length > 0 ? [{ category: "", entries: sortApps(rest, sort) }] : [];
  const headed = sections.some((s) => s.category !== "");
  const narrowed = query.trim() !== "" || category !== "";

  const move = (next: string[], entry: LauncherEntry) => {
    change(next);
    setSaid(t.didMove(entry.display_name, next.indexOf(entry.id) + 1, next.length));
  };
  const act: Act = (action, entry) => {
    const at = pins.indexOf(entry.id);
    switch (action) {
      case "pin":
        follow.current = entry.id;
        change([...pins, entry.id]);
        setSaid(t.didPin(entry.display_name));
        break;
      case "unpin":
        follow.current = entry.id;
        change(pins.filter((p) => p !== entry.id));
        setSaid(t.didUnpin(entry.display_name));
        break;
      case "earlier":
        move(placePins(pins, new Set([entry.id]), pins[at - 1] ?? "", "before"), entry);
        break;
      case "later":
        move(placePins(pins, new Set([entry.id]), pins[at + 1] ?? "", "after"), entry);
        break;
      case "newTab":
        window.open(entry.open_url, "_blank", "noopener");
        break;
      case "copy":
        void navigator.clipboard.writeText(new URL(entry.open_url, window.location.origin).href).then(
          () => setSaid(t.didCopy(entry.display_name)),
          () => setSaid(t.copyFailed),
        );
        break;
      case "manage":
        if (entry.kind === "application") void navigate({ to: "/admin/applications/$applicationId", params: { applicationId: entry.id } });
        else void navigate({ to: "/admin/links/$linkId", params: { linkId: entry.id } });
        break;
    }
  };

  return (
    <div className="launcher" ref={root}>
      <Alert>{error}</Alert>
      <div className="apps-tools">
        {categories.length > 1 && (
          <ToggleButtonGroup
            className="chips"
            aria-label={t.categoriesLabel}
            selectionMode="single"
            disallowEmptySelection
            selectedKeys={[category || allKey]}
            onSelectionChange={(keys) => {
              const [key] = [...keys];
              setCategory(key === undefined || key === allKey ? "" : String(key));
            }}
          >
            {[allKey, ...categories].map((c) => (
              <ToggleButton key={c} id={c} className="chip">
                {c === allKey ? t.allCategories : c}
              </ToggleButton>
            ))}
          </ToggleButtonGroup>
        )}
        <SelectField label={t.sortLabel} value={sort} onChange={(x) => setSort(x as LauncherSort)} options={launcherSorts.map((s) => ({ value: s, label: t.sorts[s] }))} />
      </div>
      <p className="sr-only" role="status">
        {narrowed ? t.results(matching.length) : ""}
      </p>
      <p className="muted apps-said" role="status" ref={message} tabIndex={-1}>
        {error ? "" : said}
      </p>
      {matching.length === 0 && <p>{t.noMatch(query.trim() || category)}</p>}
      {pinned.length > 0 && (
        <section className="apps-section" aria-labelledby={`${id}-pinned`}>
          <h2 id={`${id}-pinned`}>{t.pinned}</h2>
          <Pinned entries={pinned} pins={pins} fixed={narrowed} labelledBy={`${id}-pinned`} canManage={canManage} act={act} onMove={move} />
        </section>
      )}
      {sections.map((s, i) => {
        const heading = `${id}-s${i}`;
        const title = headed ? s.category || t.uncategorized : pinned.length > 0 ? t.others : "";
        return (
          <section key={s.category} className="apps-section" aria-labelledby={title ? heading : undefined}>
            {title && <h2 id={heading}>{title}</h2>}
            <ul className="tiles" aria-labelledby={title ? heading : undefined} aria-label={title ? undefined : t.title}>
              {s.entries.map((e) => (
                <li key={e.id} data-entry={e.id}>
                  <Tile entry={e} />
                  <TileMenu entry={e} actions={["pin", "newTab", "copy", ...(canManage ? (["manage"] as const) : [])]} act={act} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

// Stands for no category; a category's name can't hold a control character.
const allKey = "\u0000";

/**
 * The pinned tiles: reordered by dragging their handle (mouse, touch, or
 * Enter and the arrow keys), unless fixed. The rows have no action of their
 * own: it would also run for Enter on the handle, and the link inside opens
 * the app.
 */
function Pinned({
  entries,
  pins,
  fixed,
  labelledBy,
  canManage,
  act,
  onMove,
}: {
  entries: LauncherEntry[];
  pins: string[];
  fixed: boolean;
  labelledBy: string;
  canManage: boolean;
  act: Act;
  onMove: (next: string[], entry: LauncherEntry) => void;
}) {
  const { dragAndDropHooks } = useDragAndDrop({
    isDisabled: fixed,
    pointerDragSource: "handle",
    getItems: (keys) => [...keys].map((k) => ({ "text/plain": entries.find((e) => e.id === k)?.display_name ?? "" })),
    onReorder: (e) => {
      if (e.target.dropPosition === "on") return;
      const moved = new Set([...e.keys].map(String));
      const entry = entries.find((x) => moved.has(x.id));
      const next = placePins(pins, moved, String(e.target.key), e.target.dropPosition);
      // Dropped where it was: nothing to save or say.
      if (entry && next.join() !== pins.join()) onMove(next, entry);
    },
  });
  return (
    <GridList
      className="tiles"
      layout="grid"
      aria-labelledby={labelledBy}
      items={entries}
      dependencies={[pins, fixed, canManage]}
      keyboardNavigationBehavior="tab"
      dragAndDropHooks={dragAndDropHooks}
    >
      {(e) => {
        const at = pins.indexOf(e.id);
        return (
          <GridListItem id={e.id} textValue={e.display_name} data-entry={e.id}>
            <Tile entry={e} />
            {!fixed && pins.length > 1 && (
              <AriaButton slot="drag" className="tile-button tile-drag" aria-label={t.dragLabel(e.display_name)}>
                ⠿
              </AriaButton>
            )}
            <TileMenu
              entry={e}
              actions={[
                "unpin",
                ...(!fixed && at > 0 ? (["earlier"] as const) : []),
                ...(!fixed && at < pins.length - 1 ? (["later"] as const) : []),
                "newTab",
                "copy",
                ...(canManage ? (["manage"] as const) : []),
              ]}
              act={act}
            />
          </GridListItem>
        );
      }}
    </GridList>
  );
}

function TileMenu({ entry, actions, act }: { entry: LauncherEntry; actions: Action[]; act: Act }) {
  return (
    <MenuTrigger>
      <AriaButton className="tile-button tile-menu" aria-label={t.menuLabel(entry.display_name)}>
        ⋯
      </AriaButton>
      <Popover placement="bottom end" className="menu-popover">
        <Menu className="menu" aria-label={t.menuLabel(entry.display_name)} onAction={(key: Key) => act(key as Action, entry)}>
          {actions.map((a) => (
            <MenuItem key={a} id={a} className="menu-item">
              {t.menu[a]}
            </MenuItem>
          ))}
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}

function Tile({ entry }: { entry: LauncherEntry }) {
  const line = entry.last_use_time ? t.lastUsed(when(entry.last_use_time, Date.now())) : entry.description;
  return (
    <a className="tile" href={entry.open_url} draggable={false}>
      {entry.icon_url ? (
        <img className="tile-icon" src={entry.icon_url} alt="" width={56} height={56} loading="lazy" draggable={false} />
      ) : (
        <span className="tile-icon tile-initials" aria-hidden="true">
          {initials(entry.display_name)}
        </span>
      )}
      <span className="tile-name">
        {entry.display_name}
        {!entry.signs_in && line && (
          <span className="tile-outside" aria-hidden="true" title={t.notThroughKatra}>
            {" ↗"}
          </span>
        )}
      </span>
      {line && <span className="tile-line">{line}</span>}
      {!entry.signs_in && <span className={line ? "sr-only" : "tile-line"}>{t.notThroughKatra}</span>}
    </a>
  );
}
