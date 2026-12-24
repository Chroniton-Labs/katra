// The console's frame: a skip link, the navigation (a sidebar, or on a
// phone a drawer behind a Menu button in a one-row bar), the command palette,
// and the page in a <main> landmark. Moving between pages moves focus to the
// new page's heading, as a full page load would, so screen readers announce
// it.

import { type ComponentType, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import { Dialog, Modal, ModalOverlay } from "react-aria-components";
import { m } from "../messages";
import { Alert, Button } from "../ui/components";
import { type Caller, nameOf, session } from "./client";
import { navFor, type NavPath } from "./nav";
import { mayLose } from "./unsaved";

type PaletteProps = { caller: Caller; onClose: () => void };

export function Shell({ caller }: { caller: Caller }) {
  // The page shown: a new one counts once it has loaded, heading and all.
  const path = useRouterState({ select: (s) => s.resolvedLocation?.pathname });
  const [drawer, setDrawer] = useState(false);
  const [palette, setPalette] = useState(false);
  // The palette's code, once loaded. Failing to load it (Katra was upgraded
  // since this page was) leaves the page as it is, and can be tried again.
  const [loaded, setLoaded] = useState<{ Palette: ComponentType<PaletteProps> }>();
  const [unavailable, setUnavailable] = useState(false);
  const openPalette = useCallback(() => {
    setDrawer(false);
    setUnavailable(false);
    import("./Palette").then(
      ({ Palette }) => {
        setLoaded({ Palette });
        setPalette(true);
      },
      () => setUnavailable(true),
    );
  }, []);
  const first = useRef(true);
  useEffect(() => {
    if (path === undefined) return;
    if (first.current) {
      first.current = false;
      return;
    }
    setDrawer(false);
    setUnavailable(false);
    // Once a closing drawer or palette has given focus back, and unless the
    // person is already using the new page.
    const timer = window.setTimeout(() => {
      const main = document.getElementById("main");
      if (main?.contains(document.activeElement) && document.activeElement !== main) return;
      main?.querySelector<HTMLElement>("h1")?.focus();
    }, 50);
    return () => window.clearTimeout(timer);
  }, [path]);
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key.toLowerCase() !== "k" || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
      e.preventDefault();
      if (palette) setPalette(false);
      else openPalette();
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [palette, openPalette]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        {m.console.skipToContent}
      </a>
      <header className="shell-bar">
        <Button variant="quiet" className="button-inline" onPress={() => setDrawer(true)}>
          {m.console.menu}
        </Button>
        <Brand />
        <Button variant="quiet" className="button-inline" onPress={openPalette}>
          {m.console.palette.short}
        </Button>
      </header>
      <div className="shell-side">
        <Side caller={caller} onSearch={openPalette} />
      </div>
      <ModalOverlay className="modal-overlay drawer-overlay" isOpen={drawer} onOpenChange={setDrawer} isDismissable>
        <Modal className="drawer">
          <Dialog aria-label={m.console.menu} className="drawer-dialog">
            <Side caller={caller} onSearch={openPalette} onPick={() => setDrawer(false)} />
          </Dialog>
        </Modal>
      </ModalOverlay>
      {palette && loaded && <loaded.Palette caller={caller} onClose={() => setPalette(false)} />}
      <main id="main" className="shell-main" tabIndex={-1}>
        {unavailable && <Alert>{m.console.palette.unavailable}</Alert>}
        <Outlet />
      </main>
    </div>
  );
}

function Brand({ onPick }: { onPick?: () => void }) {
  return (
    <Link to="/" className="brand shell-brand" aria-label={m.console.homeLink} onClick={onPick}>
      <span className="brand-mark" aria-hidden="true">
        ◆
      </span>{" "}
      {m.brand}
    </Link>
  );
}

function Side({ caller, onSearch, onPick }: { caller: Caller; onSearch: () => void; onPick?: () => void }) {
  return (
    <div className="side">
      <Brand onPick={onPick} />
      <Button variant="secondary" className="side-search" onPress={onSearch}>
        {m.console.palette.open}
        <kbd aria-hidden="true">{/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl K"}</kbd>
      </Button>
      <nav aria-label={m.console.navLabel} className="side-nav">
        {navFor(caller.roles).map((g) => (
          <details key={g.key} open>
            <summary>{g.title}</summary>
            <ul aria-label={g.title}>
              {g.items.map((i) => (
                <li key={i.to}>
                  <Link to={i.to} activeOptions={{ exact: i.to === "/" || i.to === "/admin" }} onClick={onPick}>
                    {i.title}
                  </Link>
                </li>
              ))}
            </ul>
          </details>
        ))}
      </nav>
      <div className="side-user">
        <span className="muted">{m.console.signedInAs(nameOf(caller))}</span>
        <Button variant="secondary" onPress={() => mayLose(m.console.signOutUnsaved) && session.signOut()}>
          {m.console.signOut}
        </Button>
      </div>
    </div>
  );
}

/** Where a page is: the list it belongs to, as a link, then the page itself (not yet named while it loads as page = section). */
export function Trail({ to, section, page }: { to: NavPath; section: string; page: string }) {
  return (
    <nav aria-label={m.console.trail} className="trail">
      <ol>
        <li>
          <Link to={to}>{section}</Link>
        </li>
        {page !== section && <li aria-current="page">{page}</li>}
      </ol>
    </nav>
  );
}

/** A console page: its heading, which also names the browser tab, with beside next to it. */
export function ConsolePage({ title, heading, beside, children }: { title: string; heading?: string; beside?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = m.console.pageTitle(title);
  }, [title]);
  return (
    <>
      <div className="page-head">
        <h1 tabIndex={-1}>{heading ?? title}</h1>
        {beside}
      </div>
      {children}
    </>
  );
}
