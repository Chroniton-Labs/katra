// The console's frame: a skip link, a header with Katra's name, the
// navigation and who is signed in, and the page in a <main> landmark. Moving
// between pages moves focus to the new page's heading, as a full page load
// would, so screen readers announce it.

import { type ReactNode, useEffect, useRef } from "react";
import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import { m } from "../messages";
import { Button } from "../ui/components";
import { type Caller, nameOf, session } from "./client";

export function Shell({ caller }: { caller: Caller }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    document.querySelector<HTMLElement>("#main h1")?.focus();
  }, [path]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        {m.console.skipToContent}
      </a>
      <header className="shell-header">
        <Link to="/" className="brand shell-brand" aria-label={m.console.homeLink}>
          <span className="brand-mark" aria-hidden="true">
            ◆
          </span>{" "}
          {m.brand}
        </Link>
        <nav aria-label={m.console.navLabel} className="shell-nav">
          <ul>
            <li>
              <Link to="/" activeOptions={{ exact: true }}>
                {m.console.nav.apps}
              </Link>
            </li>
            <li>
              <Link to="/account">{m.console.nav.account}</Link>
            </li>
            {caller.roles.length > 0 && (
              <li>
                <Link to="/admin">{m.console.nav.admin}</Link>
              </li>
            )}
          </ul>
        </nav>
        <div className="shell-user">
          <span className="muted">{m.console.signedInAs(nameOf(caller))}</span>
          <Button variant="secondary" className="button-inline" onPress={() => session.signOut()}>
            {m.console.signOut}
          </Button>
        </div>
      </header>
      <main id="main" className="shell-main" tabIndex={-1}>
        <Outlet />
      </main>
    </div>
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
