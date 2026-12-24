// Admin (DESIGN.md section 11): the frame around its pages, and the
// overview. Anyone with a role sees it all (any role reads; the audit log
// takes Auditor, Administrator or Owner); each page offers the changes the
// person's roles allow, and the API decides.

import { Link, Outlet } from "@tanstack/react-router";
import { m } from "../../messages";
import { Alert } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { must, useLoaded } from "./hooks";

export function AdminLayout({ caller }: { caller: Caller }) {
  if (caller.roles.length === 0) {
    return (
      <ConsolePage title={m.admin.title}>
        <p>{m.admin.noRole}</p>
      </ConsolePage>
    );
  }
  return (
    <div className="admin-main">
      <Outlet />
    </div>
  );
}

export function Overview({ caller }: { caller: Caller }) {
  return (
    <ConsolePage title={m.admin.title}>
      <p className="lead">{m.admin.yourRoles(caller.roles.map((r) => m.console.roles[r]))}</p>
      <Counts />
    </ConsolePage>
  );
}

/** How much there is of each thing, linking to it. */
function Counts() {
  const counts = useLoaded(async () => must(await api.GET("/overview")), []);
  const t = m.admin.counts;
  const c = counts.data;
  if (!c) return counts.error ? <Alert>{counts.error}</Alert> : <p role="status">{m.console.loading}</p>;
  const people = [c.people.invited > 0 && t.invited(c.people.invited), c.people.disabled > 0 && t.disabled(c.people.disabled)].filter(Boolean).join(", ");
  const items = [
    { to: "/admin/people", title: t.people, n: c.people.active, detail: people },
    { to: "/admin/groups", title: t.groups, n: c.groups, detail: "" },
    { to: "/admin/apps", title: t.applications, n: c.applications, detail: "" },
    { to: "/admin/apps", title: t.links, n: c.links, detail: "" },
    { to: "/admin/service-accounts", title: t.serviceAccounts, n: c.service_accounts, detail: "" },
  ] as const;
  return (
    <section aria-labelledby="counts">
      <h2 id="counts">{t.title}</h2>
      <ul className="counts">
        {items.map((i) => (
          <li key={i.title}>
            <strong>{i.n}</strong>
            <Link to={i.to}>{i.title}</Link>
            {i.detail && <span className="muted">{i.detail}</span>}
          </li>
        ))}
      </ul>
    </section>
  );
}
