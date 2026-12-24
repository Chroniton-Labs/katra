// Admin (DESIGN.md section 11): the frame around its pages, and the
// overview. Anyone with a role sees it all (any role reads; the audit log
// takes Auditor, Administrator or Owner); each page offers the changes the
// person's roles allow, and the API decides.

import { Link, Outlet } from "@tanstack/react-router";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge } from "./components";
import { must, useActions, useLoaded } from "./hooks";
import { writes } from "./resource";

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
      {writes(caller.roles).settings && <GettingStarted />}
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

const steps = { backup: "/account", person: "/admin/invitations/new", group: "/admin/groups/new", application: "/admin/apps/new", branding: "/admin/settings" } as const;

/** What a new installation does first; gone once put away, or all done. */
function GettingStarted() {
  const list = useLoaded(async () => must(await api.GET("/me/getting-started")), []);
  const actions = useActions();
  const t = m.admin.started;
  const l = list.data;
  if (!l) return list.error ? <Alert>{list.error}</Alert> : null;
  const setDismissed = (dismissed: boolean) =>
    void actions.run("dismiss", async () => {
      must(await api.PUT("/me/getting-started", { body: { dismissed } }));
      list.set({ ...l, dismissed });
    });
  // Looking like Katra is fine: that step alone doesn't keep the list up.
  if (l.steps.every((s) => s.done || s.step === "branding")) return null;
  if (l.dismissed) {
    return (
      <p className="muted">
        {actions.error || t.dismissed}{" "}
        <Button variant="quiet" className="button-inline" isPending={actions.busy !== ""} onPress={() => setDismissed(false)}>
          {t.restore}
        </Button>
      </p>
    );
  }
  return (
    <section aria-labelledby="started" className="started">
      <h2 id="started">{t.title}</h2>
      <p className="muted">{t.lead}</p>
      <Alert>{actions.error}</Alert>
      <ul className="items">
        {l.steps.map((s) => (
          <li key={s.step} className="item">
            <div className="item-text">
              <strong>{s.done ? t.steps[s.step].title : <Link to={steps[s.step]} hash={s.step === "backup" ? "methods" : undefined}>{t.steps[s.step].title}</Link>}</strong>
              <span className="muted">{t.steps[s.step].help}</span>
            </div>
            <Badge tone={s.done ? "good" : "neutral"}>{s.done ? t.done : t.toDo}</Badge>
          </li>
        ))}
      </ul>
      <Button variant="secondary" className="button-inline" isPending={actions.busy !== ""} onPress={() => setDismissed(true)}>
        {t.dismiss}
      </Button>
    </section>
  );
}
