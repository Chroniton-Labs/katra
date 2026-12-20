// Admin (DESIGN.md section 11): the frame with its sections, the overview,
// and the sections later steps fill. Anyone with a role sees it all (any role
// reads); each page offers the changes the person's roles allow, and the API
// decides.

import { Link, Outlet } from "@tanstack/react-router";
import { m } from "../../messages";
import type { Caller } from "../client";
import { ConsolePage } from "../Shell";

/** The sections, in the order the navigation lists them. */
const sections = [
  { to: "/admin/people", key: "people" },
  { to: "/admin/invitations", key: "invitations" },
  { to: "/admin/groups", key: "groups" },
  { to: "/admin/roles", key: "roles" },
  { to: "/admin/applications", key: "applications" },
  { to: "/admin/policies", key: "policies" },
  { to: "/admin/service-accounts", key: "serviceAccounts" },
  { to: "/admin/links", key: "links" },
  { to: "/admin/icons", key: "icons" },
  { to: "/admin/audit", key: "audit" },
  { to: "/admin/settings", key: "settings" },
] as const;

export type Section = (typeof sections)[number]["key"];

export function AdminLayout({ caller }: { caller: Caller }) {
  if (caller.roles.length === 0) {
    return (
      <ConsolePage title={m.admin.title}>
        <p>{m.admin.noRole}</p>
      </ConsolePage>
    );
  }
  return (
    <div className="admin">
      <nav aria-label={m.admin.navLabel} className="admin-nav">
        <ul>
          <li>
            <Link to="/admin" activeOptions={{ exact: true }}>
              {m.admin.overview}
            </Link>
          </li>
          {sections.map((s) => (
            <li key={s.key}>
              <Link to={s.to}>{m.admin.sections[s.key].title}</Link>
            </li>
          ))}
        </ul>
      </nav>
      <div className="admin-main">
        <Outlet />
      </div>
    </div>
  );
}

export function Overview({ caller }: { caller: Caller }) {
  return (
    <ConsolePage title={m.admin.title}>
      <p className="lead">{m.admin.yourRoles(caller.roles.map((r) => m.console.roles[r]))}</p>
      <ul className="admin-overview">
        {sections.map((s) => (
          <li key={s.key}>
            <Link to={s.to}>{m.admin.sections[s.key].title}</Link>
            <span className="muted">{m.admin.sections[s.key].summary}</span>
          </li>
        ))}
      </ul>
    </ConsolePage>
  );
}

/** A section a later step fills. */
export function Coming({ section }: { section: Section }) {
  return (
    <ConsolePage title={m.admin.sections[section].title}>
      <p className="lead">{m.admin.sections[section].summary}</p>
      <p>{m.admin.coming}</p>
    </ConsolePage>
  );
}
