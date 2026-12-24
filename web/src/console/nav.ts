// The console's pages, as the sidebar groups them and the command palette
// lists them (DESIGN.md section 11). A page the person's roles can't read is
// absent; the API decides either way.

import { m } from "../messages";
import type { Role } from "./client";

const t = m.console.nav;

export const navGroups = [
  { key: "me", title: t.groups.me, items: [{ to: "/", title: t.apps }, { to: "/account", title: t.account }] },
  {
    key: "directory",
    title: t.groups.directory,
    items: [
      { to: "/admin/people", title: m.admin.sections.people.title },
      { to: "/admin/groups", title: m.admin.sections.groups.title },
      { to: "/admin/invitations", title: m.admin.sections.invitations.title },
      { to: "/admin/roles", title: m.admin.sections.roles.title },
    ],
  },
  {
    key: "access",
    title: t.groups.access,
    items: [
      { to: "/admin/apps", title: m.admin.sections.apps.title },
      { to: "/admin/policies", title: m.admin.sections.policies.title },
    ],
  },
  { key: "machines", title: t.groups.machines, items: [{ to: "/admin/service-accounts", title: m.admin.sections.serviceAccounts.title }] },
  {
    key: "installation",
    title: t.groups.installation,
    items: [
      { to: "/admin", title: m.admin.overview },
      { to: "/admin/audit", title: m.admin.sections.audit.title },
      { to: "/admin/settings", title: m.admin.sections.settings.title },
    ],
  },
] as const;

export type NavPath = (typeof navGroups)[number]["items"][number]["to"];
export interface NavGroup {
  key: string;
  title: string;
  items: readonly { to: NavPath; title: string }[];
}

const auditReaders: readonly Role[] = ["auditor", "admin", "owner"];

/** The groups a person with roles sees: their own pages always, the rest with any role, the audit log with one that reads it. */
export function navFor(roles: readonly Role[]): NavGroup[] {
  if (roles.length === 0) return navGroups.filter((g) => g.key === "me");
  const audit = roles.some((r) => auditReaders.includes(r));
  return navGroups.map((g) => ({ ...g, items: (g.items as NavGroup["items"]).filter((i) => i.to !== "/admin/audit" || audit) }));
}
