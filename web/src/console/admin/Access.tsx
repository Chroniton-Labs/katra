// What a person may open and why, and what a group unlocks (DESIGN.md
// section 11), as the API decides it: the same rules as a sign-in.

import { Link } from "@tanstack/react-router";
import { m } from "../../messages";
import { Alert } from "../../ui/components";
import type { components } from "../api.gen";
import { api } from "../client";
import { must, useLoaded } from "./hooks";
import { IconThumb } from "./TileIcon";
import { type AppAccess, names, why } from "./why";

type LinkAccess = components["schemas"]["LinkAccess"];
type RoleAccess = components["schemas"]["RoleAccess"];

const t = m.admin.access;

function Apps({ apps, label }: { apps: readonly AppAccess[]; label: string }) {
  return (
    <ul className="items" aria-label={label}>
      {apps.map((a) => (
        <li key={a.application.id} className="item">
          <span className="table-icon">
            <IconThumb label={a.application.name} iconUrl={a.icon_url ?? null} />
            <span className="item-text">
              <strong>
                <Link to="/admin/applications/$applicationId" params={{ applicationId: a.application.id }}>
                  {a.application.name}
                </Link>
              </strong>
              <span className="muted">
                {why(a)}
                {a.access_policy && (
                  <>
                    {" · "}
                    <Link to="/admin/policies/$policyId" params={{ policyId: a.access_policy.id }}>
                      {a.access_policy.name}
                    </Link>
                  </>
                )}
              </span>
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function Links({ links, label }: { links: readonly LinkAccess[]; label: string }) {
  return (
    <ul className="items" aria-label={label}>
      {links.map((l) => (
        <li key={l.link.id} className="item">
          <div className="item-text">
            <strong>
              <Link to="/admin/links/$linkId" params={{ linkId: l.link.id }}>
                {l.link.name}
              </Link>
            </strong>
            <span className="muted">{l.groups.length > 0 ? t.through(names(l.groups)) : t.everyone}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

function Roles({ roles, own }: { roles: readonly RoleAccess[]; own?: string }) {
  return (
    <ul className="items" aria-label={t.roles}>
      {roles.map((r) => (
        <li key={`${r.role}:${r.group?.id ?? ""}`} className="item">
          <div className="item-text">
            <strong>{m.console.roles[r.role]}</strong>
            <span className="muted">{r.group && r.group.id !== own ? t.through([r.group.name]) : own ? "" : t.own}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

function usePersonAccess(userId: string) {
  return useLoaded(async () => must(await api.GET("/users/{user_id}/access", { params: { path: { user_id: userId } } })), [userId]);
}

function Waiting({ of }: { of: { error: string } }) {
  return of.error ? <Alert>{of.error}</Alert> : <p role="status">{m.console.loading}</p>;
}

export function PersonAccess({ userId, active }: { userId: string; active: boolean }) {
  const access = usePersonAccess(userId);
  const a = access.data;
  if (!a) return <Waiting of={access} />;
  const open = a.applications.filter((x) => x.outcome === "allowed");
  const closed = a.applications.filter((x) => x.outcome !== "allowed");
  return (
    <>
      <p className="muted">{t.lead}</p>
      {!active && <Alert tone="info">{t.inactive}</Alert>}
      <h2>{t.apps}</h2>
      {open.length > 0 ? <Apps apps={open} label={t.apps} /> : <p className="muted">{t.noApps}</p>}
      {closed.length > 0 && (
        <details>
          <summary>{t.closed(closed.length)}</summary>
          <Apps apps={closed} label={t.closed(closed.length)} />
        </details>
      )}
      <h2>{t.links}</h2>
      {a.links.length > 0 ? <Links links={a.links} label={t.links} /> : <p className="muted">{t.noLinks}</p>}
      <h2>{t.roles}</h2>
      {a.roles.length > 0 ? <Roles roles={a.roles} /> : <p className="muted">{t.noRoles}</p>}
    </>
  );
}

export function PersonGroups({ userId }: { userId: string }) {
  const access = usePersonAccess(userId);
  const a = access.data;
  if (!a) return <Waiting of={access} />;
  if (a.groups.length === 0) return <p className="muted">{t.noGroups}</p>;
  return (
    <ul className="items" aria-label={t.groups}>
      {a.groups.map((g) => (
        <li key={g.id} className="item">
          <div className="item-text">
            <strong>
              <Link to="/admin/groups/$groupId" params={{ groupId: g.id }}>
                {g.name}
              </Link>
            </strong>
            <span className="muted">{g.direct ? t.direct : t.nested}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

/** What group, by its ID, unlocks; read again when its name, which the answer uses, changes. */
export function Unlocks({ groupId, name }: { groupId: string; name: string }) {
  const access = useLoaded(async () => must(await api.GET("/groups/{group_id}/access", { params: { path: { group_id: groupId } } })), [groupId, name]);
  const a = access.data;
  return (
    <section aria-labelledby="unlocks">
      <h2 id="unlocks">{t.unlocks}</h2>
      <p className="muted">{t.unlocksHelp}</p>
      {!a ? (
        <Waiting of={access} />
      ) : (
        <>
          {a.inside.length > 0 && <p>{t.inside(names(a.inside))}</p>}
          {a.applications.length + a.links.length + a.roles.length === 0 && <p className="muted">{t.unlocksNone}</p>}
          {a.applications.length > 0 && (
            <>
              <h3>{t.unlockedApps}</h3>
              <Apps apps={a.applications} label={t.unlockedApps} />
            </>
          )}
          {a.links.length > 0 && (
            <>
              <h3>{t.unlockedLinks}</h3>
              <Links links={a.links} label={t.unlockedLinks} />
            </>
          )}
          {a.roles.length > 0 && (
            <>
              <h3>{t.roles}</h3>
              <Roles roles={a.roles} own={groupId} />
            </>
          )}
        </>
      )}
    </section>
  );
}
