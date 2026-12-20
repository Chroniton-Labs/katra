// People: the list, filtered by exact username. People come from enrollment
// invitations, so "Invite someone" leads to a new invitation.

import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { m } from "../../messages";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, NameFilter, PagedList } from "./components";
import { must, usePaged } from "./hooks";
import { writes } from "./resource";

export type User = components["schemas"]["User"];
export type UserStatus = components["schemas"]["UserStatus"];

export function statusBadge(status: UserStatus) {
  const tone = status === "active" ? "good" : status === "disabled" ? "bad" : "warn";
  return <Badge tone={tone}>{m.admin.people.status[status]}</Badge>;
}

export function People({ caller }: { caller: Caller }) {
  const [name, setName] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/users", { params: { query: { ...(name ? { name } : {}), ...(page_token ? { page_token } : {}) } } })),
    [name],
  );
  return (
    <ConsolePage title={m.admin.sections.people.title}>
      <p className="lead">{m.admin.people.lead}</p>
      {writes(caller.roles).people && (
        <p>
          <Link to="/admin/invitations/new" className="button button-primary button-inline">
            {m.admin.people.invite}
          </Link>
        </p>
      )}
      <NameFilter label={m.admin.people.filterLabel} value={name} onChange={setName} />
      <PagedList paged={paged} label={m.admin.sections.people.title} empty={name ? m.admin.people.noMatch(name) : m.admin.people.none}>
        {(u) => (
          <li key={u.id} className="item">
            <div className="item-text">
              <strong>
                <Link to="/admin/people/$userId" params={{ userId: u.id }}>
                  {u.display_name || u.username}
                </Link>
              </strong>
              <span className="muted">
                {u.username}
                {u.email && ` · ${u.email}`}
              </span>
            </div>
            {statusBadge(u.status)}
          </li>
        )}
      </PagedList>
    </ConsolePage>
  );
}
