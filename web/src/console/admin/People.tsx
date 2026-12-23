// People: the list, searched by name, username or email address. People come from enrollment
// invitations, so "Invite someone" leads to a new invitation.

import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { m } from "../../messages";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, PagedList, SearchBox } from "./components";
import { must, usePaged } from "./hooks";
import { writes } from "./resource";

export type User = components["schemas"]["User"];
export type UserStatus = components["schemas"]["UserStatus"];

export function statusBadge(status: UserStatus) {
  const tone = status === "active" ? "good" : status === "disabled" ? "bad" : "warn";
  return <Badge tone={tone}>{m.admin.people.status[status]}</Badge>;
}

export function People({ caller }: { caller: Caller }) {
  const [q, setQ] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/users", { params: { query: { ...(q ? { q } : {}), ...(page_token ? { page_token } : {}) } } })),
    [q],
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
      <SearchBox label={m.admin.people.filterLabel} onSearch={setQ} />
      <PagedList paged={paged} label={m.admin.sections.people.title} empty={q ? m.admin.people.noMatch(q) : m.admin.people.none}>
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
