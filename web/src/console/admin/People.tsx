// People: the list, searched by name, username or email address. People come from enrollment
// invitations, so "Invite someone" leads to a new invitation.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { m } from "../../messages";
import { when } from "../account";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, SearchBox } from "./components";
import { copyId, PagedTable } from "./DataTable";
import { must, usePaged, problemOf } from "./hooks";
import { writes, ifMatch, mergePatchJSON, problemKind } from "./resource";
import { forgetSubjects } from "./subjects";

export type User = components["schemas"]["User"];
export type UserStatus = components["schemas"]["UserStatus"];

export function statusBadge(status: UserStatus) {
  const tone = status === "active" ? "good" : status === "disabled" ? "bad" : "warn";
  return <Badge tone={tone}>{m.admin.people.status[status]}</Badge>;
}

export function People({ caller }: { caller: Caller }) {
  const navigate = useNavigate();
  const t = m.admin.table;
  const [q, setQ] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/users", { params: { query: { summary: true, ...(q ? { q } : {}), ...(page_token ? { page_token } : {}) } } })),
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
      <PagedTable
        paged={paged}
        label={m.admin.sections.people.title}
        empty={q ? m.admin.people.noMatch(q) : m.admin.people.none}
        nameOf={(u) => u.username}
        columns={[
          {
            id: "name",
            title: t.name,
            sort: (u) => u.display_name || u.username,
            cell: (u) => (
              <Link to="/admin/people/$userId" params={{ userId: u.id }}>
                {u.display_name || u.username}
              </Link>
            ),
          },
          { id: "username", title: t.username, sort: (u) => u.username, cell: (u) => u.username },
          { id: "email", title: t.email, sort: (u) => u.email ?? "", cell: (u) => u.email ?? "–" },
          { id: "status", title: t.status, sort: (u) => u.status, cell: (u) => statusBadge(u.status) },
          { id: "groups", title: t.groups, cell: (u) => u.summary?.groups.map((g) => g.name).join(", ") || "–" },
          {
            id: "last",
            title: t.lastSignIn,
            sort: (u) => Date.parse(u.summary?.last_sign_in_time ?? "") || 0,
            // None kept is not never: old sessions are cleaned up.
            cell: (u) => (u.summary?.last_sign_in_time ? when(u.summary.last_sign_in_time, Date.now()) : "–"),
          },
        ]}
        actions={(u) => [
          { id: "open", label: t.open, run: () => void navigate({ to: "/admin/people/$userId", params: { userId: u.id } }) },
          copyId(),
          // Someone who holds a role takes a higher one to change; the API says so.
          ...(writes(caller.roles).people
            ? [
                ...(u.status === "invited"
                  ? []
                  : [
                      {
                        id: "disable",
                        label: u.status === "disabled" ? t.enable : t.disable,
                        ...(u.status === "disabled"
                          ? {}
                          : { confirm: () => ({ title: m.admin.people.disableTitle(u.display_name || u.username), body: m.admin.people.disableBody, label: m.admin.people.disable }) }),
                        explain: (e: unknown) => (problemKind(problemOf(e)) === "last-owner" ? m.admin.people.lastOwnerStatus : undefined),
                        run: async () => {
                          const changed = must(
                            await api.PATCH("/users/{user_id}", {
                              params: { path: { user_id: u.id }, header: ifMatch(u.etag) },
                              body: { status: u.status === "disabled" ? "active" : "disabled" },
                              headers: mergePatchJSON,
                            }),
                          );
                          paged.update((x) => (x.id === changed.id ? { ...x, ...changed } : x));
                          return changed.status === "disabled" ? m.admin.people.disabled : m.admin.people.enabled;
                        },
                      },
                    ]),
                {
                  id: "delete",
                  label: t.delete,
                  confirm: () => ({ title: m.admin.people.deleteConfirm(u.username), body: m.admin.people.deleteBody, label: m.admin.people.delete, typed: true }),
                  explain: (e: unknown) => (problemKind(problemOf(e)) === "last-owner" ? m.admin.people.lastOwnerDelete : undefined),
                  run: async () => {
                    must(await api.DELETE("/users/{user_id}", { params: { path: { user_id: u.id }, header: ifMatch(u.etag) } }));
                    forgetSubjects();
                    paged.reload();
                  },
                },
              ]
            : []),
        ]}
      />
    </ConsolePage>
  );
}
