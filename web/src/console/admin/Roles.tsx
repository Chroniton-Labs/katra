// Roles: who holds which of Katra's built-in roles (DESIGN.md section 5),
// granting and revoking them. Role bindings take admin; owner bindings take
// owner, are held by people only, and the last one stays.

import { useState } from "react";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button } from "../../ui/components";
import { when } from "../account";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Choices, ConfirmButton, PagedList, ReadOnlyNote, SubjectName, SubjectPicker, useSubjectInfo } from "./components";
import { must, problemOf, useActions, usePaged } from "./hooks";
import { canManageRole, grantableRoles, problemKind, type Role, writes } from "./resource";
import { forgetSubjects, type RoleBinding, type SubjectInfo } from "./subjects";

const roleOrder: Role[] = ["owner", "admin", "user-manager", "app-manager", "auditor"];

export function Roles({ caller }: { caller: Caller }) {
  const w = writes(caller.roles);
  const paged = usePaged(async (page_token) => must(await api.GET("/role-bindings", { params: { query: page_token ? { page_token } : {} } })), []);
  const actions = useActions();
  // The one rule revoking can break: the last owner binding stays.
  const explain = (e: unknown) => (problemKind(problemOf(e)) === "last-owner" ? m.admin.roles.lastOwner : undefined);
  return (
    <ConsolePage title={m.admin.sections.roles.title}>
      <p className="lead">{m.admin.roles.lead}</p>
      <dl className="facts role-help">
        {roleOrder.map((r) => (
          <div key={r} className="contents">
            <dt>{m.console.roles[r]}</dt>
            <dd>{m.admin.roles.about[r]}</dd>
          </div>
        ))}
      </dl>
      {w.roleBindings ? <Grant w={w} onGranted={paged.reload} /> : <ReadOnlyNote>{m.admin.roles.needsAdmin}</ReadOnlyNote>}
      <h2>{m.admin.roles.bindings}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <PagedList paged={paged} label={m.admin.roles.bindings} empty={m.admin.roles.none}>
        {(b) => (
          <BindingRow
            key={b.id}
            binding={b}
            canRevoke={canManageRole(w, b.role)}
            isPending={actions.busy === b.id}
            onRevoke={(name) =>
              void actions
                .run(
                  b.id,
                  async () => {
                    must(await api.DELETE("/role-bindings/{role_binding_id}", { params: { path: { role_binding_id: b.id } } }));
                    return m.admin.roles.revoked(m.console.roles[b.role], name);
                  },
                  explain,
                )
                .then(paged.reload)
            }
          />
        )}
      </PagedList>
    </ConsolePage>
  );
}

function BindingRow({
  binding: b,
  canRevoke,
  isPending,
  onRevoke,
}: {
  binding: RoleBinding;
  canRevoke: boolean;
  isPending: boolean;
  onRevoke: (name: string) => void;
}) {
  const info = useSubjectInfo(b.subject);
  const name = info?.name ?? "";
  const role = m.console.roles[b.role];
  return (
    <li className="item">
      <div className="item-text">
        <SubjectName subject={b.subject} info={info} />
        <span className="muted">{m.admin.roles.granted(role, when(b.create_time, Date.now()))}</span>
      </div>
      <div className="item-actions">
        <span className="pill pill-neutral">{role}</span>
        {canRevoke && (
          <ConfirmButton
            variant="quiet"
            label={m.admin.roles.revoke}
            ariaLabel={m.admin.roles.revokeLabel(role, name)}
            title={m.admin.roles.revokeTitle(role, name)}
            body={<p>{m.admin.roles.revokeBody}</p>}
            confirmLabel={m.admin.roles.revoke}
            isPending={isPending}
            onConfirm={() => onRevoke(name)}
          />
        )}
      </div>
    </li>
  );
}

function Grant({ w, onGranted }: { w: ReturnType<typeof writes>; onGranted: () => void }) {
  const [subject, setSubject] = useState<SubjectInfo | null>(null);
  const [role, setRole] = useState<Role | null>(null);
  const actions = useActions();
  const allowed = subject ? grantableRoles(subject.type) : roleOrder;
  const grant = (s: SubjectInfo, r: Role) =>
    actions
      .run(
        "grant",
        async () => {
          must(await api.POST("/role-bindings", { body: { subject: { type: s.type, id: s.id }, role: r } }));
          forgetSubjects();
          return m.admin.roles.grantedTo(m.console.roles[r], s.name);
        },
        (e) => {
          const p = problemOf(e);
          if (problemKind(p) === "already-granted") return m.admin.roles.alreadyGranted(m.console.roles[r], s.name);
          const reason = p?.errors?.find((f) => f.field === "role")?.reason;
          return reason ? m.admin.roles.refused(reason) : undefined;
        },
      )
      .then((ok) => {
        if (!ok) return;
        setSubject(null);
        setRole(null);
        onGranted();
      });
  return (
    <section aria-labelledby="grant">
      <h2 id="grant">{m.admin.roles.grant}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <Form
        className="stack admin-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (subject && role) void grant(subject, role);
        }}
      >
        {subject ? (
          <p>
            <SubjectName subject={subject} info={subject} />{" "}
            <Button variant="quiet" className="button-inline" onPress={() => setSubject(null)}>
              {m.admin.invitations.change}
            </Button>
          </p>
        ) : (
          <SubjectPicker
            label={m.admin.roles.subjectLabel}
            description={m.admin.roles.subjectHelp}
            types={["user", "group", "service_account"]}
            onPick={(s) => {
              setSubject(s);
              if (role === "owner" && s.type !== "user") setRole(null);
            }}
          />
        )}
        <Choices<Role>
          label={m.admin.roles.roleLabel}
          value={role}
          onChange={setRole}
          choices={roleOrder.map((r) => ({
            value: r,
            label: m.console.roles[r],
            description: r === "owner" ? m.admin.roles.ownerNote : undefined,
            isDisabled: !canManageRole(w, r) || !allowed.includes(r),
          }))}
        />
        <div className="row">
          <Button type="submit" className="button-inline" isPending={actions.busy === "grant"} isDisabled={!subject || !role}>
            {m.admin.roles.grantButton}
          </Button>
        </div>
      </Form>
    </section>
  );
}
