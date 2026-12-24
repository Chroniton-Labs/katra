// Groups: the list, searched by name; a new group; one group's
// fields, members and deletion. A group that holds a role takes admin to
// change (its members administer Katra); the page knows only the group's
// own role bindings, and the API refuses the rest.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { useLeave, useUnsaved } from "../unsaved";
import { Unlocks } from "./Access";
import { ConfirmButton, LabelsField, ReadOnlyNote, SearchBox, SubjectName, SubjectPicker, useSubjectInfo } from "./components";
import { copyId, PagedTable } from "./DataTable";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded, usePaged } from "./hooks";
import {
  canChangeGroup,
  formatLabels,
  type FormErrors,
  formErrors,
  ifMatch,
  isStale,
  mergePatchJSON,
  parseLabels,
  problemKind,
  type Subject,
  subjectKey,
  writes,
} from "./resource";
import { directRoles, forgetSubjects } from "./subjects";

type Group = components["schemas"]["Group"];

interface GroupValues {
  name: string;
  description: string;
  labels: string;
}

const groupFields: Record<string, keyof GroupValues> = { name: "name", description: "description", labels: "labels" };

function groupBody(v: GroupValues): { body: components["schemas"]["GroupFields"] } | { errors: Record<string, string> } {
  const labels = parseLabels(v.labels);
  if ("error" in labels) return { errors: { labels: labels.error } };
  return { body: { name: v.name.trim(), description: v.description.trim(), labels: labels.labels } };
}

function GroupFieldset({ v, set, readOnly }: { v: GroupValues; set: <K extends keyof GroupValues>(k: K, x: GroupValues[K]) => void; readOnly?: boolean }) {
  return (
    <>
      <Field
        label={m.admin.groups.name}
        name="name"
        description={m.admin.nameHint}
        value={v.name}
        onChange={(x) => set("name", x)}
        isReadOnly={readOnly}
        isRequired
        autoComplete="off"
      />
      <Field label={m.admin.groups.description} name="description" value={v.description} onChange={(x) => set("description", x)} isReadOnly={readOnly} autoComplete="off" />
      <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
    </>
  );
}

export function Groups({ caller }: { caller: Caller }) {
  const navigate = useNavigate();
  const t = m.admin.table;
  const [q, setQ] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/groups", { params: { query: { summary: true, ...(q ? { q } : {}), ...(page_token ? { page_token } : {}) } } })),
    [q],
  );
  return (
    <ConsolePage title={m.admin.sections.groups.title}>
      <p className="lead">{m.admin.groups.lead}</p>
      {writes(caller.roles).people && (
        <p>
          <Link to="/admin/groups/new" className="button button-primary button-inline">
            {m.admin.groups.new}
          </Link>
        </p>
      )}
      <SearchBox label={m.admin.groups.filterLabel} onSearch={setQ} />
      <PagedTable
        paged={paged}
        label={m.admin.sections.groups.title}
        empty={q ? m.admin.groups.noMatch(q) : m.admin.groups.none}
        nameOf={(g) => g.name}
        columns={[
          {
            id: "name",
            title: t.name,
            sort: (g) => g.name,
            cell: (g) => (
              <>
                <Link to="/admin/groups/$groupId" params={{ groupId: g.id }}>
                  {g.name}
                </Link>
                {g.description && <div className="muted">{g.description}</div>}
              </>
            ),
          },
          { id: "members", title: m.admin.groups.members, sort: (g) => g.summary?.members ?? 0, cell: (g) => g.summary?.members ?? "" },
          { id: "used", title: t.usedBy, cell: (g) => (g.summary ? t.groupUse(g.summary.access_policies, g.summary.links) : "") },
          { id: "roles", title: t.roles, cell: (g) => g.summary?.roles.map((r) => m.console.roles[r]).join(", ") || "–" },
        ]}
        actions={(g) => [
          { id: "open", label: t.open, run: () => void navigate({ to: "/admin/groups/$groupId", params: { groupId: g.id } }) },
          copyId(),
          ...(canChangeGroup(writes(caller.roles), !!g.summary?.roles.length)
            ? [
                {
                  id: "delete",
                  label: t.delete,
                  confirm: () => ({ title: m.admin.groups.deleteConfirm(g.name), body: m.admin.groups.deleteBody, label: m.admin.groups.delete, typed: true }),
                  explain: (e: unknown) => (problemKind(problemOf(e)) === "in-use" ? m.admin.groups.inUse : undefined),
                  run: async () => {
                    must(await api.DELETE("/groups/{group_id}", { params: { path: { group_id: g.id }, header: ifMatch(g.etag) } }));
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

export function NewGroup() {
  const navigate = useNavigate();
  const leave = useLeave();
  const [v, setValues] = useState<GroupValues>({ name: "", description: "", labels: "" });
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  useUnsaved(!!(v.name || v.description || v.labels));
  const set = <K extends keyof GroupValues>(k: K, x: GroupValues[K]) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = groupBody(v);
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const g = must(await api.POST("/groups", { body: b.body }));
      setValues({ name: "", description: "", labels: "" });
      leave(() => void navigate({ to: "/admin/groups/$groupId", params: { groupId: g.id } }));
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, (f) => groupFields[f]) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={m.admin.groups.new}>
      <Trail to="/admin/groups" section={m.admin.sections.groups.title} page={m.admin.groups.new} />
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Alert>{errors.form}</Alert>
        <GroupFieldset v={v} set={set} />
        <div className="row">
          <Button type="submit" className="button-inline" isPending={saving}>
            {m.admin.groups.create}
          </Button>
        </div>
      </Form>
    </ConsolePage>
  );
}

export function GroupPage({ caller, groupId }: { caller: Caller; groupId: string }) {
  const group = useLoaded(async () => must(await api.GET("/groups/{group_id}", { params: { path: { group_id: groupId } } })), [groupId]);
  const roles = useLoaded(() => directRoles({ type: "group", id: groupId }), [groupId]);
  if (!group.data) {
    return (
      <ConsolePage title={m.admin.sections.groups.title}>
      <Trail to="/admin/groups" section={m.admin.sections.groups.title} page={m.admin.sections.groups.title} />
        {group.error ? <Alert>{group.missing ? m.admin.groups.missing : group.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const g = group.data;
  const holds = roles.data ?? [];
  const canChange = roles.data !== undefined && canChangeGroup(writes(caller.roles), holds.length > 0);
  return (
    <ConsolePage title={g.name}>
      <Trail to="/admin/groups" section={m.admin.sections.groups.title} page={g.name} />
      <p className="lead">
        {g.description && <span>{g.description} </span>}
        <span className="muted">{holds.length > 0 ? m.admin.groups.roles(holds.map((r) => m.console.roles[r])) : m.admin.groups.noRoles}</span>
      </p>
      <Alert>{roles.error}</Alert>
      {roles.data !== undefined && !canChange && <ReadOnlyNote>{holds.length > 0 ? m.admin.groups.needsAdmin : m.admin.groups.needsManager}</ReadOnlyNote>}
      <Members group={g} canChange={canChange} />
      <Unlocks groupId={g.id} name={g.name} />
      <GroupEditor group={group} canChange={canChange} />
      {canChange && <DeleteGroup group={group} />}
    </ConsolePage>
  );
}

function GroupEditor({ group, canChange }: { group: Loaded<Group>; canChange: boolean }) {
  const g = group.data!;
  const editor = useEditor({
    record: g,
    valuesOf: (r: Group): GroupValues => ({ name: r.name, description: r.description ?? "", labels: formatLabels(r.labels) }),
    bodyOf: groupBody,
    send: async (patch, etag) =>
      must(
        await api.PATCH("/groups/{group_id}", {
          params: { path: { group_id: g.id }, header: ifMatch(etag) },
          body: patch,
          headers: mergePatchJSON,
        }),
      ),
    reload: group.reload,
    onSaved: (r) => {
      group.set(r);
      forgetSubjects();
    },
    fieldOf: (f) => groupFields[f],
  });
  return (
    <section aria-labelledby="group-details">
      <h2 id="group-details">{m.admin.groups.details}</h2>
      <Form
        className="stack admin-form"
        validationBehavior="aria"
        validationErrors={editor.errors.fields}
        onSubmit={(e) => {
          e.preventDefault();
          void editor.save();
        }}
      >
        <Alert>{editor.errors.form}</Alert>
        <Alert tone="success">{editor.notice}</Alert>
        <GroupFieldset v={editor.values} set={editor.set} readOnly={!canChange} />
        {canChange && (
          <div className="row">
            <Button type="submit" className="button-inline" isPending={editor.saving}>
              {m.admin.save}
            </Button>
          </div>
        )}
      </Form>
    </section>
  );
}

function Members({ group, canChange }: { group: Group; canChange: boolean }) {
  const members = useLoaded(async () => must(await api.GET("/groups/{group_id}/members", { params: { path: { group_id: group.id } } })).items, [group.id]);
  const actions = useActions();
  const explain = (e: unknown) => (problemKind(problemOf(e)) === "group-cycle" ? m.admin.groups.cycle : undefined);
  const list = members.data ?? [];
  return (
    <section aria-labelledby="members">
      <h2 id="members">{m.admin.groups.members}</h2>
      <p className="muted">{m.admin.groups.membersHelp}</p>
      <Alert>{actions.error || members.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      {members.data && list.length === 0 && <p className="muted">{m.admin.groups.noMembers}</p>}
      {list.length > 0 && (
        <ul className="items" aria-label={m.admin.groups.members}>
          {list.map((s) => (
            <MemberRow
              key={subjectKey(s)}
              subject={s}
              canChange={canChange}
              isPending={actions.busy === subjectKey(s)}
              onRemove={(name) =>
                void actions
                  .run(subjectKey(s), async () => {
                    must(
                      await api.DELETE("/groups/{group_id}/members/{member_type}/{member_id}", {
                        params: { path: { group_id: group.id, member_type: s.type, member_id: s.id } },
                      }),
                    );
                    return m.admin.groups.memberRemoved(name);
                  })
                  .then(() => members.reload())
              }
            />
          ))}
        </ul>
      )}
      {canChange && (
        <SubjectPicker
          label={m.admin.groups.addMember}
          description={m.admin.groups.addMemberHelp}
          types={["user", "group", "service_account"]}
          exclude={[...list, { type: "group", id: group.id }]}
          isDisabled={actions.busy === "add"}
          onPick={(s) =>
            void actions
              .run(
                "add",
                async () => {
                  must(await api.POST("/groups/{group_id}/members", { params: { path: { group_id: group.id } }, body: { type: s.type, id: s.id } }));
                  return m.admin.groups.memberAdded(s.name);
                },
                explain,
              )
              .then(() => members.reload())
          }
        />
      )}
    </section>
  );
}

function MemberRow({
  subject,
  canChange,
  isPending,
  onRemove,
}: {
  subject: Subject;
  canChange: boolean;
  isPending: boolean;
  onRemove: (name: string) => void;
}) {
  const info = useSubjectInfo(subject);
  const name = info?.name ?? "";
  return (
    <li className="item">
      <div className="item-text">
        <SubjectName subject={subject} info={info} />
      </div>
      {canChange && (
        <Button
          variant="quiet"
          className="button-inline"
          aria-label={m.admin.groups.removeMemberLabel(name)}
          isPending={isPending}
          onPress={() => onRemove(name)}
        >
          {m.admin.remove}
        </Button>
      )}
    </li>
  );
}

function DeleteGroup({ group }: { group: Loaded<Group> }) {
  const g = group.data!;
  const navigate = useNavigate();
  const leave = useLeave();
  const actions = useActions();
  return (
    <section aria-labelledby="delete-group" className="danger">
      <h2 id="delete-group">{m.admin.groups.deleteTitle}</h2>
      <Alert>{actions.error}</Alert>
      <p className="muted">{m.admin.groups.deleteHelp}</p>
      <ConfirmButton
        label={m.admin.groups.delete}
        title={m.admin.groups.deleteConfirm(g.name)}
        body={<p>{m.admin.groups.deleteBody}</p>}
        confirmLabel={m.admin.groups.delete}
        typed={g.name}
        isPending={actions.busy === "delete"}
        onConfirm={() =>
          void actions
            .run(
              "delete",
              async () => {
                must(await api.DELETE("/groups/{group_id}", { params: { path: { group_id: g.id }, header: ifMatch(g.etag) } }));
              },
              (e) => {
                const p = problemOf(e);
                if (isStale(p)) {
                  void group.reload();
                  return m.admin.changedReloaded;
                }
                return problemKind(p) === "in-use" ? m.admin.groups.inUse : undefined;
              },
            )
            .then((ok) => {
              if (!ok) return;
              forgetSubjects();
              leave(() => void navigate({ to: "/admin/groups" }));
            })
        }
      />
    </section>
  );
}
