// Service accounts (DESIGN.md sections 5 and 9): the list, filtered by exact
// name; a new one; one service account's fields, whether it is enabled, its
// keys, the roles it holds, and deleting it. Writes take the Administrator
// or Owner role.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { when } from "../account";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { useLeave, useUnsaved } from "../unsaved";
import { issuerURLs } from "./applications";
import { Badge, ConfirmButton, CopyValue, DeleteSection, LabelsField, ReadOnlyNote, SearchBox } from "./components";
import { copyId, PagedTable } from "./DataTable";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded, usePaged } from "./hooks";
import { ClientKeys } from "./Keys";
import { formatLabels, type FormErrors, formErrors, ifMatch, isStale, mergePatchJSON, parseLabels, problemKind, writes } from "./resource";
import { directRoles, forgetSubjects } from "./subjects";

type ServiceAccount = components["schemas"]["ServiceAccount"];
type ServiceAccountFields = components["schemas"]["ServiceAccountFields"];

const t = m.admin.serviceAccounts;

interface Values {
  name: string;
  description: string;
  labels: string;
}

const fieldOf = (f: string) => (["name", "description", "labels"].includes(f) ? f : undefined);

function body(v: Values): { body: Omit<ServiceAccountFields, "disabled"> } | { errors: Record<string, string> } {
  const labels = parseLabels(v.labels);
  if ("error" in labels) return { errors: { labels: labels.error } };
  return { body: { name: v.name.trim(), description: v.description.trim(), labels: labels.labels } };
}

function Fieldset({ v, set, readOnly }: { v: Values; set: <K extends keyof Values>(k: K, x: Values[K]) => void; readOnly?: boolean }) {
  return (
    <>
      <Field label={t.name} name="name" description={m.admin.nameHint} value={v.name} onChange={(x) => set("name", x)} isReadOnly={readOnly} isRequired autoComplete="off" />
      <Field label={t.description} name="description" value={v.description} onChange={(x) => set("description", x)} isReadOnly={readOnly} autoComplete="off" />
      <LabelsField value={v.labels} onChange={(x) => set("labels", x)} isDisabled={readOnly} />
    </>
  );
}

function BackToList({ page }: { page: string }) {
  return <Trail to="/admin/service-accounts" section={m.admin.sections.serviceAccounts.title} page={page} />;
}

export function ServiceAccounts({ caller }: { caller: Caller }) {
  const navigate = useNavigate();
  const tt = m.admin.table;
  const [q, setQ] = useState("");
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/service-accounts", { params: { query: { summary: true, ...(q ? { q } : {}), ...(page_token ? { page_token } : {}) } } })),
    [q],
  );
  return (
    <ConsolePage title={m.admin.sections.serviceAccounts.title}>
      <p className="lead">{t.lead}</p>
      {writes(caller.roles).serviceAccounts && (
        <p>
          <Link to="/admin/service-accounts/new" className="button button-primary button-inline">
            {t.new}
          </Link>
        </p>
      )}
      <SearchBox label={t.filterLabel} onSearch={setQ} />
      <PagedTable
        paged={paged}
        label={m.admin.sections.serviceAccounts.title}
        empty={q ? t.noMatch(q) : t.none}
        nameOf={(s) => s.name}
        columns={[
          {
            id: "name",
            title: tt.name,
            sort: (s) => s.name,
            cell: (s) => (
              <>
                <Link to="/admin/service-accounts/$serviceAccountId" params={{ serviceAccountId: s.id }}>
                  {s.name}
                </Link>{" "}
                {s.disabled && <Badge tone="bad">{t.disabledBadge}</Badge>}
                {s.description && <div className="muted">{s.description}</div>}
              </>
            ),
          },
          { id: "roles", title: tt.roles, cell: (s) => s.summary?.roles.map((r) => m.console.roles[r]).join(", ") || "–" },
          { id: "keys", title: tt.keys, sort: (s) => s.summary?.keys ?? 0, cell: (s) => s.summary?.keys ?? "" },
          { id: "last", title: tt.lastUsed, sort: (s) => Date.parse(s.summary?.last_use_time ?? "") || 0, cell: (s) => (s.summary?.last_use_time ? when(s.summary.last_use_time, Date.now()) : "–") },
        ]}
        actions={(s) => [
          { id: "open", label: tt.open, run: () => void navigate({ to: "/admin/service-accounts/$serviceAccountId", params: { serviceAccountId: s.id } }) },
          copyId(),
          ...(writes(caller.roles).serviceAccounts
            ? [
                {
                  id: "disable",
                  label: s.disabled ? tt.enable : tt.disable,
                  ...(s.disabled ? {} : { confirm: () => ({ title: t.disableTitle(s.name), body: t.disableBody, label: t.disable }) }),
                  run: async () => {
                    const changed = must(
                      await api.PATCH("/service-accounts/{service_account_id}", {
                        params: { path: { service_account_id: s.id }, header: ifMatch(s.etag) },
                        body: { disabled: !s.disabled },
                        headers: mergePatchJSON,
                      }),
                    );
                    paged.update((x) => (x.id === changed.id ? { ...x, ...changed } : x));
                    return changed.disabled ? t.disabledNotice : t.enabledNotice;
                  },
                },
                {
                  id: "delete",
                  label: tt.delete,
                  confirm: () => ({ title: t.deleteConfirm(s.name), body: t.deleteBody, label: t.delete, typed: true }),
                  explain: (e: unknown) => (problemKind(problemOf(e)) === "in-use" ? t.inUse : undefined),
                  run: async () => {
                    must(await api.DELETE("/service-accounts/{service_account_id}", { params: { path: { service_account_id: s.id }, header: ifMatch(s.etag) } }));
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

export function NewServiceAccount() {
  const navigate = useNavigate();
  const leave = useLeave();
  const [v, setValues] = useState<Values>({ name: "", description: "", labels: "" });
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  useUnsaved(!!(v.name || v.description || v.labels));
  const set = <K extends keyof Values>(k: K, x: Values[K]) => setValues((old) => ({ ...old, [k]: x }));

  const submit = async () => {
    const b = body(v);
    if ("errors" in b) {
      setErrors({ fields: b.errors, form: "" });
      return;
    }
    setErrors({ fields: {}, form: "" });
    setSaving(true);
    try {
      const s = must(await api.POST("/service-accounts", { body: b.body }));
      setValues({ name: "", description: "", labels: "" });
      forgetSubjects();
      leave(() => void navigate({ to: "/admin/service-accounts/$serviceAccountId", params: { serviceAccountId: s.id } }));
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, fieldOf) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ConsolePage title={t.new}>
      <BackToList page={t.new} />
      <p className="lead">{t.newLead}</p>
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
        <Fieldset v={v} set={set} />
        <div className="row">
          <Button type="submit" className="button-inline" isPending={saving}>
            {t.create}
          </Button>
        </div>
      </Form>
    </ConsolePage>
  );
}

export function ServiceAccountPage({ caller, serviceAccountId }: { caller: Caller; serviceAccountId: string }) {
  const navigate = useNavigate();
  const leave = useLeave();
  const sa = useLoaded(
    async () => must(await api.GET("/service-accounts/{service_account_id}", { params: { path: { service_account_id: serviceAccountId } } })),
    [serviceAccountId],
  );
  if (!sa.data) {
    return (
      <ConsolePage title={m.admin.sections.serviceAccounts.title}>
        <BackToList page={m.admin.sections.serviceAccounts.title} />
        {sa.error ? <Alert>{sa.missing ? t.missing : sa.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const s = sa.data;
  const canChange = writes(caller.roles).serviceAccounts;
  return (
    <ConsolePage title={s.name}>
      <BackToList page={s.name} />
      <p className="lead person-summary">
        {s.disabled ? <Badge tone="bad">{t.disabledBadge}</Badge> : <Badge tone="good">{t.enabledBadge}</Badge>}
        {s.description && <span>{s.description}</span>}
      </p>
      {!canChange && <ReadOnlyNote>{t.needsAdmin}</ReadOnlyNote>}
      <section aria-labelledby="connect">
        <h2 id="connect">{t.connect}</h2>
        <p className="muted">{t.connectHelp}</p>
        <dl className="facts">
          <CopyValue label={t.clientId} value={s.client_id} />
          <CopyValue label={t.tokenEndpoint} value={issuerURLs(window.location.origin).token} />
        </dl>
      </section>
      <Details sa={sa} canChange={canChange} />
      <Status sa={sa} canChange={canChange} />
      <ClientKeys owner={{ type: "service_account", id: s.id }} kinds={["public_key", "secret"]} canChange={canChange} lead={m.admin.keys.leadServiceAccount} />
      <Roles serviceAccountId={s.id} />
      {canChange && (
        <DeleteSection
          title={t.deleteTitle}
          help={t.deleteHelp}
          label={t.delete}
          confirmTitle={t.deleteConfirm(s.name)}
          body={t.deleteBody}
          typed={s.name}
          inUse={t.inUse}
          onDelete={async () => {
            must(await api.DELETE("/service-accounts/{service_account_id}", { params: { path: { service_account_id: s.id }, header: ifMatch(s.etag) } }));
          }}
          onDeleted={() => {
            forgetSubjects();
            leave(() => void navigate({ to: "/admin/service-accounts" }));
          }}
          reload={() => void sa.reload()}
        />
      )}
    </ConsolePage>
  );
}

async function patchServiceAccount(id: string, patch: Record<string, unknown>, etag: string): Promise<ServiceAccount> {
  return must(
    await api.PATCH("/service-accounts/{service_account_id}", {
      params: { path: { service_account_id: id }, header: ifMatch(etag) },
      body: patch,
      headers: mergePatchJSON,
    }),
  );
}

function Details({ sa, canChange }: { sa: Loaded<ServiceAccount>; canChange: boolean }) {
  const s = sa.data!;
  const editor = useEditor({
    record: s,
    valuesOf: (r: ServiceAccount): Values => ({ name: r.name, description: r.description ?? "", labels: formatLabels(r.labels) }),
    bodyOf: body,
    send: (patch, etag) => patchServiceAccount(s.id, patch, etag),
    reload: sa.reload,
    onSaved: (r) => {
      sa.set(r);
      forgetSubjects();
    },
    fieldOf,
  });
  return (
    <section aria-labelledby="sa-details">
      <h2 id="sa-details">{t.details}</h2>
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
        <Fieldset v={editor.values} set={editor.set} readOnly={!canChange} />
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

function Status({ sa, canChange }: { sa: Loaded<ServiceAccount>; canChange: boolean }) {
  const s = sa.data!;
  const actions = useActions();
  const setDisabled = (disabled: boolean) =>
    actions.run(
      "status",
      async () => {
        sa.set(await patchServiceAccount(s.id, { disabled }, s.etag));
        return disabled ? t.disabledNotice : t.enabledNotice;
      },
      (e) => {
        if (!isStale(problemOf(e))) return undefined;
        void sa.reload();
        return m.admin.changedReloaded;
      },
    );
  return (
    <section aria-labelledby="sa-status">
      <h2 id="sa-status">{t.statusTitle}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <p>{s.disabled ? t.statusDisabled : t.statusEnabled}</p>
      {canChange && !s.disabled && (
        <ConfirmButton
          label={t.disable}
          title={t.disableTitle(s.name)}
          body={<p>{t.disableBody}</p>}
          confirmLabel={t.disable}
          isPending={actions.busy === "status"}
          onConfirm={() => void setDisabled(true)}
        />
      )}
      {canChange && s.disabled && (
        <Button variant="secondary" className="button-inline" isPending={actions.busy === "status"} onPress={() => void setDisabled(false)}>
          {t.enable}
        </Button>
      )}
    </section>
  );
}

/** The roles bound to the service account itself; granting and revoking is on Roles. */
function Roles({ serviceAccountId }: { serviceAccountId: string }) {
  const roles = useLoaded(() => directRoles({ type: "service_account", id: serviceAccountId }), [serviceAccountId]);
  return (
    <section aria-labelledby="sa-roles">
      <h2 id="sa-roles">{t.roles}</h2>
      <Alert>{roles.error}</Alert>
      {roles.data && <p>{roles.data.length > 0 ? t.holds(roles.data.map((r) => m.console.roles[r])) : t.noRoles}</p>}
      <p className="muted">{t.rolesHelp}</p>
      <p>
        <Link to="/admin/roles">{t.manageRoles}</Link>
      </p>
    </section>
  );
}
