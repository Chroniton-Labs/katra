// Apps (DESIGN.md sections 5 and 11): applications and links in one list,
// each marked as one or the other, filtered by name and kind and sorted;
// adding one starts by asking which it is, then opens that one's form.
// Applications and links stay separate resources, each with its own page.
// Writes take the Applications manager, Administrator or Owner role.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { type AppKind, appRows, type AppRow, filterAppRows, type KindFilter, kindFilters } from "./apps";
import { Badge, Choices } from "./components";
import { copyId, DataTable, type RowAction } from "./DataTable";
import { all, must, useLoaded } from "./hooks";
import { allPolicies } from "./allPolicies";
import { ifMatch, mergePatchJSON, writes } from "./resource";
import type { TableColumn } from "./tables";
import { IconThumb } from "./TileIcon";

const t = m.admin.apps;

/** Every application and link: few enough to list, filter and sort here. */
async function loadAll(): Promise<AppRow[]> {
  const [applications, links] = await Promise.all([
    all(async (page_token) => must(await api.GET("/applications", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))),
    all(async (page_token) => must(await api.GET("/links", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))),
  ]);
  return appRows(applications, links);
}

export function BackToApps({ page }: { page: string }) {
  return <Trail to="/admin/apps" section={m.admin.sections.apps.title} page={page} />;
}

export function Apps({ caller }: { caller: Caller }) {
  const rows = useLoaded(loadAll, []);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<KindFilter>("all");
  const policies = useLoaded(allPolicies, []);
  const navigate = useNavigate();
  const open = (r: AppRow) =>
    void (r.kind === "application"
      ? navigate({ to: "/admin/applications/$applicationId", params: { applicationId: r.id } })
      : navigate({ to: "/admin/links/$linkId", params: { linkId: r.id } }));
  const shown = rows.data ? filterAppRows(rows.data, query, kind) : [];
  return (
    <ConsolePage title={m.admin.sections.apps.title}>
      <p className="lead">{t.lead}</p>
      {writes(caller.roles).applications && (
        <p>
          <Link to="/admin/apps/new" className="button button-primary button-inline">
            {t.add}
          </Link>
        </p>
      )}
      {/* What is listed may be out of date. */}
      <Alert>{rows.data ? rows.error || policies.error : policies.error}</Alert>
      <div role="search" className="admin-filter">
        <Field label={t.filterLabel} description={t.filterHint} value={query} onChange={setQuery} type="search" />
        <SelectField
          label={t.kindLabel}
          value={kind}
          onChange={(x) => setKind(x as KindFilter)}
          options={kindFilters.map((k) => ({ value: k, label: t.kinds[k] }))}
        />
      </div>
      {!rows.data ? (
        rows.error ? (
          <Alert>
            {rows.error}
            <div className="row">
              <Button variant="secondary" className="button-inline" onPress={() => void rows.reload()}>
                {m.admin.retry}
              </Button>
            </div>
          </Alert>
        ) : (
          <p role="status">{m.console.loading}</p>
        )
      ) : rows.data.length === 0 ? (
        <p className="muted">{t.none}</p>
      ) : (
        <>
          <p className="muted" role="status">
            {t.count(shown.length, rows.data.length)}
          </p>
          {shown.length === 0 ? (
            <p className="muted">{t.noMatch}</p>
          ) : (
            <DataTable
              label={t.listLabel}
              rows={shown}
              complete
              initialSort="name"
              nameOf={(r) => r.name}
              reload={() => void rows.reload()}
              columns={appColumns(policies.data ?? [])}
              actions={(r) => [
                { id: "open", label: m.admin.table.open, run: () => open(r) },
                copyId(),
                ...(writes(caller.roles).applications && !r.builtIn ? changes(r, rows.reload) : []),
              ]}
            />
          )}
        </>
      )}
    </ConsolePage>
  );
}

/** Turning an application off or on, and deleting either kind. */
function changes(r: AppRow, reload: () => Promise<unknown>): RowAction<AppRow>[] {
  const a = m.admin.applications;
  if (r.kind === "link") {
    return [
      {
        id: "delete",
        label: m.admin.table.delete,
        confirm: () => ({ title: m.admin.links.deleteConfirm(r.name), body: m.admin.links.deleteBody, label: m.admin.links.delete, typed: true }),
        run: async () => {
          must(await api.DELETE("/links/{link_id}", { params: { path: { link_id: r.id }, header: ifMatch(r.etag) } }));
          await reload();
        },
      },
    ];
  }
  return [
    {
      id: "disable",
      label: r.disabled ? m.admin.table.enable : m.admin.table.disable,
      ...(r.disabled ? {} : { confirm: () => ({ title: a.disableTitle(r.label), body: a.disableBody, label: m.admin.table.disable }) }),
      run: async () => {
        must(
          await api.PATCH("/applications/{application_id}", {
            params: { path: { application_id: r.id }, header: ifMatch(r.etag) },
            body: { disabled: !r.disabled },
            headers: mergePatchJSON,
          }),
        );
        await reload();
      },
    },
    {
      id: "delete",
      label: m.admin.table.delete,
      confirm: () => ({ title: a.deleteConfirm(r.name), body: a.deleteBody, label: a.delete, typed: true }),
      run: async () => {
        must(await api.DELETE("/applications/{application_id}", { params: { path: { application_id: r.id }, header: ifMatch(r.etag) } }));
        await reload();
      },
    },
  ];
}

function appColumns(policies: readonly { id: string; name: string }[]): TableColumn<AppRow>[] {
  const tt = m.admin.table;
  return [
    {
      id: "name",
      title: tt.name,
      sort: (r) => r.label,
      cell: (r) => (
        <span className="table-icon">
          <IconThumb label={r.label} iconUrl={r.iconUrl} />
          <span>
            {r.kind === "application" ? (
              <Link to="/admin/applications/$applicationId" params={{ applicationId: r.id }}>
                {r.label}
              </Link>
            ) : (
              <Link to="/admin/links/$linkId" params={{ linkId: r.id }}>
                {r.label}
              </Link>
            )}
            <span className="muted table-sub">{r.name}</span>
          </span>
        </span>
      ),
    },
    { id: "kind", title: tt.kind, sort: (r) => t.kind[r.kind], cell: (r) => t.kind[r.kind] },
    {
      id: "type",
      title: tt.type,
      sort: (r) => (r.application ? m.admin.applications.types[r.application].label : (r.url ?? "")),
      cell: (r) => (r.application ? m.admin.applications.types[r.application].label : r.url),
    },
    {
      id: "policy",
      title: tt.policy,
      cell: (r) =>
        r.kind === "link" ? "–" : r.policyId ? (policies.find((p) => p.id === r.policyId)?.name ?? "–") : <Badge tone="warn">{m.admin.applications.noOneSignsIn}</Badge>,
    },
    {
      id: "pq",
      title: tt.signing,
      sort: (r) => (r.postQuantum === undefined ? 2 : r.postQuantum ? 0 : 1),
      cell: (r) => (r.postQuantum === undefined ? "–" : <Badge tone={r.postQuantum ? "good" : "neutral"}>{r.postQuantum ? m.admin.postQuantum : m.admin.classical}</Badge>),
    },
    {
      id: "status",
      title: tt.status,
      sort: (r) => (r.disabled ? 1 : 0),
      cell: (r) => (
        <>
          <Badge tone={r.disabled ? "bad" : "good"}>{r.disabled ? m.admin.applications.disabled : m.admin.applications.stateEnabled}</Badge> {r.builtIn && <Badge>{m.admin.builtIn}</Badge>}{" "}
          {r.hidden && <Badge>{m.admin.links.hidden}</Badge>}
        </>
      ),
    },
  ];
}

/** Adding an app: first whether it signs in with Katra (an application) or only opens a URL (a link), then that one's form. */
export function NewApp() {
  const navigate = useNavigate();
  const [kind, setKind] = useState<AppKind>("application");
  return (
    <ConsolePage title={t.add}>
      <BackToApps page={t.add} />
      <p className="lead">{t.addLead}</p>
      <Form
        className="stack admin-form"
        onSubmit={(e) => {
          e.preventDefault();
          void navigate({ to: kind === "application" ? "/admin/applications/new" : "/admin/links/new" });
        }}
      >
        <Choices<AppKind>
          label={t.addChoice}
          name="kind"
          value={kind}
          onChange={setKind}
          choices={(["application", "link"] as const).map((k) => ({ value: k, label: t.choices[k].label, description: t.choices[k].description }))}
        />
        <div className="row">
          <Button type="submit" className="button-inline">
            {m.common.continue}
          </Button>
        </div>
      </Form>
    </ConsolePage>
  );
}
