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
import { initials } from "../apps";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { type AppKind, appRows, type AppRow, type AppSort, appSorts, filterAppRows, type KindFilter, kindFilters, sortAppRows } from "./apps";
import { Badge, Choices, SelectField } from "./components";
import { all, must, useLoaded } from "./hooks";
import { writes } from "./resource";

const t = m.admin.apps;

/** Every application and link: few enough to list, filter and sort here. */
async function loadAll(): Promise<AppRow[]> {
  const [applications, links] = await Promise.all([
    all(async (page_token) => must(await api.GET("/applications", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))),
    all(async (page_token) => must(await api.GET("/links", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } }))),
  ]);
  return appRows(applications, links);
}

export function BackToApps() {
  return (
    <p className="back">
      <Link to="/admin/apps">{t.back}</Link>
    </p>
  );
}

export function Apps({ caller }: { caller: Caller }) {
  const rows = useLoaded(loadAll, []);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<KindFilter>("all");
  const [sort, setSort] = useState<AppSort>("name-asc");
  const shown = rows.data ? sortAppRows(filterAppRows(rows.data, query, kind), sort) : [];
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
      <div role="search" className="admin-filter">
        <Field label={t.filterLabel} description={t.filterHint} value={query} onChange={setQuery} type="search" />
        <SelectField
          label={t.kindLabel}
          value={kind}
          onChange={(x) => setKind(x as KindFilter)}
          options={kindFilters.map((k) => ({ value: k, label: t.kinds[k] }))}
        />
        <SelectField label={t.sortLabel} value={sort} onChange={(x) => setSort(x as AppSort)} options={appSorts.map((s) => ({ value: s, label: t.sorts[s] }))} />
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
            <ul className="items" aria-label={t.listLabel}>
              {shown.map((r) => (
                <AppItem key={`${r.kind}:${r.id}`} row={r} />
              ))}
            </ul>
          )}
        </>
      )}
    </ConsolePage>
  );
}

function AppItem({ row: r }: { row: AppRow }) {
  return (
    <li className="item icon-item">
      {r.iconUrl ? (
        <img className="icon-thumb" src={r.iconUrl} alt="" width={48} height={48} />
      ) : (
        <span className="icon-thumb icon-none" aria-hidden="true">
          {initials(r.label)}
        </span>
      )}
      <div className="item-text">
        <strong>
          {r.kind === "application" ? (
            <Link to="/admin/applications/$applicationId" params={{ applicationId: r.id }}>
              {r.label}
            </Link>
          ) : (
            <Link to="/admin/links/$linkId" params={{ linkId: r.id }}>
              {r.label}
            </Link>
          )}
        </strong>
        <span className="muted">
          {r.name} · {r.application ? m.admin.applications.types[r.application].label : r.url}
        </span>
      </div>
      <div className="item-actions">
        <Badge tone={r.kind === "application" ? "good" : "neutral"}>{t.kind[r.kind]}</Badge>
        {r.builtIn && <Badge>{m.admin.builtIn}</Badge>}
        {r.disabled && <Badge tone="bad">{m.admin.applications.disabled}</Badge>}
        {r.hidden && <Badge>{m.admin.links.hidden}</Badge>}
      </div>
    </li>
  );
}

/** Adding an app: first whether it signs in with Katra (an application) or only opens a URL (a link), then that one's form. */
export function NewApp() {
  const navigate = useNavigate();
  const [kind, setKind] = useState<AppKind>("application");
  return (
    <ConsolePage title={t.add}>
      <BackToApps />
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
