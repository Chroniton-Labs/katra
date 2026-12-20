// The audit log (DESIGN.md sections 9 and 15): every event Katra records,
// newest first, a page at a time, filtered by who acted, the action, the
// target, the outcome and a time range, as the API filters them (exactly).
// Reading it takes the Auditor, Administrator or Owner role.

import { type ReactNode, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Button, Field } from "../../ui/components";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, PagedList, ReadOnlyNote, SelectField, SubjectName, SubjectPicker } from "./components";
import { must, usePaged } from "./hooks";
import { writes } from "./resource";
import {
  actorSubject,
  actorTypes,
  type AuditEvent,
  type AuditFilter,
  type AuditQuery,
  auditQuery,
  auditResults,
  detailEntries,
  emptyFilter,
  eventTime,
  namesActor,
  resultTone,
  targetLabel,
  targetTypes,
} from "./audit";

const t = m.admin.audit;

export function Audit({ caller }: { caller: Caller }) {
  const title = m.admin.sections.audit.title;
  if (!writes(caller.roles).auditLog) {
    return (
      <ConsolePage title={title}>
        <p className="lead">{t.lead}</p>
        <ReadOnlyNote>{t.needsRole}</ReadOnlyNote>
      </ConsolePage>
    );
  }
  return <AuditLog />;
}

function AuditLog() {
  const [query, setQuery] = useState<AuditQuery>({});
  const filtered = Object.keys(query).length > 0;
  const paged = usePaged(
    async (page_token) => must(await api.GET("/audit-events", { params: { query: { ...query, ...(page_token ? { page_token } : {}) } } })),
    [JSON.stringify(query)],
  );
  return (
    <ConsolePage title={m.admin.sections.audit.title}>
      <p className="lead">{t.lead}</p>
      <Filters onApply={setQuery} />
      <h2>{t.events}</h2>
      <PagedList paged={paged} label={t.events} empty={filtered ? t.noMatch : t.none}>
        {(e) => <Event key={e.id} e={e} />}
      </PagedList>
    </ConsolePage>
  );
}

function Filters({ onApply }: { onApply: (q: AuditQuery) => void }) {
  const [f, setFilter] = useState<AuditFilter>(emptyFilter);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const set = <K extends keyof AuditFilter>(k: K, v: AuditFilter[K]) => setFilter((old) => ({ ...old, [k]: v }));
  const apply = (next: AuditFilter) => {
    const q = auditQuery(next);
    if ("errors" in q) {
      setErrors(q.errors);
      return;
    }
    setErrors({});
    onApply(q.query);
  };
  return (
    <section aria-labelledby="audit-filters">
      <h2 id="audit-filters">{t.filters}</h2>
      <Form
        role="search"
        aria-labelledby="audit-filters"
        className="admin-filter audit-filter"
        validationBehavior="aria"
        validationErrors={errors}
        onSubmit={(e) => {
          e.preventDefault();
          apply(f);
        }}
      >
        <SelectField
          label={t.actorType}
          name="actor_type"
          value={f.actor_type}
          onChange={(v) => setFilter((old) => ({ ...old, actor_type: v as AuditFilter["actor_type"], actor_id: "" }))}
          options={[{ value: "", label: t.actorTypes.any }, ...actorTypes.map((a) => ({ value: a, label: t.actorTypes[a] }))]}
        />
        {namesActor(f.actor_type) &&
          (f.actor_id ? (
            <div className="audit-actor">
              <span className="muted">{t.actorChosen}</span>
              <SubjectName subject={{ type: f.actor_type, id: f.actor_id }} plain />
              <Button variant="quiet" className="button-inline" onPress={() => set("actor_id", "")}>
                {t.actorClear}
              </Button>
            </div>
          ) : (
            <SubjectPicker key={f.actor_type} label={t.actor} description={t.actorHint} types={[f.actor_type]} onPick={(s) => set("actor_id", s.id)} />
          ))}
        <Field label={t.action} name="action" description={t.actionHint} value={f.action} onChange={(v) => set("action", v)} />
        <SelectField
          label={t.targetType}
          name="target_type"
          value={f.target_type}
          onChange={(v) => set("target_type", v)}
          options={[{ value: "", label: t.targetTypes.any }, ...targetTypes.map((k) => ({ value: k, label: t.targetTypes[k] }))]}
        />
        <Field label={t.targetId} name="target_id" description={t.targetIdHint} value={f.target_id} onChange={(v) => set("target_id", v)} />
        <SelectField
          label={t.result}
          name="result"
          value={f.result}
          onChange={(v) => set("result", v as AuditFilter["result"])}
          options={[{ value: "", label: t.results.any }, ...auditResults.map((r) => ({ value: r, label: t.results[r] }))]}
        />
        <Field
          label={t.since}
          name="since"
          type="datetime-local"
          description={t.sinceHint}
          value={f.since}
          onChange={(v) => set("since", v)}
        />
        <Field
          label={t.until}
          name="until"
          type="datetime-local"
          description={t.untilHint}
          value={f.until}
          onChange={(v) => set("until", v)}
        />
        <div className="row">
          <Button type="submit" variant="secondary" className="button-inline">
            {t.apply}
          </Button>
          <Button
            variant="quiet"
            className="button-inline"
            onPress={() => {
              setFilter(emptyFilter);
              apply(emptyFilter);
            }}
          >
            {t.clear}
          </Button>
        </div>
      </Form>
    </section>
  );
}

function Event({ e }: { e: AuditEvent }) {
  const details = detailEntries(e.details);
  return (
    <li className="item audit-event">
      <div className="item-text">
        <div className="audit-head">
          <code className="audit-action">{e.action}</code>
          <Badge tone={resultTone(e.result)}>{t.results[e.result]}</Badge>
          <time dateTime={e.time} className="muted">
            {eventTime(e.time)}
          </time>
        </div>
        <dl className="facts">
          <dt>{t.who}</dt>
          <dd>
            <Actor e={e} />
          </dd>
          <dt>{t.target}</dt>
          <dd>
            <Target e={e} />
          </dd>
          {e.source_address && (
            <>
              <dt>{t.address}</dt>
              <dd>{e.source_address}</dd>
            </>
          )}
          <dt>{t.details}</dt>
          <dd>
            {details.length === 0 ? (
              <span className="muted">{t.noDetails}</span>
            ) : (
              <ul className="audit-details">
                {details.map(([k, v]) => (
                  <li key={k}>
                    <code>{k}</code>: {v}
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </dl>
      </div>
    </li>
  );
}

function Actor({ e }: { e: AuditEvent }) {
  const s = actorSubject(e.actor);
  if (s) return <SubjectName subject={s} />;
  return <span>{e.actor.type === "system" ? t.actors.system : t.actors.anonymous}</span>;
}

/** The kind of target in words: those the console knows by name, else as recorded. */
function kindOf(type: string): string {
  return (targetTypes as readonly string[]).includes(type) ? t.targetTypes[type as (typeof targetTypes)[number]] : type;
}

/** The target, linking to its page where the console has one. */
function Target({ e }: { e: AuditEvent }) {
  const { type, id } = e.target;
  const label = targetLabel(e);
  const kind = (link: ReactNode) => (
    <span className="subject">
      <strong>{link}</strong>
      <span className="muted">{kindOf(type)}</span>
    </span>
  );
  switch (type) {
    case "user":
    case "group":
    case "service_account":
      return <SubjectName subject={{ type, id }} />;
    case "application":
      return kind(
        <Link to="/admin/applications/$applicationId" params={{ applicationId: id }}>
          {label}
        </Link>,
      );
    case "access_policy":
      return kind(
        <Link to="/admin/policies/$policyId" params={{ policyId: id }}>
          {label}
        </Link>,
      );
    case "link":
      return kind(
        <Link to="/admin/links/$linkId" params={{ linkId: id }}>
          {label}
        </Link>,
      );
    case "icon":
      return kind(
        <Link to="/admin/icons/$iconId" params={{ iconId: id }}>
          {label}
        </Link>,
      );
    case "settings":
      return kind(<Link to="/admin/settings">{m.admin.sections.settings.title}</Link>);
    default:
      return kind(<span className="audit-id">{label}</span>);
  }
}
