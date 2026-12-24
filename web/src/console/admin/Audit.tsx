// The audit log (DESIGN.md sections 9 and 15): every event Katra records,
// newest first, day by day, a sentence each with the exact record behind it;
// by category, and filtered exactly by who acted, the action, the target,
// the outcome and a time range.
// Reading it takes the Auditor, Administrator or Owner role.

import { type ReactNode, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Form, ToggleButton, ToggleButtonGroup } from "react-aria-components";
import { m } from "../../messages";
import { Button, Field } from "../../ui/components";
import { SelectField } from "../../ui/SelectField";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Badge, ReadOnlyNote, SubjectLink, SubjectName, SubjectPicker } from "./components";
import { Days } from "./Days";
import { must, usePaged } from "./hooks";
import { writes } from "./resource";
import {
  actorSubject,
  actorTypes,
  type AuditCategory,
  auditCategories,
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
  sentence,
  targetLabel,
  targetTypes,
  timeOfDay,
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
  const [category, setCategory] = useState<AuditCategory | "all">("all");
  const [exact, setExact] = useState<AuditQuery>({});
  const used = Object.keys(exact).length;
  const query: AuditQuery = { ...exact, ...(category === "all" ? {} : { category }) };
  const paged = usePaged(
    async (page_token) => must(await api.GET("/audit-events", { params: { query: { ...query, ...(page_token ? { page_token } : {}) } } })),
    [JSON.stringify(query)],
  );
  return (
    <ConsolePage title={m.admin.sections.audit.title}>
      <p className="lead">{t.lead}</p>
      <ToggleButtonGroup
        className="chips audit-chips"
        aria-label={t.categoryLabel}
        disallowEmptySelection
        selectedKeys={[category]}
        onSelectionChange={(keys) => setCategory([...keys][0] as AuditCategory | "all")}
      >
        {auditCategories.map((c) => (
          <ToggleButton key={c} id={c} className="chip">
            {t.categories[c]}
          </ToggleButton>
        ))}
      </ToggleButtonGroup>
      <details className="audit-exact">
        <summary>{used > 0 ? t.filtersOn(used) : t.filters}</summary>
        <Filters onApply={setExact} />
      </details>
      <Days paged={paged} label={t.events} empty={Object.keys(query).length > 0 ? t.noMatch : t.none}>
        {(e) => <Event key={e.id} e={e} />}
      </Days>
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
    <Form
        role="search"
        aria-label={t.filters}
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
  );
}

/** What happened to a person's account, as their own Activity lists it. */
export function PersonActivity({ userId }: { userId: string }) {
  const paged = usePaged(
    async (page_token) => must(await api.GET("/audit-events", { params: { query: { user_id: userId, ...(page_token ? { page_token } : {}) } } })),
    [userId],
  );
  return (
    <Days paged={paged} label={m.admin.access.activity} empty={t.none}>
      {(e) => <Event key={e.id} e={e} />}
    </Days>
  );
}

function Event({ e }: { e: AuditEvent }) {
  const details = detailEntries(e.details, e.names);
  return (
    <li>
      <details className="event">
        <summary>
          <time dateTime={e.time}>{timeOfDay(e.time)}</time>
          <span className="event-text">{sentence(e)}</span>
          {e.post_quantum_gap && <Badge tone="warn">{t.gap}</Badge>}
          {e.result !== "success" && <Badge tone={resultTone(e.result)}>{t.results[e.result]}</Badge>}
        </summary>
        <dl className="facts">
          <dt>{t.recordedAs}</dt>
          <dd>
            <code className="audit-action">{e.action}</code> · {t.results[e.result]} · {eventTime(e.time)}
          </dd>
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
      </details>
    </li>
  );
}

function Actor({ e }: { e: AuditEvent }) {
  const s = actorSubject(e.actor);
  if (s) return <SubjectLink s={s}>{e.names[s.id] ?? s.id}</SubjectLink>;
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
      return kind(<SubjectLink s={{ type, id }}>{label}</SubjectLink>);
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
    case "settings":
      return kind(<Link to="/admin/settings">{m.admin.sections.settings.title}</Link>);
    default:
      return kind(<span className="audit-id">{label}</span>);
  }
}
