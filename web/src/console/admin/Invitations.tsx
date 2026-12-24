// Invitations: the list, by person if asked, with their state; a new one
// enrolls a new person or lets an existing one recover their account, and
// its link is shown once.

import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { useUnsaved } from "../unsaved";
import { Badge, Choices, ConfirmButton, OneTimeLink, PagedList, SubjectName, SubjectPicker } from "./components";
import { must, problemOf, useActions, usePaged } from "./hooks";
import { dateTime, type FormErrors, formErrors, type Subject, writes } from "./resource";
import { forgetSubjects, type SubjectInfo } from "./subjects";

type Invitation = components["schemas"]["Invitation"];
type InvitationState = components["schemas"]["InvitationState"];
type CreatedInvitation = components["schemas"]["CreatedInvitation"];

const stateTone: Record<InvitationState, "good" | "warn" | "bad" | "neutral"> = {
  pending: "warn",
  used: "good",
  expired: "neutral",
  revoked: "bad",
};

export function Invitations({ caller }: { caller: Caller }) {
  const [person, setPerson] = useState<SubjectInfo | null>(null);
  const paged = usePaged(
    async (page_token) =>
      must(
        await api.GET("/invitations", {
          params: { query: { ...(person ? { user_id: person.id } : {}), ...(page_token ? { page_token } : {}) } },
        }),
      ),
    [person?.id],
  );
  const actions = useActions();
  const canWrite = writes(caller.roles).people;
  return (
    <ConsolePage title={m.admin.sections.invitations.title}>
      <p className="lead">{m.admin.invitations.lead}</p>
      {canWrite && (
        <p>
          <Link to="/admin/invitations/new" className="button button-primary button-inline">
            {m.admin.invitations.new}
          </Link>
        </p>
      )}
      <div role="search" className="admin-filter">
        {person ? (
          <p>
            {m.admin.invitations.showingFor(person.name)}{" "}
            <Button variant="quiet" className="button-inline" onPress={() => setPerson(null)}>
              {m.admin.showAll}
            </Button>
          </p>
        ) : (
          <SubjectPicker label={m.admin.invitations.filterLabel} types={["user"]} onPick={setPerson} />
        )}
      </div>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <PagedList paged={paged} label={m.admin.sections.invitations.title} empty={m.admin.invitations.none}>
        {(i) => (
          <li key={i.id} className="item">
            <InvitationText invitation={i} />
            <div className="item-actions">
              <Badge tone={stateTone[i.state]}>{m.admin.invitations.states[i.state]}</Badge>
              {canWrite && i.state === "pending" && (
                <ConfirmButton
                  variant="quiet"
                  label={m.admin.invitations.revoke}
                  ariaLabel={m.admin.invitations.revokeLabel(m.admin.invitations.purposes[i.purpose])}
                  title={m.admin.invitations.revokeTitle}
                  body={<p>{m.admin.invitations.revokeBody}</p>}
                  confirmLabel={m.admin.invitations.revoke}
                  isPending={actions.busy === i.id}
                  onConfirm={() =>
                    void actions
                      .run(i.id, async () => {
                        must(await api.DELETE("/invitations/{invitation_id}", { params: { path: { invitation_id: i.id } } }));
                        return m.admin.invitations.revoked;
                      })
                      .then(paged.reload)
                  }
                />
              )}
            </div>
          </li>
        )}
      </PagedList>
    </ConsolePage>
  );
}

function InvitationText({ invitation: i }: { invitation: Invitation }) {
  const t = m.admin.invitations;
  const when =
    i.state === "used" && i.use_time
      ? t.used(dateTime(i.use_time))
      : i.state === "revoked" && i.revoke_time
        ? t.revokedAt(dateTime(i.revoke_time))
        : i.state === "expired"
          ? t.expired(dateTime(i.expire_time))
          : t.expires(dateTime(i.expire_time));
  return (
    <div className="item-text">
      <SubjectName subject={{ type: "user", id: i.user_id }} plain />
      <span className="muted">
        {t.purposes[i.purpose]} · {when}
        {i.groups.length > 0 && ` · ${t.groupCount(i.groups.length)}`}
      </span>
      <span className="muted">
        {i.created_by ? (
          <>
            {t.issuedBy} <SubjectName subject={i.created_by} plain />
          </>
        ) : (
          t.issuedByKind[i.created_by_type]
        )}
      </span>
    </div>
  );
}

type Purpose = "enroll" | "recover";
type Expiry = "86400" | "604800" | "2592000";

interface NewValues {
  purpose: Purpose;
  username: string;
  display_name: string;
  email: string;
  locale: string;
  person: SubjectInfo | null;
  groups: SubjectInfo[];
  expiry: Expiry;
}

const blank: NewValues = {
  purpose: "enroll",
  username: "",
  display_name: "",
  email: "",
  locale: "",
  person: null,
  groups: [],
  expiry: "604800",
};

const newFields: Record<string, string> = {
  name: "username",
  username: "username",
  "user.username": "username",
  display_name: "display_name",
  "user.display_name": "display_name",
  email: "email",
  "user.email": "email",
  locale: "locale",
  "user.locale": "locale",
  user_id: "person",
  groups: "groups",
  expires_in: "expiry",
};

export function NewInvitation() {
  const navigate = useNavigate();
  const [v, setValues] = useState<NewValues>(blank);
  const [errors, setErrors] = useState<FormErrors>({ fields: {}, form: "" });
  const [saving, setSaving] = useState(false);
  const [created, setCreated] = useState<{ invitation: CreatedInvitation; who: string } | null>(null);
  const set = <K extends keyof NewValues>(k: K, value: NewValues[K]) => setValues((x) => ({ ...x, [k]: value }));
  // Once created, the link looks after itself.
  useUnsaved(!created && JSON.stringify(v) !== JSON.stringify(blank));

  const submit = async () => {
    setErrors({ fields: {}, form: "" });
    if (v.purpose === "enroll" && !v.username.trim()) {
      setErrors({ fields: { username: m.admin.required }, form: "" });
      return;
    }
    if (v.purpose === "recover" && !v.person) {
      setErrors({ fields: { person: m.admin.invitations.pickPerson }, form: "" });
      return;
    }
    const groups = v.groups.map((g) => g.id);
    const common = { expires_in: Number(v.expiry), ...(groups.length > 0 ? { groups } : {}) };
    const body =
      v.purpose === "enroll"
        ? {
            purpose: "enroll" as const,
            user: {
              username: v.username.trim(),
              ...(v.display_name.trim() ? { display_name: v.display_name.trim() } : {}),
              ...(v.email.trim() ? { email: v.email.trim() } : {}),
              ...(v.locale.trim() ? { locale: v.locale.trim() } : {}),
            },
            ...common,
          }
        : { purpose: "recover" as const, user_id: v.person!.id, ...common };
    setSaving(true);
    try {
      const invitation = must(await api.POST("/invitations", { body }));
      forgetSubjects();
      setCreated({ invitation, who: v.purpose === "enroll" ? v.display_name.trim() || v.username.trim() : v.person!.name });
    } catch (e) {
      const p = problemOf(e);
      setErrors(p ? formErrors(p, (f) => newFields[f]) : { fields: {}, form: m.api.unreachable });
    } finally {
      setSaving(false);
    }
  };

  if (created) {
    return (
      <ConsolePage title={m.admin.invitations.createdTitle}>
        <OneTimeLink url={created.invitation.url}>
          <p>{m.admin.invitations.createdFor(created.who, dateTime(created.invitation.expire_time))}</p>
        </OneTimeLink>
        <p className="row spaced">
          <Link to="/admin/people/$userId" params={{ userId: created.invitation.user_id }}>
            {m.admin.invitations.openPerson(created.who)}
          </Link>
          <Link to="/admin/invitations">{m.admin.sections.invitations.title}</Link>
        </p>
      </ConsolePage>
    );
  }

  const exclude: Subject[] = v.groups;
  return (
    <ConsolePage title={m.admin.invitations.new}>
      <Trail to="/admin/invitations" section={m.admin.sections.invitations.title} page={m.admin.invitations.new} />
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
        <Choices<Purpose>
          label={m.admin.invitations.purposeLabel}
          value={v.purpose}
          onChange={(p) => set("purpose", p)}
          choices={[
            { value: "enroll", label: m.admin.invitations.enrollChoice, description: m.admin.invitations.enrollHelp },
            { value: "recover", label: m.admin.invitations.recoverChoice, description: m.admin.invitations.recoverHelp },
          ]}
        />
        {v.purpose === "enroll" ? (
          <fieldset className="stack plain">
            <legend className="sr-only">{m.admin.invitations.newPerson}</legend>
            <Field label={m.admin.people.username} name="username" value={v.username} onChange={(x) => set("username", x)} isRequired autoComplete="off" />
            <Field label={m.admin.people.displayName} name="display_name" value={v.display_name} onChange={(x) => set("display_name", x)} autoComplete="off" />
            <Field label={m.admin.people.email} name="email" type="email" value={v.email} onChange={(x) => set("email", x)} autoComplete="off" />
            <Field
              label={m.admin.people.locale}
              name="locale"
              description={m.admin.people.localeHint}
              value={v.locale}
              onChange={(x) => set("locale", x)}
              autoComplete="off"
            />
          </fieldset>
        ) : v.person ? (
          <p>
            {m.admin.invitations.recovering(v.person.name)}{" "}
            <Button variant="quiet" className="button-inline" onPress={() => set("person", null)}>
              {m.admin.invitations.change}
            </Button>
          </p>
        ) : (
          <SubjectPicker label={m.admin.invitations.personLabel} name="person" types={["user"]} onPick={(p) => set("person", p)} />
        )}
        <SubjectPicker
          label={m.admin.invitations.groupsLabel}
          name="groups"
          description={m.admin.invitations.groupsHelp}
          types={["group"]}
          exclude={exclude}
          onPick={(g) => set("groups", [...v.groups, g])}
        />
        {v.groups.length > 0 && (
          <ul className="items" aria-label={m.admin.invitations.groupsChosen}>
            {v.groups.map((g) => (
              <li key={g.id} className="item">
                <div className="item-text">
                  <strong>{g.name}</strong>
                  {g.detail && <span className="muted">{g.detail}</span>}
                </div>
                <Button
                  variant="quiet"
                  className="button-inline"
                  aria-label={m.admin.invitations.removeGroupLabel(g.name)}
                  onPress={() =>
                    set(
                      "groups",
                      v.groups.filter((x) => x.id !== g.id),
                    )
                  }
                >
                  {m.admin.remove}
                </Button>
              </li>
            ))}
          </ul>
        )}
        <Choices<Expiry>
          label={m.admin.invitations.expiryLabel}
          name="expiry"
          value={v.expiry}
          onChange={(x) => set("expiry", x)}
          choices={[
            { value: "86400", label: m.admin.invitations.expiry.day },
            { value: "604800", label: m.admin.invitations.expiry.week },
            { value: "2592000", label: m.admin.invitations.expiry.month },
          ]}
        />
        <div className="row">
          <Button type="submit" className="button-inline" isPending={saving}>
            {v.purpose === "enroll" ? m.admin.invitations.createEnroll : m.admin.invitations.createRecover}
          </Button>
          <Button variant="secondary" className="button-inline" onPress={() => void navigate({ to: "/admin/invitations" })}>
            {m.admin.cancel}
          </Button>
        </div>
      </Form>
    </ConsolePage>
  );
}
