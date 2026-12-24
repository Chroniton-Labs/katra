// One person: their profile, status, sign-in methods, sessions, connected
// applications and open invitations, and deleting them. Changes take the
// roles the API's table names for this person; the page offers them only
// when the caller's roles allow, as far as it can tell from the person's own
// role bindings (a role through a group is the API's to refuse).

import { useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { describeAgent } from "../../ui/device";
import { when } from "../account";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage, Trail } from "../Shell";
import { useLeave } from "../unsaved";
import { Tabbed } from "../Tabbed";
import { PersonAccess, PersonGroups } from "./Access";
import { PersonActivity } from "./Audit";
import { Checkbox, ConfirmButton, LabelsField, OneTimeLink, PagedList, ReadOnlyNote } from "./components";
import { type Loaded, must, problemOf, useActions, useEditor, useLoaded, usePaged } from "./hooks";
import { statusBadge, type User } from "./People";
import {
  canChangePerson,
  canVerifyEmail,
  dateTime,
  formatLabels,
  ifMatch,
  isStale,
  mergePatchJSON,
  parseLabels,
  problemKind,
  type Role,
  writes,
} from "./resource";
import { directRoles, forgetSubjects } from "./subjects";

type Credential = components["schemas"]["Credential"];
type CreatedInvitation = components["schemas"]["CreatedInvitation"];

async function getUser(id: string): Promise<User> {
  return must(await api.GET("/users/{user_id}", { params: { path: { user_id: id } } }));
}

/** Writes a person's fields: a merge patch for the version read. */
async function patchUser(id: string, patch: Record<string, unknown>, etag: string): Promise<User> {
  return must(
    await api.PATCH("/users/{user_id}", {
      params: { path: { user_id: id }, header: ifMatch(etag) },
      body: patch,
      headers: mergePatchJSON,
    }),
  );
}

/** What changing this person takes, in words, for the note shown when the caller's roles don't. */
function needs(targetRoles: readonly Role[]): string {
  if (targetRoles.includes("owner")) return m.admin.people.needsOwner;
  if (targetRoles.length > 0) return m.admin.people.needsAdmin;
  return m.admin.people.needsManager;
}

export function Person({ caller, userId }: { caller: Caller; userId: string }) {
  const user = useLoaded(() => getUser(userId), [userId]);
  const roles = useLoaded(() => directRoles({ type: "user", id: userId }), [userId]);

  if (!user.data) {
    return (
      <ConsolePage title={m.admin.sections.people.title}>
        <BackToPeople page={m.admin.sections.people.title} />
        {user.error ? <Alert>{user.missing ? m.admin.people.missing : user.error}</Alert> : <p role="status">{m.console.loading}</p>}
      </ConsolePage>
    );
  }
  const u = user.data;
  const targetRoles = roles.data ?? [];
  const w = writes(caller.roles);
  const canChange = roles.data !== undefined && canChangePerson(w, targetRoles);
  const self = caller.subject.type === "user" && caller.subject.id === u.id;

  return (
    <ConsolePage title={u.display_name || u.username}>
      <BackToPeople page={u.display_name || u.username} />
      <p className="lead person-summary">
        {statusBadge(u.status)} <span>{u.username}</span>
        <span className="muted">
          {targetRoles.length > 0 ? m.admin.people.roles(targetRoles.map((r) => m.console.roles[r])) : m.admin.people.noRoles}
        </span>
      </p>
      <Alert>{roles.error}</Alert>
      {roles.data !== undefined && !canChange && <ReadOnlyNote>{needs(targetRoles)}</ReadOnlyNote>}
      {self && <p className="muted">{m.admin.people.yourself}</p>}
      <Tabbed
        label={m.admin.access.tabs}
        parts={[
          {
            id: "profile",
            title: m.admin.people.profile,
            keep: true,
            content: (
              <>
                <Profile user={user} canChange={canChange} canVerify={canChange && canVerifyEmail(w, targetRoles)} />
                <Status user={user} canChange={canChange} />
                {canChange && <Delete user={user} />}
              </>
            ),
          },
          { id: "groups", title: m.admin.access.groups, content: <PersonGroups userId={u.id} /> },
          {
            id: "methods",
            title: m.admin.people.credentials,
            keep: true,
            content: (
              <>
                <Credentials userId={u.id} canChange={canChange} />
                <Invitations user={u} canChange={canChange} />
              </>
            ),
          },
          { id: "sessions", title: m.admin.people.sessions, content: <Sessions userId={u.id} canChange={canChange} /> },
          {
            id: "access",
            title: m.admin.access.title,
            content: (
              <>
                <PersonAccess userId={u.id} active={u.status === "active"} />
                <ConnectedApps userId={u.id} canChange={canChange} />
              </>
            ),
          },
          {
            id: "activity",
            title: m.admin.access.activity,
            content: w.auditLog ? <PersonActivity userId={u.id} /> : <ReadOnlyNote>{m.admin.access.activityNeeds}</ReadOnlyNote>,
          },
        ]}
      />
    </ConsolePage>
  );
}

function BackToPeople({ page }: { page: string }) {
  return <Trail to="/admin/people" section={m.admin.sections.people.title} page={page} />;
}

interface ProfileValues {
  username: string;
  display_name: string;
  email: string;
  email_verified: boolean;
  locale: string;
  labels: string;
}

const profileFields: Record<string, keyof ProfileValues> = {
  name: "username",
  username: "username",
  display_name: "display_name",
  email: "email",
  email_verified: "email_verified",
  locale: "locale",
  labels: "labels",
};

function Profile({ user, canChange, canVerify }: { user: Loaded<User>; canChange: boolean; canVerify: boolean }) {
  const u = user.data!;
  const editor = useEditor({
    record: u,
    valuesOf: (r: User): ProfileValues => ({
      username: r.username,
      display_name: r.display_name ?? "",
      email: r.email ?? "",
      email_verified: r.email_verified ?? false,
      locale: r.locale ?? "",
      labels: formatLabels(r.labels),
    }),
    bodyOf: (v) => {
      const labels = parseLabels(v.labels);
      if ("error" in labels) return { errors: { labels: labels.error } };
      const email = v.email.trim();
      return {
        body: {
          username: v.username.trim(),
          display_name: v.display_name.trim(),
          email: email || undefined,
          email_verified: email ? v.email_verified : false,
          locale: v.locale.trim(),
          labels: labels.labels,
        },
      };
    },
    send: (patch, etag) => patchUser(u.id, patch, etag),
    reload: user.reload,
    onSaved: (r) => {
      user.set(r);
      forgetSubjects();
    },
    fieldOf: (f) => profileFields[f],
  });
  const v = editor.values;
  const readOnly = !canChange;
  return (
    <section aria-labelledby="profile">
      <h2 id="profile">{m.admin.people.profile}</h2>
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
        <Field label={m.admin.people.displayName} name="display_name" value={v.display_name} onChange={(x) => editor.set("display_name", x)} isReadOnly={readOnly} />
        <Field label={m.admin.people.username} name="username" value={v.username} onChange={(x) => editor.set("username", x)} isReadOnly={readOnly} isRequired />
        <Field
          label={m.admin.people.email}
          name="email"
          type="email"
          value={v.email}
          onChange={(x) => {
            editor.set("email", x);
            // A new address is not verified unless marked again, as the API has it.
            editor.set("email_verified", x.trim() === (u.email ?? "") && (u.email_verified ?? false));
          }}
          isReadOnly={readOnly}
        />
        <Checkbox
          name="email_verified"
          isSelected={v.email_verified}
          onChange={(x) => editor.set("email_verified", x)}
          isDisabled={readOnly || !v.email.trim() || (!canVerify && !v.email_verified)}
        >
          {m.admin.people.emailVerified}
        </Checkbox>
        {!readOnly && !canVerify && <p className="muted">{m.admin.people.verifyNeedsAdmin}</p>}
        {editor.errors.fields.email_verified && <p className="field-error">{editor.errors.fields.email_verified}</p>}
        <Field
          label={m.admin.people.locale}
          name="locale"
          description={m.admin.people.localeHint}
          value={v.locale}
          onChange={(x) => editor.set("locale", x)}
          isReadOnly={readOnly}
        />
        <LabelsField value={v.labels} onChange={(x) => editor.set("labels", x)} isDisabled={readOnly} />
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

function Status({ user, canChange }: { user: Loaded<User>; canChange: boolean }) {
  const u = user.data!;
  const actions = useActions();
  const setStatus = (status: "active" | "disabled") =>
    actions.run(
      "status",
      async () => {
        user.set(await patchUser(u.id, { status }, u.etag));
        return status === "disabled" ? m.admin.people.disabled : m.admin.people.enabled;
      },
      (e) => {
        const p = problemOf(e);
        if (isStale(p)) {
          void user.reload();
          return m.admin.changedReloaded;
        }
        return problemKind(p) === "last-owner" ? m.admin.people.lastOwnerStatus : undefined;
      },
    );
  return (
    <section aria-labelledby="status">
      <h2 id="status">{m.admin.people.statusTitle}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <p>{m.admin.people.statusIs[u.status]}</p>
      {canChange && u.status === "active" && (
        <ConfirmButton
          label={m.admin.people.disable}
          title={m.admin.people.disableTitle(u.display_name || u.username)}
          body={<p>{m.admin.people.disableBody}</p>}
          confirmLabel={m.admin.people.disable}
          isPending={actions.busy === "status"}
          onConfirm={() => void setStatus("disabled")}
        />
      )}
      {canChange && u.status === "disabled" && (
        <Button variant="secondary" className="button-inline" isPending={actions.busy === "status"} onPress={() => void setStatus("active")}>
          {m.admin.people.enable}
        </Button>
      )}
    </section>
  );
}

function credentialName(c: Credential): string {
  return c.type === "passkey" ? c.nickname || m.admin.people.credentialTypes.passkey : m.admin.people.credentialTypes[c.type];
}

function Credentials({ userId, canChange }: { userId: string; canChange: boolean }) {
  const creds = useLoaded(async () => must(await api.GET("/users/{user_id}/credentials", { params: { path: { user_id: userId } } })).items, [userId]);
  const actions = useActions();
  const now = Date.now();
  return (
    <section aria-labelledby="credentials">
      <h2 id="credentials">{m.admin.people.credentials}</h2>
      <Alert>{actions.error || creds.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      {creds.data?.length === 0 && <p className="muted">{m.admin.people.noCredentials}</p>}
      {creds.data && creds.data.length > 0 && (
        <ul className="items" aria-label={m.admin.people.credentials}>
          {creds.data.map((c) => (
            <li key={c.id} className="item">
              <div className="item-text">
                <strong>{credentialName(c)}</strong>
                <span className="muted">
                  {c.type === "passkey" && c.algorithm ? `${c.algorithm} · ` : ""}
                  {c.type === "recovery_codes" ? `${m.admin.people.unusedCodes(c.unused_codes ?? 0)} · ` : ""}
                  {m.admin.people.addedUsed(when(c.create_time, now), when(c.last_use_time, now))}
                </span>
                {c.post_quantum && <span className="badge">{m.account.postQuantum}</span>}
              </div>
              {canChange && (
                <ConfirmButton
                  variant="quiet"
                  label={m.admin.people.revoke}
                  ariaLabel={m.admin.people.revokeLabel(credentialName(c))}
                  title={m.admin.people.revokeTitle(credentialName(c))}
                  body={<p>{m.admin.people.revokeBody}</p>}
                  confirmLabel={m.admin.people.revoke}
                  isPending={actions.busy === c.id}
                  onConfirm={() =>
                    void actions
                      .run(c.id, async () => {
                        must(await api.DELETE("/users/{user_id}/credentials/{credential_id}", { params: { path: { user_id: userId, credential_id: c.id } } }));
                        return m.admin.people.revoked;
                      })
                      .then(() => creds.reload())
                  }
                />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Sessions({ userId, canChange }: { userId: string; canChange: boolean }) {
  const paged = usePaged(
    async (page_token) =>
      must(await api.GET("/users/{user_id}/sessions", { params: { path: { user_id: userId }, query: page_token ? { page_token } : {} } })),
    [userId],
  );
  const actions = useActions();
  const now = Date.now();
  return (
    <section aria-labelledby="sessions">
      <h2 id="sessions">{m.admin.people.sessions}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <PagedList paged={paged} label={m.admin.people.sessions} empty={m.admin.people.noSessions}>
        {(s) => (
          <li key={s.id} className="item">
            <div className="item-text">
              <strong>{describeAgent(s.user_agent)}</strong>
              <span className="muted">
                {m.admin.people.sessionDetails(when(s.create_time, now), when(s.last_use_time, now))}
                {s.source_address && ` · ${s.source_address}`}
              </span>
            </div>
            {canChange && (
              <Button
                variant="quiet"
                className="button-inline"
                aria-label={m.admin.people.endSessionLabel(describeAgent(s.user_agent), when(s.create_time, now))}
                isPending={actions.busy === s.id}
                onPress={() =>
                  void actions
                    .run(s.id, async () => {
                      must(await api.DELETE("/users/{user_id}/sessions/{session_id}", { params: { path: { user_id: userId, session_id: s.id } } }));
                      return m.admin.people.sessionEnded;
                    })
                    .then(paged.reload)
                }
              >
                {m.admin.people.endSession}
              </Button>
            )}
          </li>
        )}
      </PagedList>
    </section>
  );
}

/** The applications the person is connected to, the console included: one row each. */
function ConnectedApps({ userId, canChange }: { userId: string; canChange: boolean }) {
  const paged = usePaged(
    async (page_token) =>
      must(
        await api.GET("/users/{user_id}/connected-applications", {
          params: { path: { user_id: userId }, query: page_token ? { page_token } : {} },
        }),
      ),
    [userId],
  );
  const actions = useActions();
  const now = Date.now();
  return (
    <section aria-labelledby="grants">
      <h2 id="grants">{m.admin.people.grants}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <PagedList paged={paged} label={m.admin.people.grants} empty={m.admin.people.noGrants}>
        {(a) => (
          <li key={a.application_id} className="item">
            <div className="item-text">
              <strong>{a.display_name}</strong>
              <span className="muted">{m.account.appDetails(when(a.create_time, now), when(a.last_use_time, now))}</span>
            </div>
            {canChange && (
              <Button
                variant="quiet"
                className="button-inline"
                aria-label={m.account.disconnectLabel(a.display_name)}
                isPending={actions.busy === a.application_id}
                onPress={() =>
                  void actions
                    .run(a.application_id, async () => {
                      must(
                        await api.DELETE("/users/{user_id}/connected-applications/{application_id}", {
                          params: { path: { user_id: userId, application_id: a.application_id } },
                        }),
                      );
                      return m.account.disconnected(a.display_name);
                    })
                    .then(paged.reload)
                }
              >
                {m.account.disconnect}
              </Button>
            )}
          </li>
        )}
      </PagedList>
    </section>
  );
}

function Invitations({ user, canChange }: { user: User; canChange: boolean }) {
  const paged = usePaged(
    async (page_token) => {
      const page = must(await api.GET("/invitations", { params: { query: { user_id: user.id, ...(page_token ? { page_token } : {}) } } }));
      return { ...page, items: page.items.filter((i) => i.state === "pending") };
    },
    [user.id],
  );
  const actions = useActions();
  const [created, setCreated] = useState<CreatedInvitation | null>(null);
  const purpose = user.status === "invited" ? "enroll" : "recover";
  const send = () =>
    actions.run("send", async () => {
      setCreated(null);
      setCreated(must(await api.POST("/invitations", { body: { purpose, user_id: user.id } })));
      paged.reload();
    });
  return (
    <section aria-labelledby="invitations">
      <h2 id="invitations">{m.admin.people.invitations}</h2>
      <Alert>{actions.error}</Alert>
      <Alert tone="success">{actions.notice}</Alert>
      <PagedList paged={paged} label={m.admin.people.invitations} empty={m.admin.people.noInvitations}>
        {(i) => (
          <li key={i.id} className="item">
            <div className="item-text">
              <strong>{m.admin.invitations.purposes[i.purpose]}</strong>
              <span className="muted">{m.admin.invitations.expires(dateTime(i.expire_time))}</span>
            </div>
            {canChange && (
              <Button
                variant="quiet"
                className="button-inline"
                aria-label={m.admin.invitations.revokeLabel(m.admin.invitations.purposes[i.purpose])}
                isPending={actions.busy === i.id}
                onPress={() =>
                  void actions
                    .run(i.id, async () => {
                      must(await api.DELETE("/invitations/{invitation_id}", { params: { path: { invitation_id: i.id } } }));
                      return m.admin.invitations.revoked;
                    })
                    .then(paged.reload)
                }
              >
                {m.admin.invitations.revoke}
              </Button>
            )}
          </li>
        )}
      </PagedList>
      {canChange && user.status === "disabled" && <p className="muted">{m.admin.people.disabledNoLink}</p>}
      {canChange && user.status !== "disabled" && (
        <>
          <p className="muted">{purpose === "recover" ? m.admin.people.recoverHelp : m.admin.people.reenrollHelp}</p>
          <Button variant="secondary" className="button-inline" isPending={actions.busy === "send"} onPress={() => void send()}>
            {purpose === "recover" ? m.admin.people.sendRecovery : m.admin.people.sendEnrollment}
          </Button>
        </>
      )}
      {created && <OneTimeLink url={created.url} onDone={() => setCreated(null)} />}
    </section>
  );
}

function Delete({ user }: { user: Loaded<User> }) {
  const u = user.data!;
  const navigate = useNavigate();
  const leave = useLeave();
  const actions = useActions();
  return (
    <section aria-labelledby="delete" className="danger">
      <h2 id="delete">{m.admin.people.deleteTitle}</h2>
      <Alert>{actions.error}</Alert>
      <p className="muted">{m.admin.people.deleteHelp}</p>
      <ConfirmButton
        label={m.admin.people.delete}
        title={m.admin.people.deleteConfirm(u.username)}
        body={<p>{m.admin.people.deleteBody}</p>}
        confirmLabel={m.admin.people.delete}
        typed={u.username}
        isPending={actions.busy === "delete"}
        onConfirm={() =>
          void actions
            .run(
              "delete",
              async () => {
                must(await api.DELETE("/users/{user_id}", { params: { path: { user_id: u.id }, header: ifMatch(u.etag) } }));
              },
              (e) => {
                const p = problemOf(e);
                if (isStale(p)) {
                  void user.reload();
                  return m.admin.changedReloaded;
                }
                return problemKind(p) === "last-owner" ? m.admin.people.lastOwnerDelete : undefined;
              },
            )
            .then((ok) => {
              if (!ok) return;
              forgetSubjects();
              leave(() => void navigate({ to: "/admin/people" }));
            })
        }
      />
    </section>
  );
}
