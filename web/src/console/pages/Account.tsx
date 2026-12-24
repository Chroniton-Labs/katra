// My account: the signed-in person's profile, passkeys, password and
// recovery codes, sessions and connected apps, through the management API's
// /me/ endpoints. Changes need a recent sign-in; the API client signs in
// again when the API asks for one.

import { useCallback, useEffect, useState } from "react";
import { Form } from "react-aria-components";
import { m } from "../../messages";
import { Alert, Button, Field } from "../../ui/components";
import { describeAgent } from "../../ui/device";
import { RecoveryCodeList } from "../../ui/RecoveryCodes";
import { SelectField } from "../../ui/SelectField";
import { currentTheme, setTheme, type Theme, themes } from "../../ui/theme";
import { Cancelled, credentialJSON, creationOptions, passkeysSupported } from "../../ui/webauthn";
import { addPasskeyRefusal, canRemovePasskey, type Credential, methods, removePasskeyRefusal, when } from "../account";
import type { components } from "../api.gen";
import { api, type Caller } from "../client";
import { ConsolePage } from "../Shell";
import { Tabbed } from "../Tabbed";
import { useUnsaved } from "../unsaved";
import { mergePatchJSON } from "../admin/resource";
import { Activity } from "./Activity";

type Session = components["schemas"]["Session"];
type ConnectedApplication = components["schemas"]["ConnectedApplication"];
type Problem = components["schemas"]["Problem"];

interface Data {
  credentials: Credential[];
  sessions: Session[];
  apps: ConnectedApplication[];
}

/** An API call that failed: the message to show, and the problem behind it. */
class Failure extends Error {
  constructor(
    message: string,
    readonly problem?: Problem,
  ) {
    super(message);
  }
}

function failed(problem: Problem | undefined, message = m.common.somethingWentWrong): Failure {
  return new Failure(message, problem);
}

async function load(): Promise<Data> {
  const [credentials, sessions, apps] = await Promise.all([
    api.GET("/me/credentials"),
    api.GET("/me/sessions"),
    api.GET("/me/connected-applications"),
  ]);
  if (!credentials.data || !sessions.data || !apps.data) throw failed(undefined, m.account.loadFailed);
  return { credentials: credentials.data.items, sessions: sessions.data.items, apps: apps.data.items };
}

/** A refused step of adding a passkey, worded for what refused it. */
function refused(problem: Problem | undefined): Failure {
  return failed(problem, addPasskeyRefusal(problem));
}

/** Adds a passkey on this device: the WebAuthn ceremony, through the API. */
async function addPasskey(): Promise<string> {
  const begin = await api.POST("/me/passkeys:begin", { body: {} });
  if (!begin.data) throw refused(begin.error);
  let created: globalThis.Credential | null;
  try {
    created = await navigator.credentials.create({ publicKey: creationOptions(begin.data.options) });
  } catch (e) {
    if (e instanceof DOMException) {
      switch (e.name) {
        case "NotAllowedError":
        case "AbortError":
          throw new Cancelled(m.webauthn.cancelled);
        case "InvalidStateError":
          throw failed(undefined, m.webauthn.alreadyRegistered);
        case "SecurityError":
          throw failed(undefined, m.webauthn.wrongOrigin);
      }
    }
    throw e;
  }
  if (!created) throw new Cancelled(m.webauthn.cancelled);
  const finish = await api.POST("/me/passkeys:finish", {
    body: {
      ceremony: begin.data.ceremony,
      credential: credentialJSON(created as PublicKeyCredential),
      nickname: describeAgent(navigator.userAgent),
    },
  });
  if (!finish.data) throw refused(finish.error);
  return finish.data.post_quantum ? m.account.addedPostQuantum : m.account.added;
}

export function Account({ caller }: { caller: Caller }) {
  const [data, setData] = useState<Data | null>(null);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [confirmCodes, setConfirmCodes] = useState(false);
  // The passkey being renamed, by ID.
  const [renaming, setRenaming] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);

  const reload = useCallback(async () => {
    try {
      setData(await load());
      setLoadError("");
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : m.account.loadFailed);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  // Runs a change, says how it went, then shows the account as it now is.
  const act = async (name: string, fn: () => Promise<string | void>) => {
    setError("");
    setNotice("");
    setBusy(name);
    try {
      const msg = await fn();
      if (msg) setNotice(msg);
    } catch (e) {
      if (!(e instanceof Cancelled)) setError(e instanceof Error ? e.message : m.common.somethingWentWrong);
    } finally {
      setBusy("");
      await reload();
    }
  };

  if (codes) {
    return (
      <ConsolePage title={m.recoveryCodes.title}>
        <p className="lead">{m.recoveryCodes.lead}</p>
        <RecoveryCodeList codes={codes} onDone={() => setCodes(null)} />
      </ConsolePage>
    );
  }
  if (!data) {
    return (
      <ConsolePage title={m.account.title}>
        {loadError ? <Alert>{loadError}</Alert> : <p role="status">{m.account.loading}</p>}
      </ConsolePage>
    );
  }

  const now = Date.now();
  const ms = methods(data.credentials);
  const removable = canRemovePasskey(ms);
  const others = data.sessions.filter((s) => !s.current).length;

  return (
    <ConsolePage title={m.account.title}>
      <Alert>{error}</Alert>
      <Alert tone="success">{notice}</Alert>

      <Tabbed
        label={m.account.tabs}
        parts={[
          {
            id: "profile",
            title: m.account.profile,
            content: (
              <section className="account-section" aria-labelledby="profile">
                <h2 id="profile">{m.account.profile}</h2>
                <dl className="facts">
                  <dt>{m.account.displayName}</dt>
                  <dd>{caller.display_name || caller.name}</dd>
                  <dt>{m.account.username}</dt>
                  <dd>{caller.name}</dd>
                  <dt>{m.account.email}</dt>
                  <dd>{caller.email || m.account.noEmail}</dd>
                </dl>
                <p className="muted">{m.account.profileHelp}</p>
                <p className="muted">{m.account.changesSignIn}</p>
              </section>
            ),
          },
          {
            id: "methods",
            title: m.account.methods,
            keep: true,
            content: (
              <>
              <section className="account-section" aria-labelledby="passkeys">
                <h2 id="passkeys">{m.account.passkeys}</h2>
                {ms.passkeys.length === 0 && <p className="muted">{m.account.noPasskeys}</p>}
                <ul className="items" aria-labelledby="passkeys">
                  {ms.passkeys.map((p) => (
                    <li key={p.id} className="item">
                      <div className="item-text">
                        <strong>{p.nickname || m.account.passkey}</strong>
                        <span className="muted">{m.account.passkeyDetails(p.algorithm ?? "", when(p.create_time, now), when(p.last_use_time, now))}</span>
                        {p.post_quantum && <span className="badge">{m.account.postQuantum}</span>}
                        {renaming === p.id && (
                          <RenamePasskey
                            name={p.nickname}
                            isPending={busy === `name:${p.id}`}
                            onCancel={() => setRenaming("")}
                            onSave={(nickname) =>
                              void act(`name:${p.id}`, async () => {
                                const { error } = await api.PATCH("/me/credentials/{credential_id}", {
                                  params: { path: { credential_id: p.id } },
                                  body: { nickname },
                                  headers: mergePatchJSON,
                                });
                                if (error) throw failed(error, error.errors?.[0] ? m.account.badName : undefined);
                                setRenaming("");
                                return m.account.renamed;
                              })
                            }
                          />
                        )}
                      </div>
                      {renaming !== p.id && (
                        <Button variant="quiet" className="button-inline" aria-label={m.account.renameLabel(p.nickname)} onPress={() => setRenaming(p.id)}>
                          {m.account.rename}
                        </Button>
                      )}
                      {removable && (
                        <Button
                          variant="quiet"
                          className="button-inline"
                          aria-label={m.account.removeLabel(p.nickname)}
                          isPending={busy === p.id}
                          onPress={() =>
                            act(p.id, async () => {
                              const { error } = await api.DELETE("/me/credentials/{credential_id}", { params: { path: { credential_id: p.id } } });
                              if (error) throw failed(error, removePasskeyRefusal(error));
                              return m.account.removed;
                            })
                          }
                        >
                          {m.account.remove}
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
                {passkeysSupported() && (
                  <Button variant="secondary" className="button-inline" isPending={busy === "add"} onPress={() => act("add", addPasskey)}>
                    {m.account.addPasskey}
                  </Button>
                )}
              </section>
              {ms.password && (
                <section className="account-section" aria-labelledby="password">
                  <h2 id="password">{m.account.passwordTitle}</h2>
                  <p className="muted">
                    {ms.authenticatorApp ? m.account.appSetUp : m.account.appMissing}{" "}
                    {ms.recoveryCodesLeft === null ? m.account.noRecoveryCodes : m.account.recoveryCodesLeft(ms.recoveryCodesLeft)}
                  </p>
                  {confirmCodes ? (
                    <div className="alert alert-info" role="group" aria-labelledby="confirm-codes">
                      <p id="confirm-codes">{m.account.confirmNewCodes}</p>
                      <div className="row">
                        <Button
                          className="button-inline"
                          isPending={busy === "codes"}
                          onPress={() =>
                            act("codes", async () => {
                              const { data, error } = await api.POST("/me/recovery-codes:regenerate", { body: {} });
                              if (!data) throw failed(error);
                              setConfirmCodes(false);
                              setCodes(data.codes);
                            })
                          }
                        >
                          {m.account.makeCodes}
                        </Button>
                        <Button variant="secondary" className="button-inline" onPress={() => setConfirmCodes(false)}>
                          {m.account.cancel}
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <Button variant="secondary" className="button-inline" onPress={() => setConfirmCodes(true)}>
                      {m.account.newRecoveryCodes}
                    </Button>
                  )}
                </section>
              )}
              </>
            ),
          },
          {
            id: "sessions",
            title: m.account.sessions,
            content: (
              <section className="account-section" aria-labelledby="sessions">
                <h2 id="sessions">{m.account.sessions}</h2>
                <ul className="items" aria-labelledby="sessions">
                  {data.sessions.map((s) => (
                    <li key={s.id} className="item">
                      <div className="item-text">
                        <strong>{describeAgent(s.user_agent)}</strong>
                        <span className="muted">
                          {s.current ? m.account.thisBrowser : m.account.active(when(s.last_use_time, now))}
                          {s.source_address && ` · ${s.source_address}`}
                        </span>
                      </div>
                      {!s.current && (
                        <Button
                          variant="quiet"
                          className="button-inline"
                          aria-label={m.account.signOutLabel(describeAgent(s.user_agent))}
                          isPending={busy === s.id}
                          onPress={() =>
                            act(s.id, async () => {
                              const { error } = await api.DELETE("/me/sessions/{session_id}", { params: { path: { session_id: s.id } } });
                              if (error) throw failed(error);
                              return m.account.sessionEnded;
                            })
                          }
                        >
                          {m.account.signOut}
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
                {others > 0 && (
                  <Button
                    variant="secondary"
                    className="button-inline"
                    isPending={busy === "others"}
                    onPress={() =>
                      act("others", async () => {
                        const { data, error } = await api.POST("/me/sessions:endOthers", { body: {} });
                        if (!data) throw failed(error);
                        return m.account.othersEnded(data.ended);
                      })
                    }
                  >
                    {m.account.signOutOthers}
                  </Button>
                )}
              </section>
            ),
          },
          {
            id: "apps",
            title: m.account.apps,
            content: (
              <section className="account-section" aria-labelledby="apps">
                <h2 id="apps">{m.account.apps}</h2>
                {data.apps.length === 0 && <p className="muted">{m.account.noApps}</p>}
                <ul className="items" aria-labelledby="apps">
                  {data.apps.map((a) => (
                    <li key={a.application_id} className="item">
                      <div className="item-text">
                        <strong>{a.display_name}</strong>
                        <span className="muted">{m.account.appDetails(when(a.create_time, now), when(a.last_use_time, now))}</span>
                      </div>
                      <Button
                        variant="quiet"
                        className="button-inline"
                        aria-label={m.account.disconnectLabel(a.display_name)}
                        isPending={busy === a.application_id}
                        onPress={() =>
                          act(a.application_id, async () => {
                            const { error } = await api.DELETE("/me/connected-applications/{application_id}", {
                              params: { path: { application_id: a.application_id } },
                            });
                            if (error) throw failed(error);
                            return m.account.disconnected(a.display_name);
                          })
                        }
                      >
                        {m.account.disconnect}
                      </Button>
                    </li>
                  ))}
                </ul>
              </section>
            ),
          },
          { id: "activity", title: m.activity.title, content: <Activity /> },
          { id: "preferences", title: m.preferences.title, content: <Preferences /> },
        ]}
      />
    </ConsolePage>
  );
}

function RenamePasskey({ name, isPending, onSave, onCancel }: { name: string; isPending: boolean; onSave: (name: string) => void; onCancel: () => void }) {
  const [value, setValue] = useState(name);
  useUnsaved(value !== name);
  return (
    <Form
      className="row"
      onSubmit={(e) => {
        e.preventDefault();
        onSave(value.trim());
      }}
    >
      <Field label={m.account.newName} value={value} onChange={setValue} maxLength={64} isRequired autoFocus autoComplete="off" />
      <Button type="submit" className="button-inline" isPending={isPending}>
        {m.account.saveName}
      </Button>
      <Button variant="secondary" className="button-inline" onPress={onCancel}>
        {m.account.cancel}
      </Button>
    </Form>
  );
}

function Preferences() {
  const [theme, show] = useState(currentTheme);
  return (
    <div className="stack admin-form">
      <SelectField
        label={m.preferences.theme}
        value={theme}
        onChange={(v) => {
          setTheme(v as Theme);
          show(v as Theme);
        }}
        options={themes.map((x) => ({ value: x, label: m.preferences.themes[x] }))}
      />
      <p className="muted">{m.preferences.themeHelp}</p>
    </div>
  );
}
