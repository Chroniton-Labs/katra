import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type User } from "../api";
import { RecoveryCodes } from "../components/RecoveryCodes";
import { Alert, Button, Page } from "../components/ui";
import { describeAgent } from "../device";
import { m } from "../messages";
import { Cancelled, credentialJSON, creationOptions, passkeysSupported } from "../webauthn";

interface AccountPasskey {
  id: string;
  nickname: string;
  algorithm: number;
  post_quantum: boolean;
  synced: boolean;
  created: string;
  last_used: string | null;
}

interface AccountSession {
  id: string;
  current: boolean;
  assurance: string;
  created: string;
  last_seen: string;
  user_agent: string;
  address: string;
}

interface AccountData {
  user: User;
  fresh: boolean;
  fresh_until: string;
  passkeys: AccountPasskey[];
  password: boolean;
  authenticator_app: boolean;
  recovery_codes_left: number | null;
  sessions: AccountSession[];
}

const reauthURL = "/login/?prompt=login&return_to=" + encodeURIComponent("/login/account");

function when(iso: string | null): string {
  if (!iso) return m.time.never;
  const d = new Date(iso);
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return m.time.justNow;
  if (mins < 60) return m.time.minutesAgo(mins);
  if (mins < 60 * 24) return m.time.hoursAgo(Math.round(mins / 60));
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

async function createPasskey(): Promise<string> {
  const opts = await api<Record<string, unknown>>("account/passkeys/begin", {});
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
  } catch (e) {
    if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) throw new Cancelled(m.webauthn.cancelled);
    if (e instanceof DOMException && e.name === "InvalidStateError") throw new Error(m.account.alreadyRegistered);
    throw e;
  }
  if (!cred) throw new Cancelled(m.webauthn.cancelled);
  const res = await api<{ passkey: { post_quantum: boolean } }>("account/passkeys/finish", {
    credential: credentialJSON(cred as PublicKeyCredential),
    nickname: describeAgent(navigator.userAgent),
  });
  return res.passkey.post_quantum ? m.account.addedPostQuantum : m.account.added;
}

/** The signed-in person's passkeys, recovery codes and sessions. */
export function Account() {
  const [data, setData] = useState<AccountData | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await api<AccountData>("account"));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        window.location.assign("/login/?return_to=" + encodeURIComponent("/login/account"));
        return;
      }
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Runs an action, then shows the account as it now is.
  const act = async (name: string, fn: () => Promise<string | void>) => {
    setError("");
    setNotice("");
    setBusy(name);
    try {
      const msg = await fn();
      if (msg) setNotice(msg);
    } catch (e) {
      if (!(e instanceof Cancelled) && !(e instanceof ApiError && e.type === "reauthenticate")) {
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusy("");
      await load();
    }
  };

  if (codes) return <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />;
  if (!data) {
    return (
      <Page title={m.account.title}>
        <Alert>{error}</Alert>
      </Page>
    );
  }

  const others = data.sessions.filter((s) => !s.current).length;
  const canRemovePasskey = data.passkeys.length > 1 || (data.password && data.authenticator_app);

  return (
    <Page title={data.user.display_name || data.user.username} lead={m.account.signedInAs(data.user.username)}>
      <Alert>{error}</Alert>
      <Alert tone="success">{notice}</Alert>
      {!data.fresh && (
        <div className="alert alert-info">
          <p>{m.account.confirmFirst}</p>
          <Button variant="secondary" onPress={() => window.location.assign(reauthURL)}>
            {m.account.confirm}
          </Button>
        </div>
      )}

      <section aria-labelledby="passkeys">
        <h2 id="passkeys">{m.account.passkeys}</h2>
        {data.passkeys.length === 0 && <p className="muted">{m.account.noPasskeys}</p>}
        <ul className="items" aria-labelledby="passkeys">
          {data.passkeys.map((p) => (
            <li key={p.id} className="item">
              <div className="item-text">
                <strong>{p.nickname || m.account.passkey}</strong>
                <span className="muted">
                  {m.account.passkeyDetails(p.synced ? m.account.synced : m.account.deviceOnly, when(p.created), when(p.last_used))}
                </span>
                {p.post_quantum && <span className="badge">{m.account.postQuantum}</span>}
              </div>
              {data.fresh && canRemovePasskey && (
                <Button
                  variant="quiet"
                  aria-label={m.account.removeLabel(p.nickname)}
                  isPending={busy === p.id}
                  onPress={() =>
                    act(p.id, async () => {
                      await api("account/passkeys/remove", { id: p.id });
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
        {data.fresh && passkeysSupported() && (
          <Button variant="secondary" isPending={busy === "add"} onPress={() => act("add", createPasskey)}>
            {m.account.addPasskey}
          </Button>
        )}
      </section>

      {data.password && (
        <section aria-labelledby="password">
          <h2 id="password">{m.account.passwordTitle}</h2>
          <p className="muted">
            {data.authenticator_app ? m.account.appSetUp : m.account.appMissing}{" "}
            {data.recovery_codes_left !== null && m.account.recoveryCodesLeft(data.recovery_codes_left)}
          </p>
          {data.fresh && (
            <Button
              variant="secondary"
              isPending={busy === "codes"}
              onPress={() =>
                act("codes", async () => {
                  setCodes((await api<{ codes: string[] }>("recovery-codes", {})).codes);
                })
              }
            >
              {m.account.newRecoveryCodes}
            </Button>
          )}
        </section>
      )}

      <section aria-labelledby="sessions">
        <h2 id="sessions">{m.account.sessions}</h2>
        <ul className="items" aria-labelledby="sessions">
          {data.sessions.map((s) => (
            <li key={s.id} className="item">
              <div className="item-text">
                <strong>{describeAgent(s.user_agent)}</strong>
                <span className="muted">
                  {s.current ? m.account.thisBrowser : m.account.active(when(s.last_seen))}
                  {s.address && ` · ${s.address}`}
                </span>
              </div>
              {!s.current && (
                <Button
                  variant="quiet"
                  aria-label={m.account.signOutLabel(describeAgent(s.user_agent))}
                  isPending={busy === s.id}
                  onPress={() =>
                    act(s.id, async () => {
                      await api("account/sessions/end", { id: s.id });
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
            isPending={busy === "others"}
            onPress={() =>
              act("others", async () => {
                await api("account/sessions/end", { others: true });
                return m.account.othersEnded(others);
              })
            }
          >
            {m.account.signOutOthers}
          </Button>
        )}
      </section>

      <div className="spaced">
        <Button
          variant="secondary"
          onPress={async () => {
            await api("signout", {});
            window.location.assign("/login/");
          }}
        >
          {m.account.signOut}
        </Button>
      </div>
    </Page>
  );
}
