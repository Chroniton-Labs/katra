import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type User } from "../api";
import { RecoveryCodes } from "../components/RecoveryCodes";
import { Alert, Button, Page } from "../components/ui";
import { describeAgent } from "../device";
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
  if (!iso) return "never";
  const d = new Date(iso);
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  if (mins < 60 * 24) return `${Math.round(mins / 60)} h ago`;
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

async function createPasskey(): Promise<string> {
  const opts = await api<Record<string, unknown>>("account/passkeys/begin", {});
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
  } catch (e) {
    if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) throw new Cancelled("Cancelled.");
    if (e instanceof DOMException && e.name === "InvalidStateError") throw new Error("This device already holds one of your passkeys.");
    throw e;
  }
  if (!cred) throw new Cancelled("Cancelled.");
  const res = await api<{ passkey: { post_quantum: boolean } }>("account/passkeys/finish", {
    credential: credentialJSON(cred as PublicKeyCredential),
    nickname: describeAgent(navigator.userAgent),
  });
  return res.passkey.post_quantum ? "Passkey added. It uses post-quantum signatures." : "Passkey added.";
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
      <Page title="Your account">
        <Alert>{error}</Alert>
      </Page>
    );
  }

  const others = data.sessions.filter((s) => !s.current).length;
  const canRemovePasskey = data.passkeys.length > 1 || (data.password && data.authenticator_app);

  return (
    <Page title={data.user.display_name || data.user.username} lead={`Signed in as ${data.user.username}.`}>
      <Alert>{error}</Alert>
      <Alert tone="success">{notice}</Alert>
      {!data.fresh && (
        <div className="alert alert-info">
          <p>To change how you sign in, confirm it's you first.</p>
          <Button variant="secondary" onPress={() => window.location.assign(reauthURL)}>
            Confirm it's you
          </Button>
        </div>
      )}

      <section aria-labelledby="passkeys">
        <h2 id="passkeys">Passkeys</h2>
        {data.passkeys.length === 0 && <p className="muted">No passkeys yet.</p>}
        <ul className="items" aria-labelledby="passkeys">
          {data.passkeys.map((p) => (
            <li key={p.id} className="item">
              <div className="item-text">
                <strong>{p.nickname || "Passkey"}</strong>
                <span className="muted">
                  {p.synced ? "Synced" : "This device only"} · added {when(p.created)} · used {when(p.last_used)}
                </span>
                {p.post_quantum && <span className="badge">Post-quantum</span>}
              </div>
              {data.fresh && canRemovePasskey && (
                <Button
                  variant="quiet"
                  aria-label={`Remove ${p.nickname || "passkey"}`}
                  isPending={busy === p.id}
                  onPress={() =>
                    act(p.id, async () => {
                      await api("account/passkeys/remove", { id: p.id });
                      return "Passkey removed.";
                    })
                  }
                >
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
        {data.fresh && passkeysSupported() && (
          <Button variant="secondary" isPending={busy === "add"} onPress={() => act("add", createPasskey)}>
            Add a passkey
          </Button>
        )}
      </section>

      {data.password && (
        <section aria-labelledby="password">
          <h2 id="password">Password and authenticator app</h2>
          <p className="muted">
            {data.authenticator_app ? "Set up." : "Your authenticator app is missing: ask an administrator for a recovery link."}{" "}
            {data.recovery_codes_left !== null && `${data.recovery_codes_left} of 10 recovery codes left.`}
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
              Make new recovery codes
            </Button>
          )}
        </section>
      )}

      <section aria-labelledby="sessions">
        <h2 id="sessions">Where you're signed in</h2>
        <ul className="items" aria-labelledby="sessions">
          {data.sessions.map((s) => (
            <li key={s.id} className="item">
              <div className="item-text">
                <strong>{describeAgent(s.user_agent)}</strong>
                <span className="muted">
                  {s.current ? "This browser" : `Active ${when(s.last_seen)}`}
                  {s.address && ` · ${s.address}`}
                </span>
              </div>
              {!s.current && (
                <Button
                  variant="quiet"
                  aria-label={`Sign out ${describeAgent(s.user_agent)}`}
                  isPending={busy === s.id}
                  onPress={() =>
                    act(s.id, async () => {
                      await api("account/sessions/end", { id: s.id });
                      return "Signed out that session.";
                    })
                  }
                >
                  Sign out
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
                return others === 1 ? "Signed out 1 other session." : `Signed out ${others} other sessions.`;
              })
            }
          >
            Sign out everywhere else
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
          Sign out
        </Button>
      </div>
    </Page>
  );
}
