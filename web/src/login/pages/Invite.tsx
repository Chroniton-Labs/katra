import { useEffect, useRef, useState } from "react";
import { Form } from "react-aria-components";
import { api, ApiError, currentSession, type Invitation, type TOTPSetup } from "../api";
import { RecoveryCodes } from "../RecoveryCodes";
import { describeAgent } from "../../ui/device";
import { Alert, Button, Field, Page } from "../../ui/components";
import { m } from "../../messages";
import { Cancelled, passkeysSupported } from "../../ui/webauthn";
import { registerBackup, registerPasskey, type RegisteredPasskey } from "../webauthn";

type Step =
  | { kind: "loading" }
  | { kind: "invalid"; message: string }
  | { kind: "choose" }
  | { kind: "app"; setup: TOTPSetup }
  | { kind: "codes"; codes: string[] }
  | { kind: "passkey-done"; passkey: RegisteredPasskey["passkey"]; backedUp?: boolean };

function message(e: unknown): string {
  return e instanceof Error ? e.message : m.common.somethingWentWrong;
}

/**
 * The page an invitation or recovery link opens: /login/invite#<token>. The
 * token is in the fragment so it never reaches a server log or a Referer
 * header; the page reads it, removes it from the address bar and history, and
 * keeps it only in memory.
 */
export function Invite() {
  const token = useRef<string>("");
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [step, setStep] = useState<Step>({ kind: "loading" });
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  const open = async () => {
    try {
      setInvitation(await api<Invitation>("invitation", { token: token.current }));
      setStep({ kind: "choose" });
    } catch (e) {
      setStep({ kind: "invalid", message: message(e) });
    }
  };

  useEffect(() => {
    token.current = window.location.hash.slice(1);
    if (window.location.hash) {
      history.replaceState(history.state, "", window.location.pathname + window.location.search);
    }
    if (!token.current) {
      setStep({ kind: "invalid", message: m.invite.incomplete });
      return;
    }
    void open();
  }, []);

  // Each step talks to one enrollment flow; if it expired (15 minutes), the
  // invitation is still unspent, so open it again and let the person retry.
  const run = async (fn: () => Promise<void>) => {
    setError("");
    setPending(true);
    try {
      await fn();
    } catch (e) {
      if (e instanceof ApiError && e.type === "flow_expired") {
        await open();
        setError(m.invite.restarted);
      } else if (e instanceof ApiError && e.type === "invitation_invalid") {
        // Used meanwhile, or no longer allowed: the link is dead.
        setStep({ kind: "invalid", message: e.message });
      } else if (!(e instanceof Cancelled)) {
        setError(message(e));
      } else {
        setError(e.message);
      }
    } finally {
      setPending(false);
    }
  };

  // Whoever runs the installation starts at its first steps, the rest at
  // their own account.
  const toAccount = async () => {
    const roles = await currentSession().then(
      (s) => s?.roles ?? [],
      () => [],
    );
    const starting = invitation?.purpose === "enroll" && roles.some((r) => r === "owner" || r === "admin");
    window.location.assign(starting ? "/console/admin" : "/console/account#methods");
  };

  // The person is signed in by now, and the invitation spent: whatever goes
  // wrong here leaves them where they are, able to retry or skip.
  const addBackup = async (passkey: RegisteredPasskey["passkey"]) => {
    setError("");
    setPending(true);
    try {
      await registerBackup();
      setStep({ kind: "passkey-done", passkey, backedUp: true });
    } catch (e) {
      setError(message(e));
    } finally {
      setPending(false);
    }
  };

  const recovering = invitation?.purpose === "recover";
  const name = invitation ? invitation.display_name || invitation.username : "";
  const username = invitation?.username ?? "";

  switch (step.kind) {
    case "loading":
      return <Page title={m.invite.loading}>{null}</Page>;

    case "invalid":
      return (
        <Page title={m.invite.invalidTitle}>
          <Alert>{step.message}</Alert>
          <p>{m.invite.invalidHelp}</p>
        </Page>
      );

    case "choose":
      return (
        <Page
          title={recovering ? m.invite.recoverTitle : m.invite.welcome(name)}
          lead={recovering ? m.invite.recoverLead(username) : m.invite.enrollLead(username)}
        >
          <Alert>{error}</Alert>
          {passkeysSupported() ? (
            <>
              <p>{m.invite.passkeyPitch}</p>
              <div className="stack">
                <Button isPending={pending} onPress={() => run(async () => setStep({ kind: "passkey-done", passkey: (await registerPasskey(describeAgent(navigator.userAgent))).passkey }))}>
                  {m.invite.createPasskey}
                </Button>
                <Button
                  variant="secondary"
                  isDisabled={pending}
                  onPress={() => run(async () => setStep({ kind: "app", setup: await api<TOTPSetup>("enroll/totp/begin", {}) }))}
                >
                  {m.invite.useAppInstead}
                </Button>
              </div>
            </>
          ) : (
            <>
              <Alert tone="info">{m.invite.noPasskeySupport}</Alert>
              <Button isPending={pending} onPress={() => run(async () => setStep({ kind: "app", setup: await api<TOTPSetup>("enroll/totp/begin", {}) }))}>
                {m.common.continue}
              </Button>
            </>
          )}
        </Page>
      );

    case "passkey-done":
      return (
        <Page title={m.invite.doneTitle} lead={m.invite.doneLead}>
          {step.passkey.post_quantum && <Alert tone="success">{m.invite.postQuantum}</Alert>}
          <Alert>{error}</Alert>
          {step.backedUp ? (
            <>
              <Alert tone="success">{m.invite.backupAdded}</Alert>
              <Button autoFocus onPress={() => void toAccount()}>{m.common.continue}</Button>
            </>
          ) : (
            <>
              <h2>{m.invite.backupTitle}</h2>
              <p>{m.invite.backupHelp}</p>
              <div className="stack">
                <Button isPending={pending} onPress={() => void addBackup(step.passkey)}>{m.invite.addBackup}</Button>
                <Button variant="secondary" isDisabled={pending} onPress={() => void toAccount()}>{m.invite.skip}</Button>
              </div>
            </>
          )}
        </Page>
      );

    case "app":
      return (
        <AppSetup
          setup={step.setup}
          username={username}
          error={error}
          pending={pending}
          onSubmit={(password, code) =>
            run(async () => {
              await api("enroll/password", { password, code });
              // Recovery codes need a recent sign-in, which this just was.
              const { codes } = await api<{ codes: string[] }>("recovery-codes", {});
              setStep({ kind: "codes", codes });
            })
          }
        />
      );

    case "codes":
      return <RecoveryCodes codes={step.codes} onDone={() => void toAccount()} />;
  }
}

function AppSetup(props: {
  setup: TOTPSetup;
  username: string;
  error: string;
  pending: boolean;
  onSubmit: (password: string, code: string) => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const mismatch = confirm !== "" && confirm !== password;
  const grouped = props.setup.secret.match(/.{1,4}/g)?.join(" ") ?? props.setup.secret;

  return (
    <Page title={m.appSetup.title} lead={m.appSetup.lead}>
      <Alert>{props.error}</Alert>
      <Form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!mismatch) props.onSubmit(password, String(new FormData(e.currentTarget).get("code") ?? ""));
        }}
      >
        {/* Lets password managers save the username with the new password. */}
        <input type="text" name="username" autoComplete="username" value={props.username} readOnly hidden />
        <Field
          name="password"
          label={m.appSetup.password}
          type="password"
          autoComplete="new-password"
          description={m.appSetup.passwordHint(props.setup.password_min_length)}
          value={password}
          onChange={setPassword}
          minLength={props.setup.password_min_length}
          isRequired
        />
        <Field
          name="confirm"
          label={m.appSetup.confirm}
          type="password"
          autoComplete="new-password"
          value={confirm}
          onChange={setConfirm}
          isInvalid={mismatch}
          validate={() => (mismatch ? m.appSetup.mismatch : null)}
          isRequired
        />
        <h2>{m.appSetup.addTitle}</h2>
        <p className="muted">{m.appSetup.scanHelp}</p>
        <img className="qr" src={props.setup.qr} alt={m.appSetup.qrAlt} />
        <details>
          <summary>{m.appSetup.cantScan}</summary>
          <p className="secret" aria-label={m.appSetup.setupKey}>{grouped}</p>
        </details>
        <Field
          name="code"
          label={m.appSetup.code}
          className="field code-input"
          autoComplete="one-time-code"
          inputMode="numeric"
          placeholder={m.appSetup.codePlaceholder}
          isRequired
        />
        <Button type="submit" isPending={props.pending}>{m.appSetup.finish}</Button>
      </Form>
    </Page>
  );
}
