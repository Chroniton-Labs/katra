import { useEffect, useRef, useState } from "react";
import { Checkbox, Form } from "react-aria-components";
import { api, ApiError, type Invitation, type TOTPSetup } from "../api";
import { Alert, Button, Field, Page } from "../components/ui";
import { Cancelled, passkeysSupported, registerPasskey, type RegisteredPasskey } from "../webauthn";

type Step =
  | { kind: "loading" }
  | { kind: "invalid"; message: string }
  | { kind: "choose" }
  | { kind: "app"; setup: TOTPSetup }
  | { kind: "codes"; codes: string[] }
  | { kind: "passkey-done"; passkey: RegisteredPasskey["passkey"] };

function message(e: unknown): string {
  return e instanceof Error ? e.message : "Something went wrong. Try again.";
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
      setStep({ kind: "invalid", message: "This link is incomplete. Copy the whole link you were sent, or ask for a new one." });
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
        setError("That took a while, so we started again. Try once more.");
      } else if (!(e instanceof Cancelled)) {
        setError(message(e));
      } else {
        setError(e.message);
      }
    } finally {
      setPending(false);
    }
  };

  const recovering = invitation?.purpose === "recover";
  const name = invitation ? invitation.display_name || invitation.username : "";

  switch (step.kind) {
    case "loading":
      return <Page title="Opening your link…">{null}</Page>;

    case "invalid":
      return (
        <Page title="This link can't be used">
          <Alert>{step.message}</Alert>
          <p>Ask whoever sent it for a new one.</p>
        </Page>
      );

    case "choose":
      return (
        <Page
          title={recovering ? `Recover your account` : `Welcome, ${name}`}
          lead={
            recovering
              ? `Set up a new way to sign in as ${invitation?.username}. Your other sessions will be signed out.`
              : `Set up how you'll sign in as ${invitation?.username}.`
          }
        >
          <Alert>{error}</Alert>
          {passkeysSupported() ? (
            <>
              <p>A passkey is the safest choice: your device's screen lock or a security key signs you in, and there is no password to steal.</p>
              <div className="stack">
                <Button isPending={pending} onPress={() => run(async () => setStep({ kind: "passkey-done", passkey: (await registerPasskey()).passkey }))}>
                  Create a passkey
                </Button>
                <Button
                  variant="secondary"
                  isDisabled={pending}
                  onPress={() => run(async () => setStep({ kind: "app", setup: await api<TOTPSetup>("enroll/totp/begin", {}) }))}
                >
                  Use a password and authenticator app instead
                </Button>
              </div>
            </>
          ) : (
            <>
              <Alert tone="info">This browser can't create passkeys, so set up a password and an authenticator app.</Alert>
              <Button isPending={pending} onPress={() => run(async () => setStep({ kind: "app", setup: await api<TOTPSetup>("enroll/totp/begin", {}) }))}>
                Continue
              </Button>
            </>
          )}
        </Page>
      );

    case "passkey-done":
      return (
        <Page title="You're all set" lead="Your passkey is ready. Next time, choose “Sign in with a passkey”.">
          {step.passkey.post_quantum && <Alert tone="success">This passkey uses post-quantum signatures (ML-DSA).</Alert>}
          <Button onPress={() => window.location.assign("/login/account")}>Continue</Button>
        </Page>
      );

    case "app":
      return (
        <AppSetup
          setup={step.setup}
          username={invitation?.username ?? ""}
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
      return <RecoveryCodes codes={step.codes} onDone={() => window.location.assign("/login/account")} />;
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
    <Page title="Password and authenticator app" lead="You'll need both each time you sign in.">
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
          label="Choose a password"
          type="password"
          autoComplete="new-password"
          description="At least 12 characters. A few unrelated words works well."
          value={password}
          onChange={setPassword}
          minLength={12}
          isRequired
        />
        <Field
          name="confirm"
          label="Type it again"
          type="password"
          autoComplete="new-password"
          value={confirm}
          onChange={setConfirm}
          isInvalid={mismatch}
          validate={() => (mismatch ? "The passwords don't match." : null)}
          isRequired
        />
        <h2>Add Katra to your authenticator app</h2>
        <p className="muted">Scan this code with an app such as 1Password, Bitwarden, Google Authenticator or Microsoft Authenticator.</p>
        <img className="qr" src={props.setup.qr} alt="QR code for your authenticator app" />
        <details>
          <summary>Can't scan it? Enter this key instead</summary>
          <p className="secret" aria-label="Setup key">{grouped}</p>
        </details>
        <Field
          name="code"
          label="Code from the app"
          className="field code-input"
          autoComplete="one-time-code"
          inputMode="numeric"
          placeholder="123456"
          isRequired
        />
        <Button type="submit" isPending={props.pending}>Finish setting up</Button>
      </Form>
    </Page>
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const text = `Katra recovery codes (${window.location.host})\nEach code works once.\n\n${codes.join("\n")}\n`;

  return (
    <Page
      title="Save your recovery codes"
      lead="If you lose your authenticator app, a recovery code and your password get you back in. This is the only time they're shown."
    >
      <ul className="codes" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="stack">
        <div className="row">
          <Button
            variant="secondary"
            className="grow"
            onPress={async () => {
              await navigator.clipboard.writeText(text);
              setCopied(true);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </Button>
          <Button
            variant="secondary"
            className="grow"
            onPress={() => {
              const a = document.createElement("a");
              a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
              a.download = "katra-recovery-codes.txt";
              a.click();
              URL.revokeObjectURL(a.href);
            }}
          >
            Download
          </Button>
        </div>
        <Checkbox isSelected={saved} onChange={setSaved} className="checkbox">
          <span className="box" aria-hidden="true" />
          I've saved these codes somewhere safe
        </Checkbox>
        <Button isDisabled={!saved} onPress={onDone}>
          Continue
        </Button>
      </div>
    </Page>
  );
}
