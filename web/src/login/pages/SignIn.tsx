import { useEffect, useRef, useState } from "react";
import { Form } from "react-aria-components";
import { api, ApiError, currentSession, safeReturnTo } from "../api";
import { AppName, type RequestingApp } from "../AppName";
import { passkeyLevel, requestOf } from "../authorize";
import { Alert, Button, Field, Page } from "../../ui/components";
import { m } from "../../messages";
import { passkeysSupported } from "../../ui/webauthn";
import { conditionalSupported, signInWithPasskey } from "../webauthn";

type Step = "start" | "other" | "totp" | "recovery";

function message(e: unknown): string {
  return e instanceof Error ? e.message : m.common.somethingWentWrong;
}

/**
 * The sign-in page. With prompt "login" (an application, the console
 * included, asking for a fresh sign-in) it signs in again even
 * when already signed in. With acr "passkey" or "hardware" (an application's
 * access policy needs that level) it offers passkeys only.
 */
export function SignIn({ returnTo, prompt, acr }: { returnTo?: string; prompt?: string; acr?: string }) {
  // Without passkeys there is only the password.
  const first: Step = passkeysSupported() ? "start" : "other";
  const [step, setStep] = useState<Step>(first);
  const [username, setUsername] = useState("");
  const [app, setApp] = useState<RequestingApp>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [pending, setPending] = useState<"" | "passkey" | "password" | "code">("");
  // Passkey autofill waiting in the username field, and when it has let go.
  const waiting = useRef<{ abort: () => void; ended: Promise<void> } | null>(null);
  // Set while the person signs in some other way, and once the page is gone.
  const busy = useRef(false);
  const offers = useRef(0);
  const [autofill, setAutofill] = useState(false);
  const [returned, setReturned] = useState(false);
  const destination = safeReturnTo(returnTo);
  const level = passkeyLevel(acr);

  const done = () => window.location.assign(destination);

  // Who is asking, when an application sent the person here. Signing in
  // works without knowing, so a failure to find out is not reported.
  useEffect(() => {
    const request = requestOf(destination);
    if (!request) return;
    let live = true;
    api<RequestingApp>(`authorization/application?${new URLSearchParams({ request })}`).then(
      (a) => live && setApp(a),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [destination]);

  // Offers passkeys in the username field's autofill, where the browser
  // supports it; again after an attempt that failed, but not without end
  // when the same passkey keeps being refused.
  const offerAutofill = async () => {
    // A passkey-only sign-in shows no username field.
    if (level || !(await conditionalSupported())) return;
    setAutofill(true);
    if (busy.current || waiting.current || offers.current >= 5) return;
    offers.current++;
    const ctl = new AbortController();
    let picked = false;
    const attempt = signInWithPasskey({ conditional: true, signal: ctl.signal, picked: () => (picked = true) });
    const ended = attempt.then(
      () => undefined,
      () => undefined,
    );
    waiting.current = { abort: () => ctl.abort(), ended };
    try {
      await attempt;
      done();
    } catch (e) {
      waiting.current = null;
      // Quiet unless the person picked a passkey: a failure to set up
      // autofill is not worth an alarm, and the button still works.
      if (picked && !busy.current) {
        setError(message(e));
        void offerAutofill();
      }
    }
  };

  // Lets go of autofill. It waits for that, because a request still being
  // set up would replace the flow of the sign-in that comes next.
  const stopAutofill = async () => {
    busy.current = true;
    waiting.current?.abort();
    await waiting.current?.ended;
  };

  const resumeAutofill = () => {
    busy.current = false;
    void offerAutofill();
  };

  // Already signed in: go straight on.
  useEffect(() => {
    let live = true;
    busy.current = false;
    (async () => {
      try {
        if (prompt !== "login" && (await currentSession())) {
          if (live) done();
          return;
        }
      } catch {
        // The API being down is reported when the person acts.
      }
      if (live) void offerAutofill();
    })();
    return () => {
      live = false;
      busy.current = true;
      waiting.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const withPasskey = async (elsewhere = false) => {
    setError("");
    setPending("passkey");
    await stopAutofill();
    try {
      await signInWithPasskey({ elsewhere });
      done();
    } catch (e) {
      setError(message(e));
      resumeAutofill();
    } finally {
      setPending("");
    }
  };

  const withPassword = async (form: FormData) => {
    setError("");
    setPending("password");
    await stopAutofill();
    try {
      await api("password", { username, password: form.get("password") });
      setStep("totp");
    } catch (e) {
      setError(message(e));
      resumeAutofill();
    } finally {
      setPending("");
    }
  };

  const withCode = async (form: FormData) => {
    setError("");
    setPending("code");
    try {
      const res = await api<{ recovery_codes_left?: number }>(step === "totp" ? "totp" : "recovery-code", { code: form.get("code") });
      if (res.recovery_codes_left !== undefined && res.recovery_codes_left <= 3) {
        setNotice(m.signIn.recoveryCodesLeft(res.recovery_codes_left));
      }
      done();
    } catch (e) {
      if (e instanceof ApiError && e.type === "flow_expired") {
        setStep("other");
        resumeAutofill();
      }
      setError(message(e));
    } finally {
      setPending("");
    }
  };

  if (step === "totp" || step === "recovery") {
    const totp = step === "totp";
    return (
      <Page
        title={totp ? m.signIn.totpTitle : m.signIn.recoveryTitle}
        lead={totp ? m.signIn.totpLead : m.signIn.recoveryLead}
      >
        <Alert>{error}</Alert>
        <Alert tone="info">{notice}</Alert>
        <Form className="stack" onSubmit={(e) => { e.preventDefault(); void withCode(new FormData(e.currentTarget)); }}>
          <Field
            key={step}
            name="code"
            label={totp ? m.signIn.totpLabel : m.signIn.recoveryLabel}
            className="field code-input"
            autoComplete="one-time-code"
            inputMode={totp ? "numeric" : "text"}
            placeholder={totp ? m.signIn.totpPlaceholder : m.signIn.recoveryPlaceholder}
            isRequired
            autoFocus
          />
          <Button type="submit" isPending={pending === "code"}>{m.common.continue}</Button>
        </Form>
        <p className="muted spaced">
          <Button variant="quiet" onPress={() => { setError(""); setStep(totp ? "recovery" : "totp"); }}>
            {totp ? m.signIn.useRecoveryCode : m.signIn.useAuthenticatorApp}
          </Button>
        </p>
      </Page>
    );
  }

  const title = m.signIn.title(m.brand);
  const lead = app && <AppName app={app}>{m.signIn.continueTo(app.application)}</AppName>;

  if (level) {
    return (
      <Page title={title} lead={lead}>
        <p>{level === "hardware" ? m.signIn.hardwareRequired : m.signIn.passkeyRequired}</p>
        <Alert>{error}</Alert>
        {passkeysSupported() ? (
          <Button onPress={() => void withPasskey()} isPending={pending === "passkey"}>{m.signIn.withPasskey}</Button>
        ) : (
          <Alert tone="info">{m.signIn.noPasskeySupport}</Alert>
        )}
      </Page>
    );
  }

  if (step === "other") {
    return (
      <Page title={first === "other" ? title : m.signIn.other} lead={lead}>
        <Alert>{error}</Alert>
        {first === "other" && <Alert tone="info">{m.signIn.passwordOnly}</Alert>}
        <h2 className="sr-only">{m.signIn.withPassword}</h2>
        <Form className="stack" onSubmit={(e) => { e.preventDefault(); void withPassword(new FormData(e.currentTarget)); }}>
          <Field name="username" label={m.signIn.username} autoComplete="username webauthn" value={username} onChange={setUsername} isRequired autoFocus={!username} />
          <Field name="password" label={m.signIn.password} type="password" autoComplete="current-password" isRequired autoFocus={!!username} />
          <Button type="submit" isPending={pending === "password"}>{m.common.continue}</Button>
        </Form>
        {first === "start" && (
          <section className="other-ways">
            <h2>{m.signIn.phone}</h2>
            <p className="muted">{m.signIn.phoneHelp}</p>
            <Button variant="secondary" onPress={() => void withPasskey(true)} isPending={pending === "passkey"}>{m.signIn.usePhone}</Button>
          </section>
        )}
        <section className="other-ways">
          <h2>{m.signIn.recovery}</h2>
          <p className="muted">{m.signIn.recoveryHelp}</p>
          <p className="muted">{m.signIn.lost}</p>
        </section>
        {first === "start" && (
          <Button variant="quiet" onPress={() => { setError(""); setReturned(true); setStep("start"); }}>{m.signIn.back}</Button>
        )}
      </Page>
    );
  }

  return (
    <Page title={title} lead={lead}>
      <Alert>{error}</Alert>
      <div className="stack">
        <Button autoFocus={returned} onPress={() => void withPasskey()} isPending={pending === "passkey"}>{m.signIn.withPasskey}</Button>
        {/* For passkey autofill; Enter carries the name on to the password. */}
        <Form onSubmit={(e) => { e.preventDefault(); setError(""); setStep("other"); }}>
          <Field name="username" label={m.signIn.username} description={autofill ? m.signIn.usernameHint : undefined} autoComplete="username webauthn" value={username} onChange={setUsername} />
        </Form>
        <Button variant="quiet" onPress={() => { setError(""); setStep("other"); }}>{m.signIn.other}</Button>
      </div>
    </Page>
  );
}
