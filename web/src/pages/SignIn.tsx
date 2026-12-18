import { useEffect, useRef, useState } from "react";
import { Form } from "react-aria-components";
import { api, ApiError, currentSession, safeReturnTo } from "../api";
import { Alert, Button, Divider, Field, Page } from "../components/ui";
import { conditionalSupported, passkeysSupported, signInWithPasskey } from "../webauthn";

type Step = "start" | "totp" | "recovery";

function message(e: unknown): string {
  return e instanceof Error ? e.message : "Something went wrong. Try again.";
}

/**
 * The sign-in page. With prompt "login" (from the account page, to confirm
 * it's you before a change) it signs in again even when already signed in.
 */
export function SignIn({ returnTo, prompt }: { returnTo?: string; prompt?: string }) {
  const [step, setStep] = useState<Step>("start");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [pending, setPending] = useState<"" | "passkey" | "password" | "code">("");
  const conditional = useRef<AbortController | null>(null);
  const destination = safeReturnTo(returnTo);

  const done = () => window.location.assign(destination);

  // Already signed in: go straight on. Otherwise offer passkeys in the
  // username field's autofill, where the browser supports it.
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        if (prompt !== "login" && (await currentSession())) {
          done();
          return;
        }
      } catch {
        // The API being down is reported when the person acts.
      }
      if (!live || !(await conditionalSupported())) return;
      const ctl = new AbortController();
      conditional.current = ctl;
      try {
        await signInWithPasskey(true, ctl.signal);
        done();
      } catch (e) {
        // Quiet unless a passkey the person picked was refused: a failure to
        // set up autofill is not worth an alarm, and the button still works.
        if (live && !ctl.signal.aborted && e instanceof ApiError && e.type.startsWith("passkey_")) setError(message(e));
      }
    })();
    return () => {
      live = false;
      conditional.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const stopAutofill = () => {
    conditional.current?.abort();
    conditional.current = null;
  };

  const withPasskey = async () => {
    stopAutofill();
    setError("");
    setPending("passkey");
    try {
      await signInWithPasskey(false);
      done();
    } catch (e) {
      setError(message(e));
    } finally {
      setPending("");
    }
  };

  const withPassword = async (form: FormData) => {
    stopAutofill();
    setError("");
    setPending("password");
    try {
      await api("password", { username: form.get("username"), password: form.get("password") });
      setStep("totp");
    } catch (e) {
      setError(message(e));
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
        setNotice(`You have ${res.recovery_codes_left} recovery codes left. Make new ones from your account page.`);
      }
      done();
    } catch (e) {
      if (e instanceof ApiError && e.type === "flow_expired") {
        setStep("start");
      }
      setError(message(e));
    } finally {
      setPending("");
    }
  };

  if (step !== "start") {
    const totp = step === "totp";
    return (
      <Page
        title={totp ? "Enter your code" : "Use a recovery code"}
        lead={totp ? "Open your authenticator app and enter the 6-digit code for Katra." : "Enter one of the recovery codes you saved. Each code works once."}
      >
        <Alert>{error}</Alert>
        <Alert tone="info">{notice}</Alert>
        <Form className="stack" onSubmit={(e) => { e.preventDefault(); void withCode(new FormData(e.currentTarget)); }}>
          <Field
            key={step}
            name="code"
            label={totp ? "Code" : "Recovery code"}
            className="field code-input"
            autoComplete="one-time-code"
            inputMode={totp ? "numeric" : "text"}
            placeholder={totp ? "123456" : "XXXX-XXXX-XXXX"}
            isRequired
            autoFocus
          />
          <Button type="submit" isPending={pending === "code"}>Continue</Button>
        </Form>
        <p className="muted spaced">
          <Button variant="quiet" onPress={() => { setError(""); setStep(totp ? "recovery" : "totp"); }}>
            {totp ? "Lost your authenticator app? Use a recovery code" : "Use your authenticator app instead"}
          </Button>
        </p>
      </Page>
    );
  }

  return (
    <Page title="Sign in" lead="Use the passkey on this device or your security key.">
      <Alert>{error}</Alert>
      {passkeysSupported() && (
        <>
          <Button onPress={withPasskey} isPending={pending === "passkey"}>Sign in with a passkey</Button>
          <Divider>or use your password</Divider>
        </>
      )}
      <Form className="stack" onSubmit={(e) => { e.preventDefault(); void withPassword(new FormData(e.currentTarget)); }}>
        <Field name="username" label="Username" autoComplete="username webauthn" isRequired />
        <Field name="password" label="Password" type="password" autoComplete="current-password" isRequired />
        <Button type="submit" variant="secondary" isPending={pending === "password"}>Continue</Button>
      </Form>
    </Page>
  );
}
