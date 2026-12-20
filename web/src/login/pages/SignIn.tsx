import { useEffect, useRef, useState } from "react";
import { Form } from "react-aria-components";
import { api, ApiError, currentSession, safeReturnTo } from "../api";
import { passkeyLevel } from "../authorize";
import { Alert, Button, Divider, Field, Page } from "../../ui/components";
import { m } from "../../messages";
import { passkeysSupported } from "../../ui/webauthn";
import { conditionalSupported, signInWithPasskey } from "../webauthn";

type Step = "start" | "totp" | "recovery";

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
  const [step, setStep] = useState<Step>("start");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [pending, setPending] = useState<"" | "passkey" | "password" | "code">("");
  const conditional = useRef<AbortController | null>(null);
  const destination = safeReturnTo(returnTo);
  const level = passkeyLevel(acr);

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
      // Autofill lives on the username field, which a passkey-only sign-in
      // does not show.
      if (!live || level || !(await conditionalSupported())) return;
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
        setNotice(m.signIn.recoveryCodesLeft(res.recovery_codes_left));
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

  if (level) {
    return (
      <Page title={m.signIn.title} lead={level === "hardware" ? m.signIn.hardwareRequired : m.signIn.passkeyRequired}>
        <Alert>{error}</Alert>
        {passkeysSupported() ? (
          <Button onPress={withPasskey} isPending={pending === "passkey"}>{m.signIn.withPasskey}</Button>
        ) : (
          <Alert tone="info">{m.signIn.noPasskeySupport}</Alert>
        )}
      </Page>
    );
  }

  return (
    <Page title={m.signIn.title} lead={m.signIn.lead}>
      <Alert>{error}</Alert>
      {passkeysSupported() && (
        <>
          <Button onPress={withPasskey} isPending={pending === "passkey"}>{m.signIn.withPasskey}</Button>
          <Divider>{m.signIn.orPassword}</Divider>
        </>
      )}
      <Form className="stack" onSubmit={(e) => { e.preventDefault(); void withPassword(new FormData(e.currentTarget)); }}>
        <Field name="username" label={m.signIn.username} autoComplete="username webauthn" isRequired />
        <Field name="password" label={m.signIn.password} type="password" autoComplete="current-password" isRequired />
        <Button type="submit" variant="secondary" isPending={pending === "password"}>{m.common.continue}</Button>
      </Form>
    </Page>
  );
}
