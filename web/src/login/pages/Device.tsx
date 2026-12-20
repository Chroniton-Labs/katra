import { useEffect, useState } from "react";
import { Form } from "react-aria-components";
import { api, ApiError, currentSession } from "../api";
import { scopeText } from "../authorize";
import { Alert, Button, Field, Page } from "../../ui/components";
import { m } from "../../messages";
import { deviceSignInPath, userCodeFrom } from "../usercode";

interface DeviceRequest {
  application: string;
  scopes: string[];
  user_code: string;
}

interface DeviceAnswer {
  outcome: "approved" | "denied" | "step_up";
  acr?: string;
}

type View =
  | { step: "loading" }
  | { step: "enter" }
  | { step: "confirm"; request: DeviceRequest }
  | { step: "approved" | "denied" }
  | { step: "refused"; message: string };

function message(e: unknown): string {
  return e instanceof Error ? e.message : m.common.somethingWentWrong;
}

/**
 * The device page (the device flow's verification_uri): the person enters
 * the code a TV or CLI shows (prefilled from ?code=), sees which application
 * it is for, and approves or denies it. Signing in comes first; an access
 * policy that needs a stronger sign-in sends them to sign in again, back here.
 */
export function Device({ code: initial }: { code?: string }) {
  const [view, setView] = useState<View>({ step: "loading" });
  const [code, setCode] = useState(userCodeFrom(initial) ?? initial ?? "");
  const [error, setError] = useState("");
  const [pending, setPending] = useState<"" | "lookup" | "approve" | "deny">("");

  const signIn = (c: string | null, step?: { acr?: string }) => window.location.assign(deviceSignInPath(c, step));

  const lookup = async (typed: string) => {
    setError("");
    const c = userCodeFrom(typed);
    if (!c) {
      setError(m.deviceLogin.invalidCode);
      setView({ step: "enter" });
      return;
    }
    setPending("lookup");
    try {
      const request = await api<DeviceRequest>("device", { code: c });
      setView({ step: "confirm", request });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        signIn(c);
        return;
      }
      setError(message(e));
      setView({ step: "enter" });
    } finally {
      setPending("");
    }
  };

  useEffect(() => {
    (async () => {
      try {
        if (!(await currentSession())) {
          signIn(userCodeFrom(initial));
          return;
        }
      } catch (e) {
        setError(message(e));
      }
      if (userCodeFrom(initial)) {
        await lookup(initial ?? "");
      } else {
        setView({ step: "enter" });
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const answer = async (request: DeviceRequest, approve: boolean) => {
    setError("");
    setPending(approve ? "approve" : "deny");
    try {
      const res = await api<DeviceAnswer>("device/answer", { code: request.user_code, approve });
      if (res.outcome === "step_up") {
        signIn(request.user_code, { acr: res.acr });
        return;
      }
      setView({ step: res.outcome });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        signIn(request.user_code);
        return;
      }
      if (e instanceof ApiError && e.type === "access_denied") {
        setView({ step: "refused", message: e.message });
      } else {
        setError(message(e));
      }
    } finally {
      setPending("");
    }
  };

  const another = () => {
    setCode("");
    setError("");
    setView({ step: "enter" });
  };

  switch (view.step) {
    case "loading":
      return (
        <Page title={m.deviceLogin.loading}>
          <Alert>{error}</Alert>
        </Page>
      );
    case "confirm": {
      const req = view.request;
      return (
        <Page title={m.deviceLogin.confirmTitle(req.application)} lead={m.deviceLogin.confirmLead(req.application)}>
          <Alert>{error}</Alert>
          <ul className="scopes">
            {req.scopes.map((s) => (
              <li key={s}>{scopeText(s)}</li>
            ))}
          </ul>
          <p className="muted spaced">{m.deviceLogin.checkCode(req.user_code)}</p>
          <div className="row">
            <Button className="grow" onPress={() => void answer(req, true)} isPending={pending === "approve"} isDisabled={pending !== ""}>
              {m.deviceLogin.approve}
            </Button>
            <Button className="grow" variant="secondary" onPress={() => void answer(req, false)} isPending={pending === "deny"} isDisabled={pending !== ""}>
              {m.deviceLogin.deny}
            </Button>
          </div>
        </Page>
      );
    }
    case "approved":
      return <Page title={m.deviceLogin.approvedTitle} lead={m.deviceLogin.approvedLead}>{null}</Page>;
    case "denied":
      return (
        <Page title={m.deviceLogin.deniedTitle} lead={m.deviceLogin.deniedLead}>
          <Button variant="quiet" onPress={another}>{m.deviceLogin.another}</Button>
        </Page>
      );
    case "refused":
      return (
        <Page title={m.deviceLogin.refusedTitle}>
          <Alert>{view.message}</Alert>
          <Button variant="quiet" onPress={another}>{m.deviceLogin.another}</Button>
        </Page>
      );
    case "enter":
      return (
        <Page title={m.deviceLogin.title} lead={m.deviceLogin.lead}>
          <Alert>{error}</Alert>
          <Form className="stack" onSubmit={(e) => { e.preventDefault(); void lookup(code); }}>
            <Field
              name="code"
              label={m.deviceLogin.codeLabel}
              className="field code-input"
              placeholder={m.deviceLogin.codePlaceholder}
              autoComplete="off"
              value={code}
              onChange={setCode}
              isRequired
              autoFocus
            />
            <Button type="submit" isPending={pending === "lookup"}>{m.common.continue}</Button>
          </Form>
        </Page>
      );
  }
}
