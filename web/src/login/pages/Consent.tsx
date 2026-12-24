import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import { AppName, type RequestingApp } from "../AppName";
import { resumePath, scopeText } from "../authorize";
import { Alert, Button, Page } from "../../ui/components";
import { m } from "../../messages";

interface AuthorizationRequest extends RequestingApp {
  scopes: string[];
  consent_needed: boolean;
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : m.common.somethingWentWrong;
}

/**
 * The consent page: an application asks to sign the person in, and they
 * allow or refuse it. Either way the browser then resumes the request at the
 * authorization endpoint, which sends it back to the application.
 */
export function Consent({ request }: { request: string }) {
  const [req, setReq] = useState<AuthorizationRequest | null>(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState<"" | "allow" | "deny">("");

  useEffect(() => {
    (async () => {
      try {
        const r = await api<AuthorizationRequest>(`authorization?${new URLSearchParams({ request })}`);
        if (!r.consent_needed) {
          window.location.assign(resumePath(request));
          return;
        }
        setReq(r);
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) {
          window.location.assign(`/login/?${new URLSearchParams({ return_to: resumePath(request) })}`);
          return;
        }
        setError(message(e));
      }
    })();
  }, [request]);

  const answer = async (approve: boolean) => {
    setError("");
    setPending(approve ? "allow" : "deny");
    try {
      await api("authorization/consent", { request, approve });
      window.location.assign(resumePath(request));
    } catch (e) {
      setError(message(e));
      setPending("");
    }
  };

  if (!req) {
    return (
      <Page title={error ? m.authError.title : m.consent.loading}>
        <Alert>{error}</Alert>
      </Page>
    );
  }
  return (
    <Page title={m.consent.title(req.application)} lead={<AppName app={req}>{m.consent.lead(req.application)}</AppName>}>
      <Alert>{error}</Alert>
      <ul className="scopes">
        {req.scopes.map((s) => (
          <li key={s}>{scopeText(s)}</li>
        ))}
      </ul>
      <p className="muted spaced">{m.consent.remember}</p>
      <div className="row">
        <Button className="grow" onPress={() => void answer(true)} isPending={pending === "allow"} isDisabled={pending !== ""}>
          {m.consent.allow}
        </Button>
        <Button className="grow" variant="secondary" onPress={() => void answer(false)} isPending={pending === "deny"} isDisabled={pending !== ""}>
          {m.consent.deny}
        </Button>
      </div>
    </Page>
  );
}
