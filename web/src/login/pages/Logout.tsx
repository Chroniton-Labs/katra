import { useEffect, useState } from "react";
import { api } from "../api";
import { Alert, Button, Page } from "../../ui/components";
import { afterSignOut, logoutErrorText } from "../logout";
import { m } from "../../messages";

interface LogoutRequest {
  application: string;
  signed_in: boolean;
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : m.common.somethingWentWrong;
}

/**
 * Asks the person to confirm a sign-out: one an application asked for
 * without proving who it was for (request), or the browser's own. Signing
 * out ends the session and the sign-ins it gave applications; the browser
 * then goes back to the application, or to the signed-out page.
 */
export function Logout({ request, error }: { request: string; error?: string }) {
  const [req, setReq] = useState<LogoutRequest | null>(null);
  const [failure, setFailure] = useState("");
  const [pending, setPending] = useState(false);

  useEffect(() => {
    if (error !== undefined) return;
    (async () => {
      try {
        const r = await api<LogoutRequest>(request ? `logout?${new URLSearchParams({ request })}` : "logout");
        if (!r.signed_in) {
          window.location.assign(afterSignOut(request));
          return;
        }
        setReq(r);
      } catch (e) {
        setFailure(message(e));
      }
    })();
  }, [request, error]);

  if (error !== undefined) {
    return (
      <Page title={m.logout.errorTitle} lead={logoutErrorText(error)}>
        <p>{m.logout.errorHelp}</p>
        <p className="muted spaced">
          <a href="/login/account">{m.logout.accountLink}</a>
        </p>
      </Page>
    );
  }

  const signOut = async () => {
    setFailure("");
    setPending(true);
    try {
      await api("logout", { request });
      window.location.assign(afterSignOut(request));
    } catch (e) {
      setFailure(message(e));
      setPending(false);
    }
  };

  if (!req) {
    return (
      <Page title={failure ? m.logout.errorTitle : m.logout.loading}>
        <Alert>{failure}</Alert>
      </Page>
    );
  }
  return (
    <Page title={m.logout.title} lead={req.application ? m.logout.leadFor(req.application) : m.logout.lead}>
      <Alert>{failure}</Alert>
      <p className="muted spaced">{m.logout.effect}</p>
      <div className="row">
        <Button className="grow" onPress={() => void signOut()} isPending={pending} isDisabled={pending}>
          {m.logout.signOut}
        </Button>
        <Button className="grow" variant="secondary" onPress={() => window.location.assign("/login/account")} isDisabled={pending}>
          {m.logout.cancel}
        </Button>
      </div>
    </Page>
  );
}

/** After a sign-out no application asked to return from. */
export function SignedOut() {
  return (
    <Page title={m.logout.doneTitle} lead={m.logout.doneLead}>
      <p className="muted spaced">
        <a href="/login/">{m.logout.signInAgain}</a>
      </p>
    </Page>
  );
}
