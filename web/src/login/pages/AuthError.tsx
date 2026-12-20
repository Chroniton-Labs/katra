import { errorText } from "../authorize";
import { Page } from "../../ui/components";
import { m } from "../../messages";

/**
 * Where the authorization endpoint shows a problem it must not send back to
 * the application: the application or its return address could not be
 * trusted, or the request expired.
 */
export function AuthError({ reason }: { reason?: string }) {
  return (
    <Page title={m.authError.title} lead={errorText(reason)}>
      <p>{m.authError.help}</p>
      <p className="muted spaced">
        <a href="/console/account">{m.authError.accountLink}</a>
      </p>
    </Page>
  );
}
