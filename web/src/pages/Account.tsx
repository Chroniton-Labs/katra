import { useEffect, useState } from "react";
import { api, currentSession, displayName, type Session } from "../api";
import { Alert, Button, Page } from "../components/ui";

const assuranceText: Record<Session["assurance"], string> = {
  hardware: "a security key",
  passkey: "a passkey",
  mfa: "a password and a second factor",
};

/** The signed-in person's account. Step 7 adds passkeys, codes and sessions. */
export function Account() {
  const [session, setSession] = useState<Session | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    currentSession()
      .then((s) => {
        if (s) setSession(s);
        else window.location.assign("/login/?return_to=" + encodeURIComponent("/login/account"));
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  if (error) {
    return (
      <Page title="Your account">
        <Alert>{error}</Alert>
      </Page>
    );
  }
  if (!session) return <Page title="Your account">{null}</Page>;

  return (
    <Page title={displayName(session.user)} lead="You're signed in to Katra.">
      <dl className="facts">
        <dt>Username</dt>
        <dd>{session.user.username}</dd>
        <dt>Signed in with</dt>
        <dd>{assuranceText[session.assurance]}</dd>
        <dt>Since</dt>
        <dd>{new Date(session.auth_time).toLocaleString()}</dd>
      </dl>
      <Button
        variant="secondary"
        onPress={async () => {
          await api("signout", {});
          window.location.assign("/login/");
        }}
      >
        Sign out
      </Button>
    </Page>
  );
}
