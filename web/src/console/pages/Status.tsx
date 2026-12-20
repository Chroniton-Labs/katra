// What the console shows instead of a page: not found, loading, and the ways
// loading can fail.

import { Link, useRouter } from "@tanstack/react-router";
import { m } from "../../messages";
import { Button, Page } from "../../ui/components";
import { ConsolePage } from "../Shell";

export function NotFound() {
  return (
    <ConsolePage title={m.console.notFound.title}>
      <p>
        {m.console.notFound.body} <Link to="/">{m.console.notFound.homeLink}</Link>
      </p>
    </ConsolePage>
  );
}

/** While the console loads, or the browser is on its way to sign in. */
export function Loading({ text = m.console.loading }: { text?: string }) {
  return (
    <main className="page">
      <p role="status">{text}</p>
    </main>
  );
}

/** The console could not load: GET /me failed for a reason other than the sign-in. */
export function Failed() {
  const router = useRouter();
  return (
    <Page title={m.console.failed.title} lead={m.console.failed.body}>
      <Button onPress={() => void router.invalidate()}>{m.console.failed.reload}</Button>
    </Page>
  );
}

/** The return from signing in did not complete one. Nothing retries on its own, so nothing loops. */
export function SignInFailed({ onRetry }: { onRetry: () => void }) {
  return (
    <Page title={m.console.signInFailed.title} lead={m.console.signInFailed.body}>
      <Button onPress={onRetry}>{m.console.signInFailed.tryAgain}</Button>
    </Page>
  );
}
