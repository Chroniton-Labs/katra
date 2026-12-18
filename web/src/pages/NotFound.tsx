import { Page } from "../components/ui";

export function NotFound() {
  return (
    <Page title="Page not found">
      <p>
        There's nothing here. <a href="/login/">Go to sign in</a>.
      </p>
    </Page>
  );
}
