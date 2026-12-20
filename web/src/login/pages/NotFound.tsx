import { Page } from "../../ui/components";
import { m } from "../../messages";

export function NotFound() {
  return (
    <Page title={m.notFound.title}>
      <p>
        {m.notFound.body} <a href="/login/">{m.notFound.signInLink}</a>
      </p>
    </Page>
  );
}
