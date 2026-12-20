// Apps, My account and Admin: placeholders that say what is coming.

import { m } from "../../messages";
import type { Caller } from "../client";
import { ConsolePage } from "../Shell";

export function Apps() {
  return (
    <ConsolePage title={m.console.apps.title}>
      <p>{m.console.apps.coming}</p>
    </ConsolePage>
  );
}

export function MyAccount() {
  return (
    <ConsolePage title={m.console.account.title}>
      <p>{m.console.account.coming}</p>
      <p>
        <a href="/login/account">{m.console.account.link}</a>
      </p>
    </ConsolePage>
  );
}

export function Admin({ caller }: { caller: Caller }) {
  return (
    <ConsolePage title={m.console.admin.title}>
      <p>{caller.roles.length > 0 ? m.console.admin.coming : m.console.admin.noRole}</p>
    </ConsolePage>
  );
}
