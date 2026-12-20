// Admin: a placeholder that says what is coming.

import { m } from "../../messages";
import type { Caller } from "../client";
import { ConsolePage } from "../Shell";

export function Admin({ caller }: { caller: Caller }) {
  return (
    <ConsolePage title={m.console.admin.title}>
      {caller.roles.length > 0 ? (
        <>
          <p className="lead">{m.console.admin.roles(caller.roles.map((r) => m.console.roles[r]))}</p>
          <p>{m.console.admin.coming}</p>
        </>
      ) : (
        <p>{m.console.admin.noRole}</p>
      )}
    </ConsolePage>
  );
}
