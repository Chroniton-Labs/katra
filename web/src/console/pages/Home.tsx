import { m } from "../../messages";
import { type Caller, nameOf } from "../client";
import { ConsolePage } from "../Shell";

/** The console's home page: who is signed in, and what they can do. */
export function Home({ caller }: { caller: Caller }) {
  return (
    <ConsolePage title={m.console.home.title} heading={m.console.home.greeting(nameOf(caller))}>
      <p className="lead">{m.console.home.lead}</p>
      <p>{caller.roles.length > 0 ? m.console.home.roles(caller.roles.map((r) => m.console.roles[r])) : m.console.home.noRoles}</p>
    </ConsolePage>
  );
}
