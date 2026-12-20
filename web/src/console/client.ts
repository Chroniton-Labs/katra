// The console's session in this browser tab, and its management API client
// (types generated from api/openapi.yaml into api.gen.ts by `task api`).

import createClient from "openapi-fetch";
import type { components, paths } from "./api.gen";
import { authMiddleware, Session } from "./auth";

export type Caller = components["schemas"]["Caller"];
export type Role = components["schemas"]["Role"];

export const session = new Session({
  origin: window.location.origin,
  here: () => window.location.pathname + window.location.search + window.location.hash,
  assign: (url) => window.location.assign(url),
  storage: window.sessionStorage,
  fetch: (input, init) => window.fetch(input, init),
  now: () => Date.now(),
  timer: (fn, ms) => {
    const id = window.setTimeout(fn, ms);
    return () => window.clearTimeout(id);
  },
});

export const api = createClient<paths>({ baseUrl: "/api/v1" });
api.use(authMiddleware(session));

/** Who is signed in: GET /me. */
export async function me(): Promise<Caller> {
  const { data, error } = await api.GET("/me");
  if (error) throw new Error(error.title);
  return data;
}

/** The name to call the person by. */
export function nameOf(c: Caller): string {
  return c.display_name || c.name;
}
