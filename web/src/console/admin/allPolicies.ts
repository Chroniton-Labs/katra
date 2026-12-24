import { api } from "../client";
import { all, must } from "./hooks";
import type { AccessPolicy } from "./policies";

/** Every access policy, paged through: the choices an application or a rule can name. */
export function allPolicies(): Promise<AccessPolicy[]> {
  return all(async (page_token) =>
    must(await api.GET("/access-policies", { params: { query: { page_size: 200, ...(page_token ? { page_token } : {}) } } })),
  );
}
