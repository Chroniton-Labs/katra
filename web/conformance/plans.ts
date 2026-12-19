// The conformance suite's plans this harness runs, and the configuration it
// gives them. Pure: no Playwright, so Vitest can check it.
//
// Pinned to suite release-v5.3.5 (see .woodpecker.yml). The module lists are
// copied from the plan classes (net.openid.conformance.openid.OIDCC*TestPlan)
// in that order; the harness fails if the suite returns another list, which
// is the cue to update them after bumping the suite.

export interface PlanDef {
  name: string;
  /** Plan-level variant. Only parameters the plan does not fix per module:
   * the suite answers 400 when one is set twice. */
  variant?: Record<string, string>;
  modules: readonly string[];
}

export const configPlan: PlanDef = {
  name: "oidcc-config-certification-test-plan",
  // The plan fixes server_metadata=discovery and client_registration=static_client.
  modules: ["oidcc-discovery-endpoint-verification"],
};

export const basicPlan: PlanDef = {
  name: "oidcc-basic-certification-test-plan",
  // The plan itself fixes response_type=code and client_auth_type
  // (client_secret_basic, and client_secret_post for one module).
  variant: { server_metadata: "discovery", client_registration: "static_client" },
  modules: [
    "oidcc-server",
    "oidcc-response-type-missing",
    "oidcc-idtoken-signature",
    "oidcc-idtoken-unsigned",
    "oidcc-userinfo-get",
    "oidcc-userinfo-post-header",
    "oidcc-userinfo-post-body",
    "oidcc-ensure-request-without-nonce-succeeds-for-code-flow",
    "oidcc-scope-profile",
    "oidcc-scope-email",
    "oidcc-scope-address",
    "oidcc-scope-phone",
    "oidcc-scope-all",
    "oidcc-alternate-happy-flow",
    "oidcc-display-page",
    "oidcc-display-popup",
    "oidcc-prompt-login",
    "oidcc-prompt-none-not-logged-in",
    "oidcc-prompt-none-logged-in",
    "oidcc-max-age-1",
    "oidcc-max-age-10000",
    "oidcc-ensure-request-with-unknown-parameter-succeeds",
    "oidcc-id-token-hint",
    "oidcc-login-hint",
    "oidcc-ui-locales",
    "oidcc-claims-locales",
    "oidcc-ensure-request-with-acr-values-succeeds",
    "oidcc-codereuse",
    "oidcc-codereuse-30seconds",
    "oidcc-ensure-registered-redirect-uri",
    "oidcc-ensure-post-request-succeeds",
    "oidcc-server-client-secret-post",
    "oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported",
    "oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported",
    "oidcc-claims-essential",
    "oidcc-ensure-request-object-with-redirect-uri",
    "oidcc-refresh-token",
    "oidcc-ensure-request-with-valid-pkce-succeeds",
  ],
};

export const logoutPlan: PlanDef = {
  name: "oidcc-rp-initiated-logout-certification-test-plan",
  // The plan fixes server_metadata, client_auth_type and response_mode.
  variant: { client_registration: "static_client", response_type: "code" },
  modules: [
    "oidcc-rp-initiated-logout-discovery-endpoint-verification",
    "oidcc-rp-initiated-logout",
    "oidcc-rp-initiated-logout-bad-post-logout-redirect-uri",
    "oidcc-rp-initiated-logout-modified-id-token-hint",
    "oidcc-rp-initiated-logout-no-id-token-hint",
    "oidcc-rp-initiated-logout-no-params",
    "oidcc-rp-initiated-logout-no-post-logout-redirect-uri",
    "oidcc-rp-initiated-logout-no-state",
    "oidcc-rp-initiated-logout-only-state",
    "oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri",
    "oidcc-rp-initiated-logout-bad-id-token-hint",
  ],
};

export const plans: readonly PlanDef[] = [configPlan, basicPlan, logoutPlan];

/** The RP-initiated logout plan runs unless KATRATEST_CONFORMANCE_LOGOUT=0. */
export function logoutEnabled(env: Record<string, string | undefined>): boolean {
  return env.KATRATEST_CONFORMANCE_LOGOUT !== "0";
}

export interface ClientCredentials {
  client_id: string;
  client_secret: string;
}

export interface SuiteSettings {
  katraUrl: string;
  alias: string;
  client: ClientCredentials;
  client2: ClientCredentials;
}

/** The test configuration posted with a new plan. */
export function planConfig(plan: PlanDef, s: SuiteSettings): Record<string, unknown> {
  return {
    alias: s.alias,
    description: `Katra: ${plan.name}`,
    server: { discoveryUrl: `${s.katraUrl}/.well-known/openid-configuration` },
    client: s.client,
    client2: s.client2,
    // oidcc-server-client-secret-post takes its client from here. Katra
    // offers no client_secret_post (DESIGN §7), so it gets the basic client
    // and the token endpoint refuses it: an expected failure.
    client_secret_post: s.client,
  };
}

export interface PlanModule {
  testModule: string;
  variant?: Record<string, string> | null;
}

/** Why the suite's module list differs from the declared one, if it does. */
export function moduleListMismatch(plan: PlanDef, got: readonly PlanModule[]): string | undefined {
  const names = got.map((m) => m.testModule);
  if (names.length === plan.modules.length && names.every((n, i) => n === plan.modules[i])) return undefined;
  return (
    `the suite's ${plan.name} has modules [${names.join(", ")}] but web/conformance/plans.ts declares ` +
    `[${plan.modules.join(", ")}]; update plans.ts for the pinned suite release`
  );
}
