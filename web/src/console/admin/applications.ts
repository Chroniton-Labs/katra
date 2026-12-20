// Applications as the Admin pages edit them (DESIGN.md sections 5 and 7):
// a form's values, the defaults for each type of application, and the
// request a form stands for. The API checks every rule; this only shapes
// what was typed into what the contract takes.

import { m } from "../../messages";
import type { components } from "../api.gen";
import { formatLabels, parseLabels } from "./resource";

export type Application = components["schemas"]["Application"];
export type ApplicationFields = components["schemas"]["ApplicationFields"];
export type ApplicationType = components["schemas"]["ApplicationType"];
export type GrantType = components["schemas"]["GrantType"];
export type Scope = components["schemas"]["Scope"];
export type AuthMethod = components["schemas"]["TokenEndpointAuthMethod"];
export type SigningAlgorithm = components["schemas"]["SigningAlgorithm"];
export type Consent = components["schemas"]["Consent"];
export type SettingsFields = components["schemas"]["SettingsFields"];

export const applicationTypes: readonly ApplicationType[] = ["web", "spa", "native", "device"];

/** ML-DSA-65 first: the post-quantum choice the console recommends (DESIGN.md section 14). */
export const signingAlgorithms: readonly SigningAlgorithm[] = ["ML-DSA-65", "RS256", "ES256", "EdDSA"];

/** Whether tokens signed with alg stay unforgeable against a quantum computer. */
export function isPostQuantum(alg: string | undefined): boolean {
  return alg === "ML-DSA-65";
}

/** The scopes an application other than the console may be given, in the order the form lists them. */
export const scopeChoices: readonly Scope[] = ["openid", "profile", "email", "groups", "offline_access"];

const scopeOrder: readonly Scope[] = [...scopeChoices, "katra-api"];

export const deviceGrant: GrantType = "urn:ietf:params:oauth:grant-type:device_code";

/** Whether an application of this type is a confidential client, holding a secret or a private key. */
export function isConfidential(type: ApplicationType): boolean {
  return type === "web";
}

/** An application form's values, as typed. */
export interface AppValues {
  name: string;
  display_name: string;
  description: string;
  labels: string;
  type: ApplicationType;
  /** One URI a line. */
  redirect_uris: string;
  post_logout_redirect_uris: string;
  refresh_tokens: boolean;
  scopes: Scope[];
  auth_method: AuthMethod;
  signing_algorithm: SigningAlgorithm;
  access_token_minutes: string;
  id_token_minutes: string;
  refresh_token_hours: string;
  consent: Consent;
  require_pkce: boolean;
  /** "" for none. */
  access_policy_id: string;
  visible_groups: string[];
  launch_url: string;
  initiate_login_uri: string;
  /** "" for none. */
  icon_id: string;
  category: string;
  show_in_launcher: boolean;
  enabled: boolean;
}

/** Token lifetimes as a form shows them: minutes, minutes and hours. */
export type Lifetimes = Pick<AppValues, "access_token_minutes" | "id_token_minutes" | "refresh_token_hours">;

/** The lifetimes a new installation's settings give applications. */
const initialLifetimes: Lifetimes = { access_token_minutes: "10", id_token_minutes: "10", refresh_token_hours: "720" };

/** The lifetimes the installation's settings (GET /settings) give an application that sets none. */
export function settingsLifetimes(s: SettingsFields): Lifetimes {
  return {
    access_token_minutes: inUnits(s.default_access_token_lifetime, 60, initialLifetimes.access_token_minutes),
    id_token_minutes: inUnits(s.default_id_token_lifetime, 60, initialLifetimes.id_token_minutes),
    refresh_token_hours: inUnits(s.default_refresh_token_lifetime, 3600, initialLifetimes.refresh_token_hours),
  };
}

/**
 * The values a new application of type starts with: the API's defaults,
 * with the token lifetimes the installation's settings give (lifetimes),
 * except ML-DSA-65 for signing (the recommended choice), and refresh tokens
 * for the types that run unattended (native and device). A web application
 * is confidential (a client secret); the others are public clients, which
 * always use PKCE.
 */
export function newAppValues(type: ApplicationType, lifetimes: Lifetimes = initialLifetimes): AppValues {
  return {
    name: "",
    display_name: "",
    description: "",
    labels: "",
    type,
    redirect_uris: "",
    post_logout_redirect_uris: "",
    refresh_tokens: type === "native" || type === "device",
    scopes: ["openid", "profile", "email"],
    auth_method: isConfidential(type) ? "client_secret_basic" : "none",
    signing_algorithm: "ML-DSA-65",
    ...lifetimes,
    consent: "implicit",
    require_pkce: true,
    access_policy_id: "",
    visible_groups: [],
    launch_url: "",
    initiate_login_uri: "",
    icon_id: "",
    category: "",
    show_in_launcher: true,
    enabled: true,
  };
}

/**
 * v as an application of another type: a confidential client keeps its
 * authentication method (a secret, unless it had one already), a public
 * client authenticates with none and always uses PKCE. The rest stays,
 * so switching back loses nothing typed.
 */
export function withType(v: AppValues, type: ApplicationType): AppValues {
  const confidential = isConfidential(type);
  return {
    ...v,
    type,
    auth_method: confidential ? (v.auth_method === "none" ? "client_secret_basic" : v.auth_method) : "none",
    require_pkce: confidential ? v.require_pkce : true,
  };
}

/** A count of seconds in unit (60 for minutes), as a person reads it. */
function inUnits(seconds: number | undefined, unit: number, fallback: string): string {
  return seconds === undefined ? fallback : String(seconds / unit);
}

/** The values of an application as read. */
export function appValuesOf(a: Application): AppValues {
  const d = newAppValues(a.type);
  return {
    name: a.name,
    display_name: a.display_name ?? "",
    description: a.description ?? "",
    labels: formatLabels(a.labels),
    type: a.type,
    redirect_uris: (a.redirect_uris ?? []).join("\n"),
    post_logout_redirect_uris: (a.post_logout_redirect_uris ?? []).join("\n"),
    refresh_tokens: (a.grant_types ?? []).includes("refresh_token"),
    scopes: a.scopes ?? [],
    auth_method: a.token_endpoint_auth_method ?? d.auth_method,
    signing_algorithm: a.signing_algorithm ?? "RS256",
    access_token_minutes: inUnits(a.access_token_lifetime, 60, d.access_token_minutes),
    id_token_minutes: inUnits(a.id_token_lifetime, 60, d.id_token_minutes),
    refresh_token_hours: inUnits(a.refresh_token_lifetime, 3600, d.refresh_token_hours),
    consent: a.consent ?? "implicit",
    require_pkce: a.require_pkce ?? true,
    access_policy_id: a.access_policy_id ?? "",
    visible_groups: a.visible_groups ?? [],
    launch_url: a.launch_url ?? "",
    initiate_login_uri: a.initiate_login_uri ?? "",
    icon_id: a.icon_id ?? "",
    category: a.category ?? "",
    show_in_launcher: a.show_in_launcher ?? true,
    enabled: !(a.disabled ?? false),
  };
}

/** The non-empty lines of text, trimmed. */
export function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

/** A positive count typed in unit (60 for minutes) as whole seconds, or undefined when it is not one. */
export function toSeconds(text: string, unit: number): number | undefined {
  const t = text.trim();
  const n = Number(t);
  if (!t || !Number.isFinite(n)) return undefined;
  const s = Math.round(n * unit);
  return s > 0 ? s : undefined;
}

/** The form fields that show their own errors: the API's field names. */
export const appFormFields: ReadonlySet<string> = new Set([
  "name",
  "display_name",
  "description",
  "labels",
  "type",
  "redirect_uris",
  "post_logout_redirect_uris",
  "token_endpoint_auth_method",
  "signing_algorithm",
  "access_token_lifetime",
  "id_token_lifetime",
  "refresh_token_lifetime",
  "consent",
  "access_policy_id",
  "launch_url",
  "initiate_login_uri",
  "category",
]);

/**
 * The application v stands for, every writable field set, or messages for
 * the fields that can't be read. A device application has no redirect
 * URIs; only a web application says whether it requires PKCE (the others
 * always do); a display name left empty takes the name.
 */
export function appBody(v: AppValues): { body: ApplicationFields } | { errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const labels = parseLabels(v.labels);
  if ("error" in labels) errors.labels = labels.error;
  const lifetime = (field: string, text: string, unit: number) => {
    const s = toSeconds(text, unit);
    if (s === undefined) errors[field] = m.admin.applications.lifetimeInvalid;
    return s;
  };
  const access = lifetime("access_token_lifetime", v.access_token_minutes, 60);
  const id = lifetime("id_token_lifetime", v.id_token_minutes, 60);
  const refresh = lifetime("refresh_token_lifetime", v.refresh_token_hours, 3600);
  if ("error" in labels || Object.keys(errors).length > 0) return { errors };

  const device = v.type === "device";
  const confidential = isConfidential(v.type);
  return {
    body: {
      name: v.name.trim(),
      display_name: v.display_name.trim() || undefined,
      description: v.description.trim(),
      labels: "labels" in labels ? labels.labels : {},
      type: v.type,
      redirect_uris: device ? [] : lines(v.redirect_uris),
      post_logout_redirect_uris: device ? [] : lines(v.post_logout_redirect_uris),
      grant_types: [device ? deviceGrant : "authorization_code", ...(v.refresh_tokens ? (["refresh_token"] as const) : [])],
      scopes: scopeOrder.filter((s) => v.scopes.includes(s)),
      token_endpoint_auth_method: confidential ? v.auth_method : "none",
      signing_algorithm: v.signing_algorithm,
      access_token_lifetime: access,
      id_token_lifetime: id,
      refresh_token_lifetime: refresh,
      consent: v.consent,
      require_pkce: confidential ? v.require_pkce : undefined,
      access_policy_id: v.access_policy_id || undefined,
      visible_groups: v.visible_groups,
      launch_url: v.launch_url.trim(),
      initiate_login_uri: v.initiate_login_uri.trim(),
      icon_id: v.icon_id || undefined,
      category: v.category.trim(),
      show_in_launcher: v.show_in_launcher,
      disabled: !v.enabled,
    },
  };
}

/**
 * The issuer, where its OpenID Connect discovery document is, and its token
 * endpoint: the console is served from the issuer's origin.
 */
export function issuerURLs(origin: string): { issuer: string; discovery: string; token: string } {
  return { issuer: origin, discovery: `${origin}/.well-known/openid-configuration`, token: `${origin}/oauth2/token` };
}
