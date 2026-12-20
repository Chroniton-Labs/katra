// The login API (internal/login). JSON in and out; errors are
// {"error": {"type", "message"}} with a message written for people.

import { m } from "../messages";

export class ApiError extends Error {
  readonly status: number;
  readonly type: string;
  constructor(status: number, type: string, message: string) {
    super(message);
    this.status = status;
    this.type = type;
  }
}

export async function api<T>(path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { credentials: "same-origin", headers: { Accept: "application/json" } };
  if (body !== undefined) {
    init.method = "POST";
    init.headers = { ...init.headers, "Content-Type": "application/json" };
    init.body = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(`/login/api/${path}`, init);
  } catch {
    throw new ApiError(0, "network", m.api.unreachable);
  }
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = undefined;
  }
  if (!res.ok) {
    const err = (data as { error?: { type?: string; message?: string } } | undefined)?.error;
    throw new ApiError(res.status, err?.type ?? "unknown", err?.message ?? m.api.unknownError);
  }
  return data as T;
}

export interface User {
  id: string;
  username: string;
  display_name: string;
}

export interface Session {
  user: User;
  assurance: "mfa" | "passkey" | "hardware";
  auth_time: string;
  roles: string[] | null;
}

export interface Invitation {
  purpose: "enroll" | "recover";
  username: string;
  display_name: string;
}

export interface TOTPSetup {
  secret: string;
  uri: string;
  qr: string;
  /** The fewest characters the password may have, as the installation's settings say. */
  password_min_length: number;
}

/** The current session, or null when signed out. */
export async function currentSession(): Promise<Session | null> {
  try {
    return await api<Session>("session");
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null;
    throw e;
  }
}

export function displayName(u: User): string {
  return u.display_name || u.username;
}

/**
 * Where to go after signing in: a path on Katra given as return_to, or the
 * console. Anything else (another origin, a scheme, "//host") is ignored,
 * so the parameter cannot send people elsewhere.
 */
export function safeReturnTo(value: unknown): string {
  const fallback = "/console/";
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) {
    return fallback;
  }
  try {
    const u = new URL(value, "https://katra.invalid");
    if (u.origin !== "https://katra.invalid") return fallback;
    // Check what is returned, not only what came in: parsing collapses dot
    // segments, so "/.//evil.example" becomes the scheme-relative
    // "//evil.example".
    const path = u.pathname + u.search + u.hash;
    if (path.startsWith("//") || path.includes("\\")) return fallback;
    return path;
  } catch {
    return fallback;
  }
}
