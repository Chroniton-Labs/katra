import { describe, expect, it, vi } from "vitest";
import {
  authMiddleware,
  authorizeURL,
  checkCallback,
  clientID,
  type Env,
  logoutURL,
  pkceChallenge,
  randomToken,
  refreshDelay,
  returnPath,
  savePending,
  Session,
  SignInError,
  stepUpFrom,
  takePending,
} from "./auth";

const origin = "https://id.example";

function memoryStorage() {
  const items = new Map<string, string>();
  return {
    items,
    getItem: (k: string) => items.get(k) ?? null,
    setItem: (k: string, v: string) => void items.set(k, v),
    removeItem: (k: string) => void items.delete(k),
  };
}

describe("PKCE", () => {
  it("computes the S256 challenge (RFC 7636 appendix B)", async () => {
    expect(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("makes verifiers of 43 unreserved characters, fresh each time", () => {
    const a = randomToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken()).not.toBe(a);
  });
});

describe("authorizeURL", () => {
  it("asks for katra-api alone, with PKCE, back to the callback", () => {
    const u = new URL(authorizeURL(origin, "st", "ch"));
    expect(u.origin + u.pathname).toBe(`${origin}/oauth2/authorize`);
    expect(Object.fromEntries(u.searchParams)).toEqual({
      response_type: "code",
      client_id: clientID,
      redirect_uri: `${origin}/console/callback`,
      scope: "katra-api",
      state: "st",
      code_challenge: "ch",
      code_challenge_method: "S256",
    });
  });

  it("carries a step-up's parameters exactly", () => {
    const q = new URL(authorizeURL(origin, "st", "ch", { acrValues: "urn:katra:acr:passkey", maxAge: 900 })).searchParams;
    expect(q.get("acr_values")).toBe("urn:katra:acr:passkey");
    expect(q.get("max_age")).toBe("900");
  });

  it("asks only for freshness when a step-up names no level", () => {
    const q = new URL(authorizeURL(origin, "st", "ch", { maxAge: 900 })).searchParams;
    expect(q.has("acr_values")).toBe(false);
    expect(q.get("max_age")).toBe("900");
  });

  it("signs out back to the console", () => {
    const q = new URL(logoutURL(origin)).searchParams;
    expect(q.get("client_id")).toBe(clientID);
    expect(q.get("post_logout_redirect_uri")).toBe(`${origin}/console/`);
  });
});

describe("returnPath", () => {
  it.each([
    ["/console/apps?q=x#top", "/console/apps?q=x#top"],
    ["/console/", "/console/"],
    ["/console/callback?code=x", "/console/"],
    ["/console/../login/", "/console/"],
    ["/login/", "/console/"],
    ["//evil.example/console/", "/console/"],
    ["https://evil.example/console/", "/console/"],
    ["/console/\\evil", "/console/"],
    [42, "/console/"],
  ])("%s → %s", (value, want) => {
    expect(returnPath(value)).toBe(want);
  });
});

describe("state", () => {
  const pending = { state: "st-1", verifier: "v", returnTo: "/console/apps" };
  const params = (q: Record<string, string>) => new URLSearchParams(q);

  it("is kept for one return only", () => {
    const s = memoryStorage();
    savePending(s, pending);
    expect(takePending(s)).toEqual(pending);
    expect(takePending(s)).toBeNull();
    expect(s.items.size).toBe(0);
  });

  it("is dropped when unreadable, and its return path checked", () => {
    const s = memoryStorage();
    s.setItem("katra-console:sign-in", "{not json");
    expect(takePending(s)).toBeNull();
    expect(s.items.size).toBe(0);
    savePending(s, { ...pending, returnTo: "https://evil.example/" });
    expect(takePending(s)?.returnTo).toBe("/console/");
  });

  it("must match the response's state and issuer", () => {
    expect(checkCallback(params({ code: "c", state: "st-1", iss: origin }), pending, origin)).toBe("c");
    const fails = (q: Record<string, string>, p: typeof pending | null = pending) => {
      try {
        checkCallback(params(q), p, origin);
      } catch (e) {
        return e instanceof SignInError ? e.reason : e;
      }
      return "accepted";
    };
    expect(fails({ code: "c", state: "st-2", iss: origin })).toBe("state");
    expect(fails({ code: "c", iss: origin })).toBe("state");
    expect(fails({ code: "c", state: "st-1", iss: origin }, null)).toBe("state");
    expect(fails({ code: "c", state: "st-1", iss: "https://other.example" })).toBe("issuer");
    expect(fails({ code: "c", state: "st-1" })).toBe("issuer");
    expect(fails({ error: "access_denied", state: "st-1", iss: origin })).toBe("refused");
  });
});

describe("refreshDelay", () => {
  it("refreshes a minute early, but not in the first half of a token's life", () => {
    expect(refreshDelay(600)).toBe(540_000);
    expect(refreshDelay(90)).toBe(45_000);
    expect(refreshDelay(0)).toBe(0);
  });
});

describe("stepUpFrom", () => {
  const problem = { type: "urn:katra:problem:step-up-required", title: "Step-up required", status: 403 };

  it("takes acr_values and max_age exactly", () => {
    expect(stepUpFrom({ ...problem, acr_values: "urn:katra:acr:passkey", max_age: 900 })).toEqual({
      acrValues: "urn:katra:acr:passkey",
      maxAge: 900,
    });
  });

  it("takes max_age alone when no level is named", () => {
    expect(stepUpFrom({ ...problem, max_age: 900 })).toEqual({ maxAge: 900 });
  });

  it.each([
    [{ ...problem, type: "urn:katra:problem:forbidden", acr_values: "urn:katra:acr:passkey", max_age: 900 }],
    [{ ...problem, acr_values: "", max_age: 900 }],
    [{ ...problem, acr_values: 42, max_age: 900 }],
    [{ ...problem, acr_values: "urn:katra:acr:passkey" }],
    [{ ...problem, acr_values: "urn:katra:acr:passkey", max_age: "900" }],
    [{ ...problem, acr_values: "urn:katra:acr:passkey", max_age: 1.5 }],
    [null],
    ["step-up-required"],
  ])("ignores %j", (p) => {
    expect(stepUpFrom(p)).toBeNull();
  });
});

/** A browser for the session: a clock, timers that run when told, and a token endpoint. */
function browser(tokenReplies: Array<{ status: number; body: unknown }>) {
  const timers: Array<{ at: number; fn: () => void; cancelled: boolean }> = [];
  const forms: URLSearchParams[] = [];
  const b = {
    now: 1_000_000,
    page: "/console/apps",
    assigned: [] as string[],
    storage: memoryStorage(),
    forms,
    timers,
    env: undefined as unknown as Env,
  };
  b.env = {
    origin,
    here: () => b.page,
    assign: (url) => void b.assigned.push(url),
    storage: b.storage,
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe("/oauth2/token");
      forms.push(new URLSearchParams(init?.body as URLSearchParams));
      const reply = tokenReplies.shift() ?? { status: 400, body: { error: "invalid_grant" } };
      return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch,
    now: () => b.now,
    timer: (fn, ms) => {
      const t = { at: b.now + ms, fn, cancelled: false };
      timers.push(t);
      return () => void (t.cancelled = true);
    },
  };
  return b;
}

/** Waits for the browser to have been sent to n pages. */
const redirected = (b: ReturnType<typeof browser>, n: number) => vi.waitFor(() => expect(b.assigned).toHaveLength(n));

/** Signs in through the session: the redirect out, then the callback. */
async function signedIn(b: ReturnType<typeof browser>, session: Session) {
  void session.signIn();
  await redirected(b, 1);
  const sent = new URL(b.assigned.at(-1)!).searchParams;
  return session.complete(new URLSearchParams({ code: "code-1", state: sent.get("state")!, iss: origin }));
}

describe("Session", () => {
  const tokens = (n: number) => ({ status: 200, body: { access_token: `at-${n}`, refresh_token: `rt-${n}`, expires_in: 600, token_type: "Bearer" } });

  it("signs in with PKCE and comes back to the page it left", async () => {
    const b = browser([tokens(1)]);
    const session = new Session(b.env);
    expect(await signedIn(b, session)).toBe("/console/apps");

    const sent = new URL(b.assigned[0]!).searchParams;
    const redeem = b.forms[0]!;
    expect(Object.fromEntries(redeem)).toEqual({
      grant_type: "authorization_code",
      code: "code-1",
      redirect_uri: `${origin}/console/callback`,
      code_verifier: redeem.get("code_verifier"),
      client_id: clientID,
    });
    expect(await pkceChallenge(redeem.get("code_verifier")!)).toBe(sent.get("code_challenge"));
    expect(b.storage.items.size).toBe(0);
    expect(await session.accessToken()).toBe("at-1");
  });

  it("refreshes before expiry, rotating the refresh token", async () => {
    const b = browser([tokens(1), tokens(2), tokens(3)]);
    const session = new Session(b.env);
    await signedIn(b, session);
    expect(b.timers).toHaveLength(1);
    expect(b.timers[0]!.at - b.now).toBe(540_000);

    b.now += 540_000;
    b.timers[0]!.fn();
    await vi.waitFor(() => expect(b.timers).toHaveLength(2));
    expect(Object.fromEntries(b.forms[1]!)).toEqual({ grant_type: "refresh_token", refresh_token: "rt-1", client_id: clientID });
    expect(await session.accessToken()).toBe("at-2");
    expect(b.timers[0]!.cancelled).toBe(true);

    // A token about to expire is refreshed before it is used, once however
    // many ask; the rotated refresh token is the one sent.
    b.now += 590_000;
    const [x, y] = await Promise.all([session.accessToken(), session.accessToken()]);
    expect([x, y]).toEqual(["at-3", "at-3"]);
    expect(b.forms).toHaveLength(3);
    expect(b.forms[2]!.get("refresh_token")).toBe("rt-2");
  });

  it("signs in again when a refresh fails", async () => {
    const b = browser([tokens(1)]);
    const session = new Session(b.env);
    await signedIn(b, session);
    b.page = "/console/admin?tab=people";

    void session.refresh();
    await redirected(b, 2);
    expect(new URL(b.assigned[1]!).pathname).toBe("/oauth2/authorize");
    expect(takePending(b.storage)?.returnTo).toBe("/console/admin?tab=people");
  });

  it("asks before a failed timed refresh leaves a page that holds something", async () => {
    const b = browser([tokens(1)]);
    const session = new Session(b.env);
    await signedIn(b, session);
    let asked = 0;
    const stop = session.guardLeaving(() => (asked++, false));

    b.now += 540_000;
    b.timers[0]!.fn();
    await vi.waitFor(() => expect(asked).toBe(1));
    expect(b.assigned).toHaveLength(1);
    // Once the token is expired, a request refreshes again and asks again.
    b.now += 60_000;
    await expect(session.accessToken()).rejects.toThrow(SignInError);
    expect(asked).toBe(2);
    expect(b.assigned).toHaveLength(1);

    stop();
    void session.accessToken();
    await redirected(b, 2);
    expect(new URL(b.assigned[1]!).pathname).toBe("/oauth2/authorize");
  });

  it("does not complete a sign-in it did not start", async () => {
    const b = browser([tokens(1)]);
    const session = new Session(b.env);
    await expect(session.complete(new URLSearchParams({ code: "c", state: "forged", iss: origin }))).rejects.toThrow(SignInError);
    expect(b.forms).toHaveLength(0);
  });

  it("signs out of Katra and forgets its tokens", async () => {
    const b = browser([tokens(1)]);
    const session = new Session(b.env);
    await signedIn(b, session);
    session.signOut();
    expect(b.assigned.at(-1)).toBe(logoutURL(origin));
    expect(b.timers[0]!.cancelled).toBe(true);
  });

  it("asks the latest guard in place before leaving, once", () => {
    const session = new Session(browser([]).env);
    expect(session.mayLeave()).toBe(true);
    let asked = 0;
    const first = session.guardLeaving(() => (asked++, false));
    const second = session.guardLeaving(() => (asked++, true));
    expect(session.mayLeave()).toBe(true);
    expect(asked).toBe(1);
    second();
    expect(session.mayLeave()).toBe(false);
    first();
    expect(session.mayLeave()).toBe(true);
    expect(asked).toBe(2);
  });
});

describe("authMiddleware", () => {
  function fake(stay = false) {
    const calls: unknown[] = [];
    return {
      calls,
      accessToken: async () => "at-1",
      mayLeave: () => !stay,
      signIn: (stepUp?: unknown) => {
        calls.push(stepUp ?? "sign-in");
        return new Promise<never>(() => {});
      },
    };
  }
  const options = {} as never;
  const respond = (mw: ReturnType<typeof authMiddleware>, response: Response) =>
    mw.onResponse!({ response, request: new Request("https://id.example/api/v1/users"), schemaPath: "", params: {}, options, id: "1" });

  it("sends the access token", async () => {
    const mw = authMiddleware(fake());
    const req = (await mw.onRequest!({ request: new Request("https://id.example/api/v1/me"), schemaPath: "", params: {}, options, id: "1" })) as Request;
    expect(req.headers.get("Authorization")).toBe("Bearer at-1");
  });

  it("signs in again on 401, and steps up as a step-up-required problem asks", async () => {
    const s = fake();
    const mw = authMiddleware(s);
    void respond(mw, new Response("{}", { status: 401, headers: { "Content-Type": "application/problem+json" } }));
    const problem = { type: "urn:katra:problem:step-up-required", title: "Step-up required", status: 403, acr_values: "urn:katra:acr:passkey", max_age: 900 };
    void respond(mw, new Response(JSON.stringify(problem), { status: 403, headers: { "Content-Type": "application/problem+json" } }));
    await vi.waitFor(() => expect(s.calls).toEqual(["sign-in", { acrValues: "urn:katra:acr:passkey", maxAge: 900 }]));
  });

  it("keeps the page, and gives the caller the refusal, when the person stays with unsaved input", async () => {
    const s = fake(true);
    const mw = authMiddleware(s);
    const problem = { type: "urn:katra:problem:step-up-required", title: "Step-up required", status: 403, acr_values: "urn:katra:acr:passkey", max_age: 900 };
    const stepUp = new Response(JSON.stringify(problem), { status: 403, headers: { "Content-Type": "application/problem+json" } });
    expect(await respond(mw, stepUp)).toBe(stepUp);
    const expired = new Response("{}", { status: 401, headers: { "Content-Type": "application/problem+json" } });
    expect(await respond(mw, expired)).toBe(expired);
    expect(s.calls).toEqual([]);
  });

  it("passes other refusals to the caller", async () => {
    const s = fake();
    const forbidden = new Response(JSON.stringify({ type: "urn:katra:problem:forbidden", title: "Forbidden", status: 403 }), {
      status: 403,
      headers: { "Content-Type": "application/problem+json" },
    });
    expect(await respond(authMiddleware(s), forbidden)).toBe(forbidden);
    expect(s.calls).toEqual([]);
  });
});
