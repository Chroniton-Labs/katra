import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { type AuditEvent, actorSubject, auditQuery, detailEntries, detailText, emptyFilter, resultTone, targetLabel } from "./audit";

function query(f: Partial<typeof emptyFilter>) {
  const q = auditQuery({ ...emptyFilter, ...f });
  if ("errors" in q) throw new Error(JSON.stringify(q.errors));
  return q.query;
}

const event = (over: Partial<AuditEvent>): AuditEvent => ({
  id: "0193f0a0-0000-7000-8000-000000000001",
  time: "2026-12-19T10:00:00Z",
  action: "settings.update",
  result: "success",
  actor: { type: "user", id: "0193f0a0-0000-7000-8000-0000000000aa" },
  target: { type: "settings", id: "settings" },
  source_address: "192.0.2.1",
  details: {},
  ...over,
});

describe("the audit filter as the API's query", () => {
  it("sends nothing for an empty filter", () => {
    expect(query({})).toEqual({});
  });

  it("sends only what was set, trimmed", () => {
    expect(query({ action: " settings.update ", result: "denied", target_type: "user", target_id: " abc " })).toEqual({
      action: "settings.update",
      result: "denied",
      target_type: "user",
      target_id: "abc",
    });
  });

  it("names an actor only for people and service accounts", () => {
    expect(query({ actor_type: "user", actor_id: "u1" })).toEqual({ actor_type: "user", actor_id: "u1" });
    expect(query({ actor_type: "service_account", actor_id: "" })).toEqual({ actor_type: "service_account" });
    // An ID left from choosing a person before switching to Katra itself is not sent.
    expect(query({ actor_type: "system", actor_id: "u1" })).toEqual({ actor_type: "system" });
    expect(query({ actor_id: "u1" })).toEqual({});
  });

  it("sends local times as instants", () => {
    const q = query({ since: "2026-12-01T09:30", until: "2026-12-02T00:00" });
    expect(q.since).toBe(new Date(2026, 11, 1, 9, 30).toISOString());
    expect(q.until).toBe(new Date(2026, 11, 2).toISOString());
  });

  it("refuses an unreadable time, or an until not after since, on its field", () => {
    expect(auditQuery({ ...emptyFilter, since: "yesterday" })).toEqual({ errors: { since: m.admin.audit.badTime } });
    expect(auditQuery({ ...emptyFilter, since: "2026-12-02T00:00", until: "2026-12-02T00:00" })).toEqual({
      errors: { until: m.admin.audit.untilBeforeSince },
    });
    expect(auditQuery({ ...emptyFilter, since: "2026-12-03T00:00", until: "2026-12-02T00:00" })).toEqual({
      errors: { until: m.admin.audit.untilBeforeSince },
    });
  });
});

describe("an event as a person reads it", () => {
  it("shows a recorded change as old → new", () => {
    expect(detailText({ from: 12, to: 16 })).toBe(m.admin.audit.change("12", "16"));
    expect(detailText({ from: null, to: "x" })).toBe(m.admin.audit.change(m.admin.audit.empty, "x"));
  });

  it("shows lists, nothing, and other values plainly", () => {
    expect(detailText(["admin", "auditor"])).toBe("admin, auditor");
    expect(detailText([])).toBe(m.admin.audit.empty);
    expect(detailText(null)).toBe(m.admin.audit.empty);
    expect(detailText(true)).toBe("true");
    expect(detailText(3)).toBe("3");
    expect(detailText({ from: 1, to: 2, by: "x" })).toBe('{"from":1,"to":2,"by":"x"}');
  });

  it("lists details sorted by name", () => {
    expect(detailEntries({ password_min_length: { from: 12, to: 16 }, default_access_token_lifetime: { from: 600, to: 300 } })).toEqual([
      ["default_access_token_lifetime", m.admin.audit.change("600", "300")],
      ["password_min_length", m.admin.audit.change("12", "16")],
    ]);
    expect(detailEntries({})).toEqual([]);
  });

  it("names the target by its recorded name, else its ID", () => {
    expect(targetLabel(event({ target: { type: "application", id: "a1" }, details: { name: "wiki" } }))).toBe("wiki");
    expect(targetLabel(event({ target: { type: "grant", id: "g1" } }))).toBe("g1");
  });

  it("links people and service accounts who acted, not Katra or the anonymous", () => {
    expect(actorSubject({ type: "user", id: "u1" })).toEqual({ type: "user", id: "u1" });
    expect(actorSubject({ type: "service_account", id: "s1" })).toEqual({ type: "service_account", id: "s1" });
    expect(actorSubject({ type: "system" })).toBeUndefined();
    expect(actorSubject({ type: "anonymous" })).toBeUndefined();
  });

  it("tones outcomes", () => {
    expect(resultTone("success")).toBe("good");
    expect(resultTone("failure")).toBe("warn");
    expect(resultTone("denied")).toBe("bad");
  });
});
