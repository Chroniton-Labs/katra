import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { canChangeGroup, canChangePerson, canManageRole, canVerifyEmail, formatLabels, formErrors, grantableRoles, ifMatch, isStale, mergePatch, parseLabels, type Problem, problemMessage, type Role, writes, rebase } from "./resource";

const problem = (slug: string, status: number, extra: Partial<Problem> = {}): Problem => ({
  type: `urn:katra:problem:${slug}`,
  title: slug,
  status,
  ...extra,
});

describe("formErrors", () => {
  const fieldOf = (f: string) => ({ name: "username", username: "username", email: "email", locale: "locale" })[f];

  it("puts a 422's reasons on the fields they name, and the rest on the form", () => {
    const p = problem("invalid", 422, {
      errors: [
        { field: "username", reason: "letters and digits" },
        { field: "locale", reason: "a BCP 47 language tag" },
        { field: "status", reason: "this is the last active owner" },
      ],
    });
    expect(formErrors(p, fieldOf)).toEqual({
      fields: { username: "letters and digits", locale: "a BCP 47 language tag" },
      form: m.admin.problems.invalidField("status", "this is the last active owner"),
    });
  });

  it("puts a taken name or email address on its field", () => {
    expect(formErrors(problem("name-taken", 409), fieldOf)).toEqual({ fields: { username: m.admin.problems.nameTaken }, form: "" });
    expect(formErrors(problem("email-taken", 409), fieldOf)).toEqual({ fields: { email: m.admin.problems.emailTaken }, form: "" });
    // A form without the field says it as a whole.
    expect(formErrors(problem("name-taken", 409), () => undefined)).toEqual({ fields: {}, form: m.admin.problems.nameTaken });
  });

  it("explains other refusals on the form", () => {
    expect(formErrors(problem("forbidden", 403), fieldOf)).toEqual({ fields: {}, form: m.admin.problems.forbidden });
    expect(formErrors(problem("in-use", 409), fieldOf).form).toBe(m.admin.problems.inUse);
    expect(formErrors(problem("precondition-required", 428), fieldOf).form).toBe(m.admin.problems.preconditionRequired);
    expect(formErrors(problem("reserved", 409), fieldOf).form).toBe(m.admin.problems.reserved);
  });
});

describe("problemMessage", () => {
  it("names a refusal from its type, not its title", () => {
    expect(problemMessage(problem("step-up-required", 403))).toBe(m.admin.problems.stepUp);
    expect(problemMessage(problem("not-found", 404))).toBe(m.admin.problems.notFound);
    expect(problemMessage(problem("unauthorized", 401))).toBe(m.admin.problems.signedOut);
    // A status alone says nothing about the reason: the problem type does.
    expect(problemMessage({ type: "about:blank", title: "Unauthorized", status: 401 })).toBe(m.admin.problems.failed);
    expect(problemMessage(undefined)).toBe(m.admin.problems.failed);
  });

  it("knows a stale write by its problem type alone", () => {
    expect(isStale(problem("version-mismatch", 412))).toBe(true);
    // The type decides, not the status.
    expect(isStale({ type: "about:blank", title: "", status: 412 })).toBe(false);
    expect(isStale(problem("name-taken", 409))).toBe(false);
    expect(isStale(undefined)).toBe(false);
  });
});

describe("ifMatch", () => {
  it("sends the etag as read", () => {
    expect(ifMatch('"7"')).toEqual({ "If-Match": '"7"' });
  });

  it("never sends a write without a strong etag, or for whatever is current", () => {
    for (const bad of [undefined, "", "*", "7", 'W/"7"']) expect(() => ifMatch(bad)).toThrow();
  });
});

describe("mergePatch", () => {
  const before = { username: "ada", display_name: "Ada", email: "ada@example.com", labels: { team: "a", site: "x" } };

  it("is empty when nothing changed", () => {
    expect(mergePatch(before, { ...before, labels: { site: "x", team: "a" } })).toEqual({});
  });

  it("sends changed members, removed ones as null, and objects member by member (RFC 7386)", () => {
    expect(
      mergePatch(before, {
        username: "ada",
        display_name: "Ada Lovelace",
        email: undefined,
        labels: { team: "b", floor: "2" },
      }),
    ).toEqual({ display_name: "Ada Lovelace", email: null, labels: { site: null, team: "b", floor: "2" } });
  });

  it("replaces arrays whole and adds new members", () => {
    expect(mergePatch({ groups: ["a", "b"] }, { groups: ["a"], locale: "en" })).toEqual({ groups: ["a"], locale: "en" });
  });
});

describe("labels", () => {
  it("are edited one key=value a line, sorted", () => {
    expect(formatLabels({ team: "a", env: "prod=1" })).toBe("env=prod=1\nteam=a");
    expect(formatLabels(undefined)).toBe("");
  });

  it("parse back, ignoring blank lines and spaces around keys and values", () => {
    expect(parseLabels("env = prod=1\n\n team=a ")).toEqual({ labels: { env: "prod=1", team: "a" } });
    expect(parseLabels("")).toEqual({ labels: {} });
  });

  it("refuse a line without a key, or a key twice", () => {
    expect(parseLabels("team=a\nno-equals")).toEqual({ error: m.admin.labels.badLine(2) });
    expect(parseLabels("=x")).toEqual({ error: m.admin.labels.badLine(1) });
    expect(parseLabels("a=1\na=2")).toEqual({ error: m.admin.labels.duplicate("a") });
  });
});

describe("writes", () => {
  // The API's authorization table (api/openapi.yaml), role by role.
  const table: Record<Role, ReturnType<typeof writes>> = {
    owner: {
      people: true,
      administrators: true,
      owners: true,
      verifyEmail: true,
      roleBindings: true,
      ownerBindings: true,
      serviceAccounts: true,
      applications: true,
      auditLog: true,
      settings: true,
    },
    admin: {
      people: true,
      administrators: true,
      owners: false,
      verifyEmail: true,
      roleBindings: true,
      ownerBindings: false,
      serviceAccounts: true,
      applications: true,
      auditLog: true,
      settings: true,
    },
    "user-manager": {
      people: true,
      administrators: false,
      owners: false,
      verifyEmail: false,
      roleBindings: false,
      ownerBindings: false,
      serviceAccounts: false,
      applications: false,
      auditLog: false,
      settings: false,
    },
    "app-manager": {
      people: false,
      administrators: false,
      owners: false,
      verifyEmail: false,
      roleBindings: false,
      ownerBindings: false,
      serviceAccounts: false,
      applications: true,
      auditLog: false,
      settings: false,
    },
    auditor: {
      people: false,
      administrators: false,
      owners: false,
      verifyEmail: false,
      roleBindings: false,
      ownerBindings: false,
      serviceAccounts: false,
      applications: false,
      auditLog: true,
      settings: false,
    },
  };

  it.each(Object.entries(table))("%s writes what the API's table says", (role, want) => {
    expect(writes([role as Role])).toEqual(want);
  });

  it("adds roles up", () => {
    expect(writes(["user-manager", "app-manager"])).toMatchObject({ people: true, applications: true, administrators: false });
    expect(Object.values(writes([])).some(Boolean)).toBe(false);
  });

  it("asks more to change a person who holds a role, and owner for an owner", () => {
    const manager = writes(["user-manager"]);
    const admin = writes(["admin"]);
    const owner = writes(["owner"]);
    expect(canChangePerson(manager, [])).toBe(true);
    expect(canChangePerson(manager, ["auditor"])).toBe(false);
    expect(canChangePerson(admin, ["user-manager"])).toBe(true);
    expect(canChangePerson(admin, ["owner"])).toBe(false);
    expect(canChangePerson(owner, ["owner"])).toBe(true);
  });

  it("asks admin to mark an address verified, owner for an owner's", () => {
    expect(canVerifyEmail(writes(["user-manager"]), [])).toBe(false);
    expect(canVerifyEmail(writes(["admin"]), [])).toBe(true);
    expect(canVerifyEmail(writes(["admin"]), ["owner"])).toBe(false);
    expect(canVerifyEmail(writes(["owner"]), ["owner"])).toBe(true);
  });

  it("asks admin to change a group that holds a role", () => {
    expect(canChangeGroup(writes(["user-manager"]), false)).toBe(true);
    expect(canChangeGroup(writes(["user-manager"]), true)).toBe(false);
    expect(canChangeGroup(writes(["admin"]), true)).toBe(true);
  });

  it("lets only an owner grant owner, and only to a person", () => {
    expect(canManageRole(writes(["admin"]), "auditor")).toBe(true);
    expect(canManageRole(writes(["admin"]), "owner")).toBe(false);
    expect(canManageRole(writes(["owner"]), "owner")).toBe(true);
    expect(canManageRole(writes(["user-manager"]), "auditor")).toBe(false);
    expect(grantableRoles("user")).toContain("owner");
    expect(grantableRoles("group")).not.toContain("owner");
    expect(grantableRoles("service_account")).toEqual(["admin", "user-manager", "app-manager", "auditor"]);
  });
});

describe("rebase", () => {
  const was = { a: "1", b: "2", list: [1] };

  it("lets what isn't being edited follow the record", () => {
    expect(rebase({ ...was, a: "typed" }, was, { ...was, b: "9", list: [1, 2] })).toEqual({ values: { a: "typed", b: "9", list: [1, 2] }, conflict: false });
  });

  it("finds a field both typed over and changed in the record, unless to the same", () => {
    expect(rebase({ ...was, a: "typed" }, was, { ...was, a: "other" }).conflict).toBe(true);
    expect(rebase({ ...was, a: "typed" }, was, { ...was, a: "typed" }).conflict).toBe(false);
  });
});
