import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { judge, parseBaseline, strayEntries, unusedPlanWide, type Baseline, type ConditionEntry, type LogEntry } from "./baseline";
import { plans } from "./plans";

const plan = "oidcc-basic-certification-test-plan";

const baseline: Baseline = {
  skips: [{ plan, module: "oidcc-scope-address", reason: "no address scope" }],
  warnings: [{ plan, module: "oidcc-server", condition: "CheckForSubjectInIdToken", block: "Second", reason: "r" }],
  failures: [{ plan, module: "oidcc-server-client-secret-post", condition: "CheckTokenEndpointHttpStatus200", reason: "r" }],
};

const block = (id: string, msg: string): LogEntry => ({ src: "-START-BLOCK-", startBlock: true, blockId: id, msg });

describe("judge", () => {
  it("passes a clean module", () => {
    const log: LogEntry[] = [{ src: "A", result: "SUCCESS" }, { src: "B", result: "INFO" }];
    expect(judge(plan, "oidcc-userinfo-get", { status: "FINISHED", result: "PASSED" }, log, baseline)).toEqual([]);
  });

  it("accepts REVIEW, which needs a person to look at a screenshot", () => {
    expect(judge(plan, "oidcc-ensure-registered-redirect-uri", { status: "FINISHED", result: "REVIEW" }, [], baseline)).toEqual([]);
  });

  it("fails an unlisted failure and names its block and condition", () => {
    const log = [block("b1", "Call token endpoint"), { src: "CheckIdTokenNonce", result: "FAILURE", blockId: "b1", msg: "nonce mismatch" }];
    expect(judge(plan, "oidcc-server", { status: "INTERRUPTED", result: "FAILED" }, log, { ...baseline, warnings: [] })).toEqual([
      'unexpected FAILURE in "Call token endpoint": CheckIdTokenNonce: nonce mismatch',
    ]);
  });

  it("matches a listed warning only in its block", () => {
    const inBlock = [block("b2", "Second"), { src: "CheckForSubjectInIdToken", result: "WARNING", blockId: "b2" }];
    expect(judge(plan, "oidcc-server", { status: "FINISHED", result: "WARNING" }, inBlock, baseline)).toEqual([]);

    const elsewhere = [block("b1", "First"), { src: "CheckForSubjectInIdToken", result: "WARNING", blockId: "b1" }];
    expect(judge(plan, "oidcc-server", { status: "FINISHED", result: "WARNING" }, elsewhere, baseline)).toEqual([
      'unexpected WARNING in "First": CheckForSubjectInIdToken',
      "CheckForSubjectInIdToken no longer reported: remove it from expected-warnings.json (r)",
    ]);
  });

  it("matches a listed failure in any block when none is given", () => {
    const log = [block("x", "Anything"), { src: "CheckTokenEndpointHttpStatus200", result: "FAILURE", blockId: "x" }];
    const info = { status: "INTERRUPTED", result: "FAILED" };
    expect(judge(plan, "oidcc-server-client-secret-post", info, log, baseline)).toEqual([]);
  });

  it("fails a listed failure that no longer happens", () => {
    const info = { status: "FINISHED", result: "PASSED" };
    expect(judge(plan, "oidcc-server-client-secret-post", info, [], baseline)).toEqual([
      "CheckTokenEndpointHttpStatus200 no longer reported: remove it from expected-failures.json (r)",
    ]);
  });

  it("does not let an entry for one module excuse another", () => {
    const log = [{ src: "CheckTokenEndpointHttpStatus200", result: "FAILURE" }];
    expect(judge(plan, "oidcc-server", { status: "INTERRUPTED", result: "FAILED" }, log, { ...baseline, warnings: [] })).toEqual([
      "unexpected FAILURE: CheckTokenEndpointHttpStatus200",
    ]);
  });

  it("accepts a listed skip and refuses an unlisted one", () => {
    const skipped = { status: "FINISHED", result: "SKIPPED" };
    expect(judge(plan, "oidcc-scope-address", skipped, [], baseline)).toEqual([]);
    const log = [
      { src: "ValidateClientJWKs", msg: "Skipped evaluation due to missing required element: client jwks" },
      { src: "OIDCCScopePhone", msg: "test skipped: scopes not supported" },
    ];
    expect(judge(plan, "oidcc-scope-phone", skipped, log, baseline)).toEqual([
      "skipped, and expected-skips.json does not list it: test skipped: scopes not supported",
    ]);
  });

  it("fails a listed skip that now runs", () => {
    expect(judge(plan, "oidcc-scope-address", { status: "FINISHED", result: "PASSED" }, [], baseline)).toEqual([
      "listed in expected-skips.json but the result was PASSED: remove it (no address scope)",
    ]);
  });

  it("fails a module that did not finish or has no known result", () => {
    expect(judge(plan, "oidcc-userinfo-get", { status: "WAITING", result: null }, [], baseline)).toEqual([
      "did not finish: status WAITING",
      "unexpected result UNKNOWN",
    ]);
  });

  it("fails FAILED without a failing condition", () => {
    expect(judge(plan, "oidcc-userinfo-get", { status: "INTERRUPTED", result: "FAILED" }, [], baseline)).toEqual([
      "FAILED without a failing condition (stopped by the driver or interrupted)",
    ]);
  });
});

describe("plan-wide entries", () => {
  const jwks: ConditionEntry = { plan, module: "*", condition: "WarnOnUnusableJwksKeys", reason: "AKP" };
  const b: Baseline = { skips: [], warnings: [jwks], failures: [] };
  const warned: LogEntry[] = [{ src: "WarnOnUnusableJwksKeys", result: "WARNING" }];
  const info = { status: "FINISHED", result: "WARNING" };

  it("cover every module of their plan, and are stale only once no module reports them", () => {
    const seen = new Set<ConditionEntry>();
    expect(judge(plan, "oidcc-server", info, warned, b, seen)).toEqual([]);
    // A module without the warning is fine on its own.
    expect(judge(plan, "oidcc-userinfo-get", { status: "FINISHED", result: "PASSED" }, [], b, seen)).toEqual([]);
    expect(unusedPlanWide(plan, b, seen)).toEqual([]);
    expect(unusedPlanWide(plan, b, new Set())).toEqual([
      "WarnOnUnusableJwksKeys no longer reported by any module: remove it from expected-warnings.json (AKP)",
    ]);
  });

  it("do not cover another plan", () => {
    expect(judge("oidcc-config-certification-test-plan", "oidcc-discovery-endpoint-verification", info, warned, b)).toEqual([
      "unexpected WARNING: WarnOnUnusableJwksKeys",
    ]);
  });

  it("yield to an entry for the module, which is then not reported unused", () => {
    const own: ConditionEntry = { ...jwks, module: "oidcc-server", reason: "own" };
    const seen = new Set<ConditionEntry>();
    expect(judge(plan, "oidcc-server", info, warned, { ...b, warnings: [jwks, own] }, seen)).toEqual([]);
    expect(seen.has(jwks)).toBe(false);
  });

  it("are allowed for conditions but not skips", () => {
    const empty = { entries: [] };
    const conditions = parseBaseline(empty, { entries: [{ plan, module: "*", condition: "C", reason: "r" }] }, empty);
    expect(strayEntries(conditions, plans)).toEqual([]);
    const skips = parseBaseline({ entries: [{ plan, module: "*", reason: "r" }] }, empty, empty);
    expect(strayEntries(skips, plans)).toEqual([`expected-skips.json: ${plan} has no module *`]);
  });
});

describe("parseBaseline", () => {
  const ok = { entries: [{ plan, module: "m", reason: "r" }] };
  const empty = { entries: [] };

  it("requires a reason", () => {
    expect(() => parseBaseline({ entries: [{ plan, module: "m" }] }, empty, empty)).toThrow(/"reason"/);
    expect(() => parseBaseline(ok, { entries: [{ plan, module: "m", condition: "C", reason: " " }] }, empty)).toThrow(/"reason"/);
  });

  it("refuses unknown keys, so a misspelt field is not silently ignored", () => {
    expect(() => parseBaseline(empty, empty, { entries: [{ plan, module: "m", condition: "C", reason: "r", blok: "x" }] })).toThrow(
      /unknown key "blok"/,
    );
  });

  it("reads the committed files, and they name only modules the harness runs", () => {
    const read = (name: string) => JSON.parse(readFileSync(new URL(name, import.meta.url), "utf8"));
    const b = parseBaseline(read("./expected-skips.json"), read("./expected-warnings.json"), read("./expected-failures.json"));
    expect(strayEntries(b, plans)).toEqual([]);
  });

  it("flags an entry for a module the plan does not have", () => {
    const b = parseBaseline({ entries: [{ plan, module: "oidcc-nope", reason: "r" }] }, empty, empty);
    expect(strayEntries(b, plans)).toEqual([`expected-skips.json: ${plan} has no module oidcc-nope`]);
  });
});
