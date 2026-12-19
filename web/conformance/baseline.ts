// Baselines and the verdict on a module's result. Pure: Vitest tests it.
//
// A module passes the gate when everything the suite reported is either
// clean or listed in a baseline file with a reason:
//   - expected-skips.json: modules the suite skips (result SKIPPED);
//   - expected-warnings.json: WARNING conditions;
//   - expected-failures.json: FAILURE conditions Katra fails on purpose.
// Anything unlisted fails the module, and so does a listed entry that no
// longer happens, so the baselines can only shrink by being edited. A
// condition entry with module "*" covers every module of its plan, for a
// condition that comes from Katra as a whole rather than from one flow; it
// fails once no module of the plan reports it (unusedPlanWide).
//
// This mirrors scripts/run-test-plan.py in the suite (analyze_result_logs),
// except that it is stricter: an expected skip is met only by SKIPPED (the
// script also accepts FAILED), and every entry must give its reason.

import type { PlanDef } from "./plans";

export interface SkipEntry {
  plan: string;
  module: string;
  reason: string;
}

export interface ConditionEntry {
  plan: string;
  /** A module of the plan, or "*" for all of them. */
  module: string;
  /** The condition class, the log entry's `src`, e.g. CheckTokenEndpointHttpStatus200. */
  condition: string;
  /** The block the condition ran in (the suite's "current-block"); any block when absent. */
  block?: string;
  reason: string;
}

export interface Baseline {
  skips: SkipEntry[];
  warnings: ConditionEntry[];
  failures: ConditionEntry[];
}

/** A module's state, from GET /api/info/{id}. */
export interface ModuleInfo {
  status: string;
  result?: string | null;
}

/** An entry of GET /api/log/{id}. */
export interface LogEntry {
  src?: string;
  msg?: string;
  result?: string;
  blockId?: string;
  startBlock?: boolean;
  upload?: string;
}

const results = new Set(["PASSED", "WARNING", "REVIEW", "SKIPPED", "FAILED"]);

function record(v: unknown, where: string): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error(`${where}: not an object`);
  return v as Record<string, unknown>;
}

function text(o: Record<string, unknown>, key: string, where: string): string {
  const v = o[key];
  if (typeof v !== "string" || v.trim() === "") throw new Error(`${where}: "${key}" must be a non-empty string`);
  return v;
}

function entries(file: unknown, name: string, keys: readonly string[]): Record<string, unknown>[] {
  const list = record(file, name).entries;
  if (!Array.isArray(list)) throw new Error(`${name}: "entries" must be an array`);
  return list.map((e, i) => {
    const o = record(e, `${name} entry ${i}`);
    for (const k of Object.keys(o)) {
      if (!keys.includes(k)) throw new Error(`${name} entry ${i}: unknown key "${k}"`);
    }
    return o;
  });
}

/** Parses the three baseline files ({"note", "entries": [...]}), insisting on a reason for each entry. */
export function parseBaseline(skips: unknown, warnings: unknown, failures: unknown): Baseline {
  const skipKeys = ["plan", "module", "reason"];
  const conditionKeys = ["plan", "module", "condition", "block", "reason"];
  const conditions = (file: unknown, name: string): ConditionEntry[] =>
    entries(file, name, conditionKeys).map((o, i) => {
      const where = `${name} entry ${i}`;
      const e: ConditionEntry = {
        plan: text(o, "plan", where),
        module: text(o, "module", where),
        condition: text(o, "condition", where),
        reason: text(o, "reason", where),
      };
      if (o.block !== undefined) {
        if (typeof o.block !== "string") throw new Error(`${where}: "block" must be a string`);
        e.block = o.block;
      }
      return e;
    });
  return {
    skips: entries(skips, "expected-skips.json", skipKeys).map((o, i) => {
      const where = `expected-skips.json entry ${i}`;
      return { plan: text(o, "plan", where), module: text(o, "module", where), reason: text(o, "reason", where) };
    }),
    warnings: conditions(warnings, "expected-warnings.json"),
    failures: conditions(failures, "expected-failures.json"),
  };
}

/** Entries that name a plan or module this harness does not run. */
export function strayEntries(b: Baseline, plans: readonly PlanDef[]): string[] {
  const out: string[] = [];
  const check = (file: string, e: { plan: string; module: string }, planWide: boolean) => {
    const p = plans.find((p) => p.name === e.plan);
    if (!p) out.push(`${file}: unknown plan ${e.plan}`);
    else if (!(planWide && e.module === "*") && !p.modules.includes(e.module)) {
      out.push(`${file}: ${e.plan} has no module ${e.module}`);
    }
  };
  b.skips.forEach((e) => check("expected-skips.json", e, false));
  b.warnings.forEach((e) => check("expected-warnings.json", e, true));
  b.failures.forEach((e) => check("expected-failures.json", e, true));
  return out;
}

/**
 * Everything wrong with a finished module, judged against the baseline; an
 * empty list means it passes the gate. Plan-wide entries that matched are
 * added to planWide, for unusedPlanWide after the plan's last module.
 */
export function judge(
  plan: string,
  module: string,
  info: ModuleInfo,
  log: readonly LogEntry[],
  b: Baseline,
  planWide: Set<ConditionEntry> = new Set(),
): string[] {
  const problems: string[] = [];
  const mine = <T extends { plan: string; module: string }>(e: T) => e.plan === plan && e.module === module;
  const result = info.result ?? "UNKNOWN";

  if (info.status !== "FINISHED" && info.status !== "INTERRUPTED") {
    problems.push(`did not finish: status ${info.status}`);
  }
  if (!results.has(result)) problems.push(`unexpected result ${result}`);

  const blocks = new Map<string, string>();
  const used = new Set<ConditionEntry>();
  let failed = 0;
  for (const e of log) {
    if (e.startBlock && e.src === "-START-BLOCK-" && e.blockId) {
      blocks.set(e.blockId, e.msg ?? "");
      continue;
    }
    if (e.result !== "FAILURE" && e.result !== "WARNING") continue;
    if (e.result === "FAILURE") failed++;
    const block = e.blockId ? (blocks.get(e.blockId) ?? "") : "";
    const list = e.result === "FAILURE" ? b.failures : b.warnings;
    const fits = (x: ConditionEntry) =>
      x.plan === plan && x.condition === e.src && (x.block === undefined || x.block === "*" || x.block === block);
    // An entry for this module wins over a plan-wide one, so it is not reported unused.
    const hit = list.find((x) => x.module === module && fits(x)) ?? list.find((x) => x.module === "*" && fits(x));
    if (hit) {
      (hit.module === "*" ? planWide : used).add(hit);
      continue;
    }
    const where = block ? ` in "${block}"` : "";
    problems.push(`unexpected ${e.result}${where}: ${e.src ?? "?"}${e.msg ? `: ${e.msg}` : ""}`);
  }
  for (const [file, list] of [
    ["expected-failures.json", b.failures],
    ["expected-warnings.json", b.warnings],
  ] as const) {
    for (const x of list.filter(mine)) {
      if (!used.has(x)) problems.push(`${x.condition} no longer reported: remove it from ${file} (${x.reason})`);
    }
  }

  const skip = b.skips.find(mine);
  if (result === "SKIPPED" && !skip) {
    // The suite logs its reason for skipping last; earlier entries may mention
    // conditions it skipped along the way.
    const why = log.findLast((e) => /skip/i.test(e.msg ?? ""))?.msg;
    problems.push(`skipped, and expected-skips.json does not list it${why ? `: ${why}` : ""}`);
  }
  if (skip && result !== "SKIPPED") {
    problems.push(`listed in expected-skips.json but the result was ${result}: remove it (${skip.reason})`);
  }
  if (result === "FAILED" && failed === 0 && !skip) {
    problems.push("FAILED without a failing condition (stopped by the driver or interrupted)");
  }
  return problems;
}

/** Plan-wide entries (module "*") of plan that no module reported, given what judge collected. */
export function unusedPlanWide(plan: string, b: Baseline, planWide: ReadonlySet<ConditionEntry>): string[] {
  const out: string[] = [];
  for (const [file, list] of [
    ["expected-failures.json", b.failures],
    ["expected-warnings.json", b.warnings],
  ] as const) {
    for (const x of list) {
      if (x.plan === plan && x.module === "*" && !planWide.has(x)) {
        out.push(`${x.condition} no longer reported by any module: remove it from ${file} (${x.reason})`);
      }
    }
  }
  return out;
}
