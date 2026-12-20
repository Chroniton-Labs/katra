// One Playwright test per module of a plan, run in order in one browser
// context with the synthetic person's passkey. Started by TestConformance
// (web/conformance_test.go), which passes everything through the environment.

import { readFileSync } from "node:fs";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { judge, parseBaseline, unusedPlanWide, type Baseline, type ConditionEntry } from "./baseline";
import { runModule } from "./driver";
import { addAuthenticator, ensurePerson, KatraBrowser, preferPasskeyButton, savePasskey, type Authenticator } from "./katra";
import { moduleListMismatch, planConfig, type PlanDef } from "./plans";
import { SuiteClient } from "./suite";

function need(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set: run through \`task conformance\` (web/conformance_test.go)`);
  return v;
}

function json(name: string): unknown {
  return JSON.parse(readFileSync(new URL(name, import.meta.url), "utf8"));
}

export function loadBaseline(): Baseline {
  return parseBaseline(json("./expected-skips.json"), json("./expected-warnings.json"), json("./expected-failures.json"));
}

/** Declares the tests for plan; enabled=false skips them all with reason. */
export function definePlan(plan: PlanDef, enabled = true, reason = "") {
  test.describe(plan.name, () => {
    test.skip(!enabled, reason);

    let context: BrowserContext;
    let page: Page;
    let authenticator: Authenticator;
    let suite: SuiteClient;
    let planId = "";
    let variants = new Map<string, Record<string, string> | null | undefined>();
    const baseline = loadBaseline();
    // Per worker: Playwright starts a new worker after a failed test, which
    // starts these afresh.
    const planWide = new Set<ConditionEntry>();
    let judged = 0;

    test.beforeAll(async ({ browser, playwright }) => {
      const suiteUrl = need("CONFORMANCE_SERVER").replace(/\/$/, "");
      context = await browser.newContext({ ignoreHTTPSErrors: true });
      page = await context.newPage();
      await preferPasskeyButton(page);
      authenticator = await addAuthenticator(page);
      await ensurePerson(page, authenticator, need("KATRATEST_CONFORMANCE_INVITATION"), need("KATRATEST_CONFORMANCE_STATE"));

      suite = new SuiteClient(await playwright.request.newContext({ ignoreHTTPSErrors: true }), suiteUrl);
      const created = await suite.createPlan(
        plan.name,
        planConfig(plan, {
          katraUrl: need("KATRATEST_CONFORMANCE_URL"),
          alias: need("KATRATEST_CONFORMANCE_ALIAS"),
          client: {
            client_id: need("KATRATEST_CONFORMANCE_CLIENT_ID"),
            client_secret: need("KATRATEST_CONFORMANCE_CLIENT_SECRET"),
          },
          client2: {
            client_id: need("KATRATEST_CONFORMANCE_CLIENT2_ID"),
            client_secret: need("KATRATEST_CONFORMANCE_CLIENT2_SECRET"),
          },
        }),
        plan.variant,
      );
      const mismatch = moduleListMismatch(plan, created.modules);
      if (mismatch) throw new Error(mismatch);
      planId = created.id;
      variants = new Map(created.modules.map((m) => [m.testModule, m.variant]));
      console.log(`${plan.name}: ${suiteUrl}/plan-detail.html?plan=${planId}`);
    });

    // Keep the saved passkey's signature counter current for the next browser.
    test.afterEach(async () => {
      if (authenticator) await savePasskey(authenticator, need("KATRATEST_CONFORMANCE_STATE"));
    });

    test.afterAll(async () => {
      await context?.close();
    });

    for (const module of plan.modules) {
      test(module, async () => {
        // Each module starts signed out, as with the suite's own fresh
        // browser per module; oidcc-prompt-none-not-logged-in depends on it.
        await context.clearCookies();
        const katra = new URL(need("KATRATEST_CONFORMANCE_URL")).origin;
        const suiteUrl = need("CONFORMANCE_SERVER").replace(/\/$/, "");
        const id = await suite.createModule(planId, module, variants.get(module));
        const info = await runModule(suite, new KatraBrowser(page, katra, new URL(suiteUrl).origin), id, {
          pollMs: 500,
          idleMs: 120_000,
          uploadGraceMs: 3_000,
          now: Date.now,
          sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
          log: (msg) => console.log(msg),
        });
        const problems = judge(plan.name, module, info, await suite.log(id), baseline, planWide);
        judged++;
        test.info().annotations.push({ type: "result", description: `${info.status} ${info.result ?? ""}` });
        expect(problems, `${module}: ${suiteUrl}/log-detail.html?log=${id}`).toEqual([]);
      });
    }

    // After the last module: a plan-wide baseline entry must still fire somewhere.
    // Only meaningful when this worker judged every module; after a failure
    // the run is red anyway, and a fresh worker saw only the modules after it.
    test("plan-wide baseline entries", () => {
      test.skip(judged < plan.modules.length, "a module failed, so this worker did not judge the whole plan");
      expect(unusedPlanWide(plan.name, baseline, planWide)).toEqual([]);
    });
  });
}
