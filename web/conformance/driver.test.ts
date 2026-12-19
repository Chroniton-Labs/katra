import { describe, expect, it } from "vitest";
import type { LogEntry, ModuleInfo } from "./baseline";
import { runModule, type BrowserDriver, type BrowserState, type DriverOptions, type PendingUrl, type SuiteApi } from "./driver";
import { moduleListMismatch, planConfig, basicPlan, configPlan } from "./plans";

/** A suite module scripted as a list of states; each poll of info() moves on once the step's condition holds. */
class FakeSuite implements SuiteApi {
  status = "CREATED";
  result: string | null = null;
  urls: PendingUrl[] = [];
  placeholders: string[] = [];
  logEntries: LogEntry[] = [];
  calls: string[] = [];
  onPoll: (s: FakeSuite) => void = () => undefined;

  async start(id: string) {
    this.calls.push(`start ${id}`);
  }
  async info(): Promise<ModuleInfo> {
    this.onPoll(this);
    return { status: this.status, result: this.result };
  }
  async browser(): Promise<BrowserState> {
    return { urls: [...this.urls], uploadsRequired: this.placeholders.length };
  }
  async visited(_id: string, url: string) {
    this.calls.push(`visited ${url}`);
    this.urls = this.urls.filter((u) => u.url !== url);
  }
  async log() {
    return [...this.logEntries, ...this.placeholders.map((upload) => ({ src: "Expect", upload }))];
  }
  async upload(_id: string, placeholder: string, dataUri: string) {
    this.calls.push(`upload ${placeholder} ${dataUri}`);
    this.placeholders = this.placeholders.filter((p) => p !== placeholder);
  }
  async stop(id: string) {
    this.calls.push(`stop ${id}`);
  }
}

class FakeBrowser implements BrowserDriver {
  followed: PendingUrl[] = [];
  async follow(u: PendingUrl) {
    this.followed.push(u);
  }
  async evidence() {
    return "data:image/jpeg;base64,AAAA";
  }
}

function options(): DriverOptions & { clock: number } {
  const o = {
    clock: 0,
    pollMs: 500,
    idleMs: 10_000,
    uploadGraceMs: 2_000,
    now: () => o.clock,
    sleep: async (ms: number) => {
      o.clock += ms;
    },
    log: () => undefined,
  };
  return o;
}

describe("runModule", () => {
  it("starts a configured module, follows its URLs, marks them visited and returns the result", async () => {
    const suite = new FakeSuite();
    const browser = new FakeBrowser();
    let polls = 0;
    suite.onPoll = (s) => {
      polls++;
      if (polls === 1) s.status = "CONFIGURED";
      if (polls === 2) {
        s.status = "WAITING";
        s.urls = [
          { url: "https://katra.test/oauth2/authorize?a=1", method: "GET" },
          { url: "https://katra.test/oauth2/authorize?b=2", method: "POST" },
        ];
      }
      if (polls > 2 && s.urls.length === 0) {
        s.status = "FINISHED";
        s.result = "PASSED";
      }
    };
    const info = await runModule(suite, browser, "m1", options());
    expect(info).toEqual({ status: "FINISHED", result: "PASSED" });
    expect(browser.followed.map((u) => u.method)).toEqual(["GET", "POST"]);
    expect(suite.calls).toEqual([
      "start m1",
      "visited https://katra.test/oauth2/authorize?a=1",
      "visited https://katra.test/oauth2/authorize?b=2",
    ]);
  });

  it("fills a screenshot placeholder once the flow has settled, and only once", async () => {
    const suite = new FakeSuite();
    const o = options();
    suite.status = "WAITING";
    suite.urls = [{ url: "https://katra.test/oauth2/authorize?bad=1", method: "GET" }];
    suite.placeholders = ["ph1"];
    let uploadedAt = -1;
    suite.onPoll = (s) => {
      if (s.placeholders.length === 0 && uploadedAt < 0) uploadedAt = o.clock;
      if (uploadedAt >= 0 && o.clock > uploadedAt) {
        s.status = "FINISHED";
        s.result = "REVIEW";
      }
    };
    const info = await runModule(suite, new FakeBrowser(), "m2", o);
    expect(info.result).toBe("REVIEW");
    expect(suite.calls.filter((c) => c.startsWith("upload"))).toEqual(["upload ph1 data:image/jpeg;base64,AAAA"]);
    // Not before the grace period after the visit.
    expect(uploadedAt).toBeGreaterThanOrEqual(2_000);
  });

  it("stops a module that makes no progress, so the next one can use the alias", async () => {
    const suite = new FakeSuite();
    suite.status = "RUNNING";
    await expect(runModule(suite, new FakeBrowser(), "m3", options())).rejects.toThrow(/no progress from the suite for 10s/);
    expect(suite.calls).toEqual(["stop m3"]);
  });

  it("counts new log entries as progress", async () => {
    const suite = new FakeSuite();
    const o = options();
    suite.status = "RUNNING";
    suite.onPoll = (s) => {
      if (o.clock < 15_000) s.logEntries.push({ src: "Step", result: "SUCCESS" });
      else {
        s.status = "FINISHED";
        s.result = "PASSED";
      }
    };
    expect(await runModule(suite, new FakeBrowser(), "m4", o)).toEqual({ status: "FINISHED", result: "PASSED" });
  });

  it("stops the module when the browser fails", async () => {
    const suite = new FakeSuite();
    suite.status = "WAITING";
    suite.urls = [{ url: "https://katra.test/x", method: "GET" }];
    const browser = new FakeBrowser();
    browser.follow = async () => {
      throw new Error("the flow did not settle");
    };
    await expect(runModule(suite, browser, "m5", options())).rejects.toThrow(/did not settle/);
    expect(suite.calls).toEqual(["stop m5"]);
  });
});

describe("plans", () => {
  it("reports a module list that differs from the pinned release's", () => {
    expect(moduleListMismatch(configPlan, [{ testModule: "oidcc-discovery-endpoint-verification" }])).toBeUndefined();
    expect(moduleListMismatch(configPlan, [{ testModule: "oidcc-something-new" }])).toMatch(/update plans.ts/);
  });

  it("gives the suite the static clients and Katra's discovery document", () => {
    const client = { client_id: "c1", client_secret: "s1" };
    const config = planConfig(basicPlan, {
      katraUrl: "https://katra.test:8443",
      alias: "katra",
      client,
      client2: { client_id: "c2", client_secret: "s2" },
    });
    expect(config).toMatchObject({
      alias: "katra",
      server: { discoveryUrl: "https://katra.test:8443/.well-known/openid-configuration" },
      client,
      client2: { client_id: "c2" },
      client_secret_post: client,
    });
    expect(config).not.toHaveProperty("browser");
  });
});
