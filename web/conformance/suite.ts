// The conformance suite's REST API (release-v5.3.5: TestPlanApi, TestRunner,
// TestInfoApi, LogApi and ImageAPI), the calls scripts/run-test-plan.py makes
// plus the browser ones its log-detail page makes. The suite runs with
// fintechlabs.devmode, so no token is needed.

import type { APIRequestContext, APIResponse } from "@playwright/test";
import type { LogEntry, ModuleInfo } from "./baseline";
import type { BrowserState, PendingUrl, SuiteApi } from "./driver";
import type { PlanModule } from "./plans";

export class SuiteClient implements SuiteApi {
  constructor(
    private readonly req: APIRequestContext,
    private readonly base: string,
  ) {}

  private async check(res: APIResponse, want: number, what: string): Promise<APIResponse> {
    if (res.status() !== want) {
      const body = (await res.text().catch(() => "")).slice(0, 500);
      throw new Error(`conformance suite: ${what}: HTTP ${res.status()} ${body}`);
    }
    return res;
  }

  /** POST /api/plan?planName=&variant= with the test configuration. */
  async createPlan(
    name: string,
    config: Record<string, unknown>,
    variant?: Record<string, string>,
  ): Promise<{ id: string; modules: PlanModule[] }> {
    const params: Record<string, string> = { planName: name };
    if (variant) params.variant = JSON.stringify(variant);
    const res = await this.req.post(`${this.base}/api/plan`, { params, data: config });
    return (await this.check(res, 201, `creating ${name}`)).json();
  }

  /** POST /api/runner?test=&plan=&variant=: a module instance of the plan. */
  async createModule(plan: string, test: string, variant?: Record<string, string> | null): Promise<string> {
    const params: Record<string, string> = { test, plan };
    if (variant && Object.keys(variant).length > 0) params.variant = JSON.stringify(variant);
    const res = await this.req.post(`${this.base}/api/runner`, { params });
    const body: { id: string } = await (await this.check(res, 201, `creating ${test}`)).json();
    return body.id;
  }

  /** POST /api/runner/{id} */
  async start(id: string): Promise<void> {
    await this.check(await this.req.post(`${this.base}/api/runner/${id}`), 200, `starting ${id}`);
  }

  /** GET /api/info/{id}: persisted status and result. */
  async info(id: string): Promise<ModuleInfo> {
    return (await this.check(await this.req.get(`${this.base}/api/info/${id}`), 200, `reading ${id}`)).json();
  }

  /**
   * GET /api/runner/{id}: the running module's browser requests. Its
   * urlsWithMethod is /api/runner/browser/{id}'s urls with the HTTP method,
   * which oidcc-ensure-post-request-succeeds needs. A module that has
   * finished is gone from the runner (404): nothing to do.
   */
  async browser(id: string): Promise<BrowserState> {
    const res = await this.req.get(`${this.base}/api/runner/${id}`);
    if (res.status() === 404) return { urls: [], uploadsRequired: 0 };
    const body: { browser?: { urlsWithMethod?: PendingUrl[]; uploadsRequired?: number } } = await (
      await this.check(res, 200, `reading ${id}'s browser`)
    ).json();
    return { urls: body.browser?.urlsWithMethod ?? [], uploadsRequired: body.browser?.uploadsRequired ?? 0 };
  }

  /** POST /api/runner/browser/{id}/visit?url= */
  async visited(id: string, url: string): Promise<void> {
    const res = await this.req.post(`${this.base}/api/runner/browser/${id}/visit`, { params: { url } });
    await this.check(res, 204, `marking ${url} visited`);
  }

  /** GET /api/log/{id} */
  async log(id: string): Promise<LogEntry[]> {
    return (await this.check(await this.req.get(`${this.base}/api/log/${id}`), 200, `reading ${id}'s log`)).json();
  }

  /** POST /api/log/{id}/images/{placeholder}: a data: URI as text/plain. */
  async upload(id: string, placeholder: string, dataUri: string): Promise<void> {
    const res = await this.req.post(`${this.base}/api/log/${id}/images/${placeholder}`, {
      headers: { "Content-Type": "text/plain" },
      data: dataUri,
    });
    await this.check(res, 200, `uploading a screenshot to ${id}`);
  }

  /** DELETE /api/runner/{id} */
  async stop(id: string): Promise<void> {
    await this.req.delete(`${this.base}/api/runner/${id}`);
  }
}
