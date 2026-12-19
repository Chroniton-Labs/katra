// Runs one conformance module to the end, standing in for the person at the
// browser. Pure apart from what it is handed (the suite's API and a browser),
// so Vitest can drive it against a fake suite.
//
// The suite asks for browser interaction by listing URLs for a WAITING
// module; nothing in its configuration drives a browser (no "browser" block).
// The loop opens each URL in the real browser, lets it run through Katra's
// login app back to the suite, and tells the suite it was visited. A module
// that expects an error page instead waits for a screenshot ("placeholder"):
// the loop uploads one of the last Katra page it saw.

import type { LogEntry, ModuleInfo } from "./baseline";

export interface PendingUrl {
  url: string;
  /** GET, or POST: send the query as a form body to the URL without it. */
  method: string;
}

export interface BrowserState {
  urls: PendingUrl[];
  /** Screenshot placeholders still open. */
  uploadsRequired: number;
}

/** The suite's REST API, as far as the driver needs it. */
export interface SuiteApi {
  start(id: string): Promise<void>;
  info(id: string): Promise<ModuleInfo>;
  browser(id: string): Promise<BrowserState>;
  visited(id: string, url: string): Promise<void>;
  log(id: string): Promise<LogEntry[]>;
  upload(id: string, placeholder: string, dataUri: string): Promise<void>;
  stop(id: string): Promise<void>;
}

export interface BrowserDriver {
  /** Follows a URL through Katra until the flow settles. */
  follow(u: PendingUrl): Promise<void>;
  /** A data: URI screenshot of the last Katra page the flow showed. */
  evidence(): Promise<string>;
}

export interface DriverOptions {
  /** Between polls of the suite. */
  pollMs: number;
  /** Give up when the suite shows no progress (status, URLs, log) for this long. */
  idleMs: number;
  /** Wait this long after the last browser action before filling placeholders,
   * so a callback the suite is still processing is not mistaken for a stall. */
  uploadGraceMs: number;
  now(): number;
  sleep(ms: number): Promise<void>;
  log(msg: string): void;
}

const finished = new Set(["FINISHED", "INTERRUPTED"]);

/**
 * Drives module id until the suite finishes it and returns its final state.
 * On any error the module is stopped, so the next one can take the alias.
 */
export async function runModule(api: SuiteApi, browser: BrowserDriver, id: string, o: DriverOptions): Promise<ModuleInfo> {
  let progress = o.now();
  let lastAction = o.now();
  let lastStatus = "";
  let lastLogLength = 0;
  let started = false;
  const uploaded = new Set<string>();
  try {
    for (;;) {
      const info = await api.info(id);
      if (info.status !== lastStatus) {
        o.log(`${id}: ${info.status}`);
        lastStatus = info.status;
        progress = o.now();
      }
      if (finished.has(info.status)) return info;

      if (info.status === "CONFIGURED" && !started) {
        // A no-op for modules that start themselves, which is every module
        // these plans run; only oidcc-server-rotate-keys waits for it.
        await api.start(id);
        started = true;
      }

      const log = await api.log(id);
      if (log.length !== lastLogLength) {
        lastLogLength = log.length;
        progress = o.now();
      }

      if (info.status === "WAITING") {
        const b = await api.browser(id);
        if (b.urls.length > 0) {
          for (const u of b.urls) {
            o.log(`${id}: ${u.method} ${u.url}`);
            await browser.follow(u);
            await api.visited(id, u.url);
          }
          progress = lastAction = o.now();
        } else if (b.uploadsRequired > 0 && o.now() - lastAction >= o.uploadGraceMs) {
          const open = log.map((e) => e.upload).filter((p): p is string => !!p && !uploaded.has(p));
          if (open.length > 0) {
            const shot = await browser.evidence();
            for (const p of open) {
              o.log(`${id}: screenshot for placeholder ${p}`);
              await api.upload(id, p, shot);
              uploaded.add(p);
            }
            progress = lastAction = o.now();
          }
        }
      }

      if (o.now() - progress > o.idleMs) {
        throw new Error(`no progress from the suite for ${Math.round(o.idleMs / 1000)}s; status ${info.status}`);
      }
      await o.sleep(o.pollMs);
    }
  } catch (e) {
    await api.stop(id).catch(() => undefined);
    throw e;
  }
}
