// Saving what a person pinned (DESIGN.md section 11). One saver for the tab,
// outside any page: changes are saved one request after another, the newest
// replacing any still waiting, and leaving the page loses none.

import type { Problem } from "./admin/resource";

/** How a save went: what the server kept, or its refusal (undefined when it could not be reached). */
export type Saved = { pinned: string[] } | { refused: Problem | undefined };

export class PinSaver {
  #waiting: { pinned: string[]; done: (r: Saved) => void } | null = null;
  #running: Promise<void> | null = null;

  constructor(readonly send: (pinned: string[]) => Promise<Saved>) {}

  /** Saves pinned; the result goes to done, unless a newer change took its place. */
  save(pinned: string[], done: (r: Saved) => void): void {
    this.#waiting = { pinned, done };
    this.#running ??= this.#run();
  }

  /** Resolves once nothing is waiting or under way. */
  async settled(): Promise<void> {
    await this.#running;
  }

  /** Sends the change still waiting at once: the page is going away. */
  flush(): void {
    const w = this.#waiting;
    this.#waiting = null;
    if (w) void this.send(w.pinned);
  }

  async #run(): Promise<void> {
    while (this.#waiting) {
      const w = this.#waiting;
      this.#waiting = null;
      const result = await this.send(w.pinned);
      // Replaced meanwhile: the newer change's result is the one that counts.
      if (!this.#waiting) w.done(result);
    }
    this.#running = null;
  }
}
