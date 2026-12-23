import { describe, expect, it } from "vitest";
import { PinSaver, type Saved } from "./pins";

/** A saver whose requests are answered by hand, in order. */
function saver() {
  const sent: string[][] = [];
  const answers: ((r: Saved) => void)[] = [];
  const s = new PinSaver((pinned) => {
    sent.push(pinned);
    return new Promise((resolve) => answers.push(resolve));
  });
  const answer = async (r: Saved) => {
    answers.shift()!(r);
    await new Promise((resolve) => setTimeout(resolve));
  };
  return { s, sent, answer };
}

describe("PinSaver", () => {
  it("sends one at a time, only the newest of those waiting, and reports only the last", async () => {
    const { s, sent, answer } = saver();
    const done: string[] = [];
    s.save(["a"], () => done.push("a"));
    s.save(["a", "b"], () => done.push("ab"));
    s.save(["a", "b", "c"], () => done.push("abc"));
    let settled = false;
    void s.settled().then(() => (settled = true));
    await answer({ pinned: ["a"] });
    expect(sent).toEqual([["a"], ["a", "b", "c"]]);
    expect(done).toEqual([]);
    expect(settled).toBe(false);
    await answer({ pinned: ["a", "b", "c"] });
    expect(done).toEqual(["abc"]);
    expect(settled).toBe(true);
  });

  it("sends what is waiting when the page goes away, once", async () => {
    const { s, sent, answer } = saver();
    s.save(["a"], () => {});
    s.save(["b"], () => {});
    s.flush();
    s.flush();
    expect(sent).toEqual([["a"], ["b"]]);
    await answer({ pinned: ["a"] });
    expect(sent).toHaveLength(2);
  });
});
