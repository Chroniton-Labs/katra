import { describe, expect, it } from "vitest";
import { forgetFirstSecret, handOffFirstSecret, peekFirstSecret, requestFirstSecret } from "./firstSecret";

describe("the handed-off first secret", () => {
  it("reaches only the application it was made for, until it is forgotten", () => {
    handOffFirstSecret("app-1", { secret: "s3cret" });
    expect(peekFirstSecret("app-2")).toBeNull();
    expect(peekFirstSecret("app-1")).toEqual({ secret: "s3cret" });
    forgetFirstSecret("app-1");
    expect(peekFirstSecret("app-1")).toBeNull();
  });

  it("a later handoff replaces one nobody took", () => {
    handOffFirstSecret("app-1", { failed: true });
    handOffFirstSecret("app-2", { secret: "t0ken" });
    expect(peekFirstSecret("app-1")).toBeNull();
    expect(peekFirstSecret("app-2")).toEqual({ secret: "t0ken" });
    forgetFirstSecret("app-2");
  });
});

describe("requestFirstSecret", () => {
  it("asks once and returns the secret to show", async () => {
    let calls = 0;
    const r = await requestFirstSecret(async () => {
      calls++;
      return { secret: "s3cret" };
    });
    expect(calls).toBe(1);
    expect(r).toEqual({ secret: "s3cret" });
  });

  it("reports a refused request as a failure, without throwing", async () => {
    const r = await requestFirstSecret(async () => {
      throw new Error("refused");
    });
    expect(r).toEqual({ failed: true });
  });

  it("treats a response without a secret as a failure", async () => {
    expect(await requestFirstSecret(async () => ({}))).toEqual({ failed: true });
  });
});
