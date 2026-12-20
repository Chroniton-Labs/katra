import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { iconContentType, iconRefusal } from "./icons";

const problem = (type: string, errors?: { field: string; reason: string }[]) => ({
  type: `urn:katra:problem:${type}`,
  title: "",
  status: 400,
  ...(errors ? { errors } : {}),
});

describe("iconRefusal", () => {
  it("words each refusal of an image by its problem type", () => {
    expect(iconRefusal(problem("too-large"))).toBe(m.admin.icon.tooLarge);
    expect(iconRefusal(problem("unsupported-media-type"))).toBe(m.admin.icon.wrongType);
    expect(iconRefusal(problem("version-mismatch"))).toBe(m.admin.icon.changed);
  });

  it("shows the API's reasons for an image it could not use", () => {
    expect(iconRefusal(problem("invalid", [{ field: "image", reason: "8x8 pixels; each side must be 16 to 1024" }]))).toBe(
      m.admin.icon.notAccepted("8x8 pixels; each side must be 16 to 1024"),
    );
  });

  it("leaves other refusals to the general wording", () => {
    expect(iconRefusal(problem("invalid", [{ field: "name", reason: "x" }]))).toBeUndefined();
    expect(iconRefusal(problem("forbidden"))).toBeUndefined();
    expect(iconRefusal(problem("reserved"))).toBeUndefined();
    expect(iconRefusal(undefined)).toBeUndefined();
  });
});

describe("iconContentType", () => {
  it("sends a file as its own type, and one the browser cannot type as arbitrary bytes", () => {
    expect(iconContentType({ type: "image/webp" })).toBe("image/webp");
    expect(iconContentType({ type: "image/svg+xml" })).toBe("image/svg+xml");
    expect(iconContentType({ type: "" })).toBe("application/octet-stream");
  });
});
