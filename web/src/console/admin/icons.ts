// An application's or link's icon as the Admin pages handle it (DESIGN.md
// sections 9 and 11): the types a file picker offers, the type an image is
// sent as, and what to say when the API refuses one, by its problem type.

import { m } from "../../messages";
import { problemKind, type Problem } from "./resource";

/** The image types the API takes; the file picker offers only these. */
export const iconTypes = ["image/png", "image/webp"];

/**
 * The Content-Type to send a file as: its own type, as the browser knows
 * it. The API decides what it accepts; a file the browser cannot type goes
 * as arbitrary bytes, which it refuses as such.
 */
export function iconContentType(file: { type: string }): string {
  return file.type || "application/octet-stream";
}

/**
 * What to tell the person about an image the API refused, by the problem's
 * type, or undefined when the general wording will do. The API's reasons
 * for an image it could not use are shown as it wrote them.
 */
export function iconRefusal(p: Problem | undefined): string | undefined {
  const t = m.admin.icon;
  switch (problemKind(p)) {
    case "too-large":
      return t.tooLarge;
    case "unsupported-media-type":
      return t.wrongType;
    case "version-mismatch":
      return t.changed;
    case "icon-library-off":
      return t.library.off;
    case "icon-library-unavailable":
      return t.library.unavailable;
    case "invalid": {
      const reasons = (p?.errors ?? []).filter((e) => e.field === "image" || e.field === "library").map((e) => e.reason);
      return reasons.length > 0 ? t.notAccepted(reasons.join("; ")) : undefined;
    }
    default:
      return undefined;
  }
}
