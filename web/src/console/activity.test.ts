import { describe, expect, it } from "vitest";
import { type ActivityEvent, activityText } from "./activity";

const event = (over: Partial<ActivityEvent>): ActivityEvent => ({ id: "1", time: "2026-12-19T10:00:00Z", action: "session.create", result: "success", self: true, ...over });

describe("activityText", () => {
  it("tells what you did from what was done to your account", () => {
    expect(activityText(event({ method: "passkey" }))).toBe("You signed in with a passkey");
    expect(activityText(event({ action: "session.end" }))).toBe("You signed out of a browser");
    expect(activityText(event({ action: "session.end", self: false }))).toBe("You were signed out of a browser");
    expect(activityText(event({ action: "grant.revoke", self: false, application_name: "Photos" }))).toBe("Your connection to Photos was ended");
  });

  it("does not say a failed attempt was you", () => {
    expect(activityText(event({ action: "password.verify", result: "failure" }))).toBe("Someone tried a wrong password for your account");
  });

  it("still shows an action it has no words for", () => {
    expect(activityText(event({ action: "new.thing" }))).toContain("new.thing");
  });
});
