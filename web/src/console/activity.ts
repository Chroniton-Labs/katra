// One's own account's events in words (DESIGN.md section 11).

import { m } from "../messages";
import type { components } from "./api.gen";

export type ActivityEvent = components["schemas"]["ActivityEvent"];

/** What happened, to the person whose account it is. */
export function activityText(e: ActivityEvent): string {
  const t = m.activity;
  const say = (e.self ? (e.result === "success" ? t.own : t.ownFailed) : t.others)[e.action];
  const text = say?.(e.application_name ?? t.app) ?? t.otherwise(e.action);
  const how = e.action === "session.create" && e.result === "success" && e.method ? t.methods[e.method] : undefined;
  return how ? `${text} ${how}` : text;
}
