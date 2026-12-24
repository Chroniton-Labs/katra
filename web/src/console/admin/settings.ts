// The installation's settings as the Admin pages edit them (DESIGN.md
// sections 5 and 9): a form's values, in the units the application form
// uses, and the request they stand for. The API checks every bound.

import { m } from "../../messages";
import type { components } from "../api.gen";
import { type Lifetimes, settingsLifetimes, toSeconds } from "./applications";

export type Settings = components["schemas"]["Settings"];
export type SettingsFields = components["schemas"]["SettingsFields"];

/** A settings form's values, as typed: token lifetimes in minutes and hours, the password minimum in characters. */
export interface SettingsValues extends Lifetimes {
  password_min_length: string;
  installation_name: string;
  accent_color: string;
  accent_color_dark: string;
}

/** The values of the settings as read. */
export function settingsValuesOf(s: Settings): SettingsValues {
  return { ...settingsLifetimes(s), password_min_length: s.password_min_length === undefined ? "" : String(s.password_min_length),
    installation_name: s.installation_name ?? "",
    accent_color: s.accent_color ?? "",
    accent_color_dark: s.accent_color_dark ?? "",
  };
}

/** The form fields that show their own errors: the API's field names. */
export const settingsFormFields: ReadonlySet<string> = new Set([
  "default_access_token_lifetime",
  "default_id_token_lifetime",
  "default_refresh_token_lifetime",
  "password_min_length",
  "installation_name",
  "accent_color",
  "accent_color_dark",
]);

/** The tab of Settings each field is on. */
export type SettingsPart = "appearance" | "sign-in" | "tokens";
export function settingsPart(field: string): SettingsPart {
  if (field === "password_min_length") return "sign-in";
  return field.startsWith("default_") ? "tokens" : "appearance";
}

/** A count of seconds in the largest unit that divides it: days, hours, minutes or seconds. */
export function durationText(seconds: number): string {
  const t = m.admin.settings;
  if (seconds > 0 && seconds % 86400 === 0) return t.days(seconds / 86400);
  if (seconds > 0 && seconds % 3600 === 0) return t.hours(seconds / 3600);
  if (seconds > 0 && seconds % 60 === 0) return t.minutes(seconds / 60);
  return t.seconds(seconds);
}

/** A whole number typed, or undefined when it is not one. */
function whole(text: string): number | undefined {
  const t = text.trim();
  return /^\d+$/.test(t) ? Number(t) : undefined;
}

/**
 * The settings v stands for, every field set, or messages (by the API's
 * field names) for the fields that can't be read.
 */
export function settingsBody(v: SettingsValues): { body: SettingsFields } | { errors: Record<string, string> } {
  const t = m.admin.settings;
  const errors: Record<string, string> = {};
  const lifetime = (field: string, text: string, unit: number) => {
    const s = toSeconds(text, unit);
    if (s === undefined) errors[field] = t.lifetimeInvalid;
    return s;
  };
  const access = lifetime("default_access_token_lifetime", v.access_token_minutes, 60);
  const id = lifetime("default_id_token_lifetime", v.id_token_minutes, 60);
  const refresh = lifetime("default_refresh_token_lifetime", v.refresh_token_hours, 3600);
  const min = whole(v.password_min_length);
  if (min === undefined) errors.password_min_length = t.passwordMinInvalid;
  if (Object.keys(errors).length > 0) return { errors };
  return {
    body: {
      default_access_token_lifetime: access,
      default_id_token_lifetime: id,
      default_refresh_token_lifetime: refresh,
      password_min_length: min,
      installation_name: v.installation_name.trim(),
      accent_color: v.accent_color,
      accent_color_dark: v.accent_color_dark,
    },
  };
}
