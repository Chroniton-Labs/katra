import { describe, expect, it } from "vitest";
import { m } from "../../messages";
import { newAppValues, settingsLifetimes } from "./applications";
import { durationText, type Settings, settingsBody, settingsValuesOf } from "./settings";

const settings: Settings = {
  default_access_token_lifetime: 300,
  default_id_token_lifetime: 600,
  default_refresh_token_lifetime: 7 * 86400,
  password_min_length: 16,
  installation_name: "Our home",
  accent_color: "#0b6e4f",
  accent_color_dark: "#7d8cff",
  etag: '"3"',
  update_time: "2026-12-19T10:00:00Z",
  configuration: {
    issuer: "https://identity.example.com",
    passkey_rp_id: "identity.example.com",
    session_idle_timeout: 7 * 86400,
    session_absolute_timeout: 30 * 86400,
    require_post_quantum: false,
    icon_library: false,
  },
};

describe("the settings form", () => {
  it("shows lifetimes in the application form's units", () => {
    expect(settingsValuesOf(settings)).toEqual({
      access_token_minutes: "5",
      id_token_minutes: "10",
      refresh_token_hours: "168",
      password_min_length: "16",
      installation_name: "Our home",
      accent_color: "#0b6e4f",
      accent_color_dark: "#7d8cff",
    });
  });

  it("sends what was typed in the API's units, and nothing that isn't a setting", () => {
    const v = { ...settingsValuesOf(settings), access_token_minutes: "15", password_min_length: " 20 " };
    expect(settingsBody(v)).toEqual({
      body: {
        default_access_token_lifetime: 900,
        default_id_token_lifetime: 600,
        default_refresh_token_lifetime: 604800,
        password_min_length: 20,
        installation_name: "Our home",
        accent_color: "#0b6e4f",
        accent_color_dark: "#7d8cff",
      },
    });
  });

  it("puts what can't be read on its field, by the API's name; the API checks the bounds", () => {
    const v = { ...settingsValuesOf(settings), id_token_minutes: "0", refresh_token_hours: "soon", password_min_length: "12.5" };
    expect(settingsBody(v)).toEqual({
      errors: {
        default_id_token_lifetime: m.admin.settings.lifetimeInvalid,
        default_refresh_token_lifetime: m.admin.settings.lifetimeInvalid,
        password_min_length: m.admin.settings.passwordMinInvalid,
      },
    });
    // Out of range but well formed: sent, for the API to refuse with its reason.
    expect(settingsBody({ ...settingsValuesOf(settings), password_min_length: "8" })).toMatchObject({ body: { password_min_length: 8 } });
  });

  it("gives a new application the settings' lifetimes", () => {
    const v = newAppValues("spa", settingsLifetimes(settings));
    expect([v.access_token_minutes, v.id_token_minutes, v.refresh_token_hours]).toEqual(["5", "10", "168"]);
  });

  it("states a configured duration in its largest whole unit", () => {
    expect(durationText(30 * 86400)).toBe(m.admin.settings.days(30));
    expect(durationText(36 * 3600)).toBe(m.admin.settings.hours(36));
    expect(durationText(90)).toBe(m.admin.settings.seconds(90));
    expect(durationText(600)).toBe(m.admin.settings.minutes(10));
  });
});
