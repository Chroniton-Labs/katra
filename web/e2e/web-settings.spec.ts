import { expect, test } from "@playwright/test";
import { enroll } from "./ada";

// Admin's Settings and Audit log, as Ada (the owner): she raises the
// password minimum, sees it saved, and finds the change in the audit log,
// filtered by its action. Named to run after login.spec.ts, which makes Ada
// the owner, and the other console specs.
test.describe.configure({ mode: "serial" });

test("Admin changes a setting and finds the change in the audit log", async ({ page }) => {
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  await enroll(page);
  await page.goto("/console/admin");
  const admin = page.getByRole("navigation", { name: "Admin" });

  // Settings: the defaults, then the password minimum raised and saved.
  await admin.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings", level: 1 })).toBeVisible();
  const minimum = page.getByRole("textbox", { name: "Minimum password length (characters)" });
  await expect(minimum).toHaveValue("12");
  await expect(page.getByRole("textbox", { name: "Access tokens (minutes)" })).toHaveValue("10");
  await expect(page.getByRole("heading", { name: "Set in the configuration file" })).toBeVisible();
  await minimum.fill("16");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();
  await page.reload();
  await expect(minimum).toHaveValue("16");

  // A value out of range is refused on its field, with the API's reason.
  await minimum.fill("8");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("between 12 and 64 characters")).toBeVisible();
  await expect(minimum).toHaveAttribute("aria-invalid", "true");
  await minimum.fill("16");

  // The audit log has the change, by Ada, from the old value to the new.
  await admin.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("heading", { name: "Audit log", level: 1 })).toBeVisible();
  const events = page.getByRole("list", { name: "Events" }).getByRole("listitem").filter({ has: page.locator(".audit-head") });
  await expect(events.first()).toBeVisible();

  // Filtered by action: only settings.update, the one change.
  const action = page.getByRole("textbox", { name: "Action", exact: true });
  await action.fill("settings.update");
  await page.getByRole("button", { name: "Show events" }).click();
  await expect(events).toHaveCount(1);
  const event = events.first();
  await expect(event.locator(".audit-action")).toHaveText("settings.update");
  await expect(event).toContainText("Succeeded");
  await expect(event).toContainText("password_min_length: 12 → 16");
  await expect(event.getByRole("link", { name: "Ada Lovelace" })).toBeVisible();
  await expect(event.getByRole("link", { name: "Settings", exact: true })).toBeVisible();

  // An action nothing recorded shows nothing.
  await action.fill("no.such.action");
  await page.getByRole("button", { name: "Show events" }).click();
  await expect(page.getByText("No events match these filters.")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(action).toHaveValue("");
  await expect(events.first()).toBeVisible();
  expect(violations).toEqual([]);
});
