import { choose, enroll, expect, openAdvanced, test } from "./fixtures";

// Admin's application pages, as Ada (an administrator): an access policy, a
// web application using it that signs with ML-DSA-65, added from Apps, its
// first secret and a rotation (each shown once), a service account and its
// secret, and the console's own application shown read-only, not changed.
// Ada and what she makes, under names no other test uses, are this test's
// own. Links and icons are web-apps.spec.ts's.

test("Admin manages applications, policies and service accounts", async ({ page, admin: api }) => {
  test.slow();
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  await enroll(page, (await api.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/admin");
  const admin = page.getByRole("navigation", { name: "Console" });

  // An access policy: one rule, allowing everyone.
  await admin.getByRole("link", { name: "Access policies" }).click();
  await page.getByRole("link", { name: "New access policy" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-staff");
  await page.getByRole("button", { name: "Add a rule" }).click();
  const rule = page.getByRole("group", { name: "Rule 1" });
  await expect(rule.getByRole("radio", { name: /^Allow/ })).toBeChecked();
  await choose(page, "Everyone (every person and service account)");
  await expect(rule.getByRole("checkbox", { name: /^Everyone/ })).toBeChecked();
  await page.getByRole("button", { name: "Create the policy" }).click();
  await expect(page.getByRole("heading", { name: "e2e-staff" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Rules" }).getByRole("listitem")).toHaveCount(1);
  await expect(page.getByText("No application uses this policy.")).toBeVisible();

  // A web application using it, signing with ML-DSA-65: in Apps, it is
  // what signs in with Katra.
  await admin.getByRole("list", { name: "Access" }).getByRole("link", { name: "Apps" }).click();
  await page.getByRole("link", { name: "Add an app" }).click();
  await expect(page.getByRole("radio", { name: /^Signs in with Katra/ })).toBeChecked();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "New application" })).toBeVisible();
  await expect(page.getByRole("radio", { name: /^Web application/ })).toBeChecked();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-wiki-app");
  await page.getByRole("textbox", { name: "Redirect URIs", exact: true }).fill("https://wiki.example.com/callback");
  await page.getByRole("button", { name: /Access policy/ }).click();
  await page.getByRole("option", { name: "e2e-staff" }).click();
  await page.getByRole("button", { name: "Create the application" }).click();
  await expect(page.getByRole("heading", { name: "e2e-wiki-app" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Client ID" })).toBeVisible();
  await expect(page.getByText("/.well-known/openid-configuration")).toBeVisible();
  await page.getByRole("tab", { name: "Settings" }).click();
  // The recommended, post-quantum algorithm is the one it starts with.
  await openAdvanced(page);
  await expect(page.getByRole("radio", { name: /^ML-DSA-65 \(recommended\)\s*Post-quantum/ })).toBeChecked();
  await expect(page.getByRole("radio", { name: /^RS256/ })).toHaveAccessibleName(/Not post-quantum/);
  await page.getByRole("tab", { name: "Who may sign in" }).click();
  await expect(page.getByRole("button", { name: /e2e-staff.*Access policy/ })).toBeVisible();
  await page.getByRole("tab", { name: "Overview" }).click();

  // Its first secret, made with it and shown once; then rotated, keeping the first for a day.
  const keys = page.getByRole("list", { name: "Credentials" }).getByRole("listitem");
  const secret = page.getByLabel("Client secret", { exact: true });
  await expect(secret).toHaveText(/^katra_cs_[A-Za-z0-9_-]+$/);
  const first = (await secret.textContent()) ?? "";
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await expect(page.getByText(first)).toHaveCount(0);
  await expect(keys).toHaveCount(1);
  await choose(page, "Keep working for 1 day");
  await page.getByRole("button", { name: "Rotate the secret" }).click();
  await expect(secret).toHaveText(/^katra_cs_/);
  const second = (await secret.textContent()) ?? "";
  expect(second).not.toBe(first);
  await expect(keys).toHaveCount(2);
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await expect(page.getByText(second)).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { name: "e2e-wiki-app" })).toBeVisible();
  await expect(keys).toHaveCount(2);
  await expect(secret).toHaveCount(0);

  // The policy now lists the application using it.
  await page.getByRole("tab", { name: "Who may sign in" }).click();
  await page.getByRole("link", { name: "Open the policy e2e-staff" }).click();
  await expect(page.getByRole("list", { name: "Applications using it" })).toContainText("e2e-wiki-app");

  // A service account, and its secret, shown once.
  await page.goto("/console/admin/service-accounts");
  await page.getByRole("link", { name: "New service account" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-robot");
  await page.getByRole("button", { name: "Create the service account" }).click();
  await expect(page.getByRole("heading", { name: "e2e-robot" })).toBeVisible();
  await expect(page.getByText("It holds no roles of its own.")).toBeVisible();
  await page.getByRole("button", { name: "Create the secret" }).click();
  await expect(secret).toHaveText(/^katra_cs_/);
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await expect(secret).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Credentials" }).getByRole("listitem")).toHaveCount(1);

  // The console's own application is shown, read-only, its icon too.
  await admin.getByRole("list", { name: "Access" }).getByRole("link", { name: "Apps" }).click();
  await page.getByRole("searchbox", { name: "Name" }).fill("katra-console");
  await page.getByRole("list", { name: "Apps" }).getByRole("link", { name: "Katra console", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Katra console" })).toBeVisible();
  await expect(page.getByText("This is the console itself, built into Katra.", { exact: false })).toBeVisible();
  await page.getByRole("tab", { name: "Settings" }).click();
  await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveAttribute("readonly");
  await expect(page.getByRole("button", { name: "Save changes" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Actions" })).toHaveCount(0);
  await page.getByRole("tab", { name: "Apps launcher" }).click();
  await expect(page.getByText("No icon: the tile shows the name's initials.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload an icon" })).toHaveCount(0);
  expect(violations).toEqual([]);
});
