import { enroll, expect, test } from "./fixtures";

// Connected apps, one row per application: the console signs in again on
// every page load and the relying party signs in twice, yet each holds one
// grant for the browser session. The admin Person page lists both, My
// account all but the console, and disconnecting there ends the
// application's grant. Ada is this test's own; the relying party is shared.

const rp = process.env.KATRATEST_E2E_RP ?? "";

test("connected apps show one row per application, however often it signed in", async ({ page, admin }) => {
  const ada = await admin.invite("Ada Lovelace", { role: "admin" });
  await enroll(page, ada.link);
  for (let i = 0; i < 4; i++) {
    await page.goto("/console/");
    await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();
  }
  // The relying party's sign-in, started twice (as two tabs would).
  for (let i = 0; i < 2; i++) {
    await page.goto(`${rp}/rs256/login`);
    await expect(page.getByText(`Signed in as Ada Lovelace (${ada.username})`)).toBeVisible();
  }

  await page.goto(`/console/admin/people/${ada.id}`);
  await expect(page.getByRole("heading", { name: "Ada Lovelace" })).toBeVisible();
  const apps = page.getByRole("list", { name: "Connected apps" }).getByRole("listitem");
  await expect(apps).toHaveCount(2);
  for (const name of ["Katra console", "Test RP (RS256)"]) {
    await expect(apps.filter({ hasText: name })).toHaveCount(1);
    await expect(apps.filter({ hasText: name })).toContainText("1 session");
  }

  await page.goto("/console/account");
  await expect(page.getByRole("heading", { name: "My account" })).toBeVisible();
  const mine = page.getByRole("list", { name: "Connected apps" }).getByRole("listitem");
  await expect(mine).toHaveCount(1);
  await expect(mine.first()).toContainText("Test RP (RS256)");
  await expect(mine.first()).toContainText("1 session");
  await mine.first().getByRole("button", { name: "Disconnect Test RP (RS256)" }).click();
  await expect(page.getByText("Disconnected Test RP (RS256).")).toBeVisible();
  await expect(page.getByText("No apps are connected.")).toBeVisible();

  // Its refresh token stopped working with the grant.
  await page.goto(`${rp}/rs256/check`);
  await expect(page.getByText("Refresh: refused (invalid_grant)")).toBeVisible();
});
