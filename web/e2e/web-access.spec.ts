import { enroll, expect, openTab, test, unique } from "./fixtures";

// What a person can open and why, and what a group unlocks, each on one page.
test("a person's page says what they can open and why, and a group's what it unlocks", async ({ page, admin }) => {
  const p = unique("acc");
  const eng = await admin.post("groups", { name: `${p}-eng` });
  const grace = await admin.invite("Grace Access");
  await admin.fetch(`groups/${eng.id}/members`, { method: "POST", data: { type: "user", id: grace.id } });
  const policy = await admin.post("access-policies", {
    name: `${p}-policy`,
    rules: [{ effect: "allow", groups: [eng.id], assurance: "passkey" }],
  });
  const app = { type: "spa", redirect_uris: ["https://app.example.com/cb"] };
  await admin.post("applications", { ...app, name: `${p}-wiki`, display_name: `${p} Wiki`, access_policy_id: policy.id });
  await admin.post("applications", { ...app, name: `${p}-shut`, display_name: `${p} Shut` });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);

  await page.goto(`/console/admin/people/${grace.id}#access`);
  const open = page.getByRole("list", { name: "Apps they can open" });
  await expect(open.getByRole("listitem").filter({ hasText: `${p} Wiki` })).toContainText(`Rule 1 allows ${p}-eng; needs a passkey`);
  await expect(page.getByText("They aren't active")).toBeVisible();
  await page.getByText(/apps? they can't open$/).click();
  await expect(page.getByRole("listitem").filter({ hasText: `${p} Shut` })).toContainText("no access policy");
  await openTab(page, "Groups");
  await expect(page).toHaveURL(/#groups$/);
  // The skip link doesn't lose the part shown.
  await page.locator(".skip-link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#groups$/);
  await page.getByRole("list", { name: "Groups", exact: true }).last().getByRole("link", { name: `${p}-eng` }).click();

  await expect(page.getByRole("heading", { name: "What it unlocks" })).toBeVisible();
  await expect(page.getByRole("region", { name: "What it unlocks" })).toContainText(`${p} Wiki`);
  await expect(page.getByRole("region", { name: "What it unlocks" })).not.toContainText(`${p} Shut`);
});

test("an administrator's checklist links to each first step, and can be put away", async ({ page, admin }) => {
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/admin");
  const started = page.getByRole("region", { name: "Getting started" });
  await expect(started.getByRole("listitem").filter({ hasText: "Add a backup passkey" })).toContainText("To do");
  await started.getByRole("link", { name: "Add a backup passkey" }).click();
  await expect(page.getByRole("tab", { name: "Sign-in methods" })).toHaveAttribute("aria-selected", "true");
  await page.goBack();
  await started.getByRole("button", { name: "Put this list away" }).click();
  await expect(started).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { name: "What's here" })).toBeVisible();
  await expect(started).toHaveCount(0);
  await page.getByRole("button", { name: "Bring it back" }).click();
  await expect(started).toBeVisible();
});
