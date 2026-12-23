import { enroll, expect, openAdvanced, test, unique } from "./fixtures";

// Connecting an application, as Ada (an administrator). One is added in the
// console and its client ID and first secret copied into the test relying
// party, which signs her in with them. Others start with only a name, and go
// through their page's warnings, refusals, save bar and header menu, one part
// to a test: together they outlast a test's 30 seconds in CI. Ada and what
// she makes, under names no other test uses, are each test's own.

const rp = process.env.KATRATEST_E2E_RP ?? "";

test("an application added in the console signs people in with the secret it showed", async ({ page, context, admin }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const copied = () => page.evaluate(() => navigator.clipboard.readText());
  const policy = await admin.post<{ name: string }>("access-policies", { name: unique("e2e-connect"), rules: [{ effect: "allow", everyone: true }] });
  const ada = await admin.invite("Ada Lovelace", { role: "admin" });
  const app = unique("e2e-connected");
  await enroll(page, ada.link);

  await page.goto("/console/admin/applications/new");
  // The name is made from the display name.
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill(app.replaceAll("-", " ").toUpperCase());
  await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveValue(app);
  await page.getByRole("textbox", { name: "Redirect URIs", exact: true }).fill(`${rp}/${app}/callback`);
  await page.getByRole("button", { name: /Access policy/ }).click();
  await page.getByRole("option", { name: policy.name }).click();
  await page.getByRole("button", { name: "Create the application" }).click();

  const shown = page.getByLabel("Client secret", { exact: true });
  await expect(shown).toHaveText(/^katra_cs_[A-Za-z0-9_-]+$/);
  await expect(page.getByText("No one can sign in")).toHaveCount(0);
  await page.getByRole("button", { name: "Copy secret" }).click();
  await expect(page.getByRole("status").filter({ hasText: /^Copied$/ })).toHaveCount(1);
  const client_secret = await copied();
  expect(client_secret).toBe(await shown.textContent());
  await page.getByRole("button", { name: "Copy Client ID" }).click();
  await expect.poll(copied).not.toBe(client_secret);
  const client_id = await copied();

  // Shown once: neither Done nor a reload brings it back.
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await page.reload();
  await expect(page.getByRole("list", { name: "Credentials" }).getByRole("listitem")).toHaveCount(1);
  await expect(page.getByText(client_secret)).toHaveCount(0);

  const added = await page.request.post(`${rp}/${app}/client`, { form: { client_id, client_secret } });
  expect(added.status()).toBe(204);
  await page.goto(`${rp}/${app}/`);
  await page.getByRole("link", { name: "Sign in with Katra" }).click();
  await expect(page.getByText(`Signed in as Ada Lovelace (${ada.username})`)).toBeVisible();
  await expect(page.getByRole("list", { name: "Checks" }).getByRole("listitem").first()).toHaveText(/^ID token signed with ML-DSA-65/);
});

test("an application's page says who its policy lets sign in", async ({ page, admin }) => {
  const group = await admin.post<{ id: string; name: string }>("groups", { name: unique("e2e-guests") });
  const closed = await admin.post<{ id: string; name: string }>("access-policies", { name: unique("e2e-closed"), rules: [{ effect: "deny", everyone: true }] });
  const open = await admin.post<{ name: string }>("access-policies", {
    name: unique("e2e-open"),
    rules: [
      { effect: "deny", groups: [group.id] },
      { effect: "allow", everyone: true, assurance: "passkey", max_age: 3600 },
    ],
  });
  const app = await admin.post("applications", {
    name: unique("e2e-preview"),
    type: "web",
    redirect_uris: ["https://preview.example.com/callback"],
    access_policy_id: closed.id,
  });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto(`/console/admin/applications/${app.id}`);

  // Its policy denies everyone, so the header warns although it has one.
  await expect(page.getByText("No one can sign in")).toBeVisible();
  await page.getByRole("tab", { name: "Who may sign in" }).click();
  await expect(page.getByText("This policy lets no one sign in.")).toBeVisible();

  // Another is previewed as soon as it is chosen, and counts once saved.
  await page.getByRole("button", { name: /Access policy/ }).click();
  await page.getByRole("option", { name: open.name }).click();
  const rules = page.getByRole("list", { name: "Who this policy lets sign in" }).getByRole("listitem");
  await expect(rules).toHaveText([
    new RegExp(`^Deny${group.name}$`),
    /^AllowEveryone elseSign-in required: PasskeySigned in within the last 60 minutes$/,
  ]);
  await expect(page.getByText("This policy lets no one sign in.")).toHaveCount(0);
  await expect(page.getByText("No one can sign in")).toBeVisible();
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("No one can sign in")).toHaveCount(0);
});

test("an application's page warns that nobody can sign in, and shows a rotated secret once", async ({ page, admin }) => {
  const app = unique("e2e-later");
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/admin/applications/new");
  await page.getByRole("textbox", { name: "Name", exact: true }).fill(app);
  await page.getByRole("button", { name: "Create the application" }).click();
  await page.getByRole("button", { name: "Done", exact: true }).click(); // its first secret

  // With neither a policy nor a redirect URI, nobody can sign in, and each tab says why.
  await expect(page.getByText("No one can sign in")).toBeVisible();
  await page.getByRole("tab", { name: "Who may sign in" }).click();
  await expect(page.getByText("No access policy is set, so nobody can sign in.", { exact: false })).toBeVisible();
  await page.getByRole("tab", { name: "Settings" }).click();
  await expect(page.getByText("No redirect URI is set, so nobody can sign in.", { exact: false })).toBeVisible();

  // Making a secret does not save what is typed on another tab.
  const unsaved = page.getByRole("region", { name: "You have unsaved changes." });
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("Later");
  await page.getByRole("tab", { name: "Overview" }).click();
  await page.getByRole("button", { name: "Rotate the secret" }).click();
  const rotated = page.getByLabel("Client secret", { exact: true });
  await expect(rotated).toHaveText(/^katra_cs_/);
  const secret = (await rotated.textContent()) ?? "";
  await expect(unsaved).toBeVisible();
  await expect(page.getByRole("heading", { name: app })).toBeVisible();
  // It is shown once, so leaving the tab must not lose it.
  await page.getByRole("tab", { name: "Settings" }).click();
  await expect(rotated).toBeHidden();
  await page.getByRole("tab", { name: "Overview" }).click();
  await expect(rotated).toHaveText(secret);
  await page.getByRole("button", { name: "Done", exact: true }).click();
});

test("an application's page refuses what cannot be saved", async ({ page, admin }) => {
  const app = unique("e2e-refused");
  const { id } = await admin.post("applications", { name: app, type: "web" });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto(`/console/admin/applications/${id}`);

  // A cleared name is refused, not made up from the display name.
  await page.getByRole("tab", { name: "Settings" }).click();
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("Refused");
  const name = page.getByRole("textbox", { name: "Name", exact: true });
  await name.fill("");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Enter a name.")).toBeVisible();
  await name.fill(app);

  // A refused Advanced setting is brought forward: its tab, and the section, open.
  await openAdvanced(page);
  const lifetime = page.getByRole("textbox", { name: "Access token lifetime (minutes)" });
  await lifetime.fill("0");
  await page.getByRole("tab", { name: "Overview" }).click();
  for (let refusal = 0; refusal < 2; refusal++) {
    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(page.getByRole("tab", { name: "Settings" })).toHaveAttribute("aria-selected", "true");
    await expect(lifetime).toBeVisible();
    await expect(page.getByText("Enter a number greater than zero.")).toBeVisible();
    await page.locator("summary", { hasText: /^Advanced/ }).click();
    await expect(lifetime).toBeHidden();
    await page.getByRole("tab", { name: "Overview" }).click();
  }
  await page.getByRole("tab", { name: "Settings" }).click();
  await openAdvanced(page);
  await lifetime.fill("10");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { name: "Refused" })).toBeVisible();
  await expect(page.getByRole("region", { name: "You have unsaved changes." })).toHaveCount(0);
});

test("an application's page saves, disables and enables", async ({ page, admin }) => {
  const { id } = await admin.post("applications", { name: unique("e2e-later"), type: "web" });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto(`/console/admin/applications/${id}`);

  // Disabling waits for unsaved changes, and a later save keeps it.
  const unsaved = page.getByRole("region", { name: "You have unsaved changes." });
  await page.getByRole("tab", { name: "Settings" }).click();
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("Later");
  const menu = page.getByRole("button", { name: "Actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Disable" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { name: "Later" })).toBeVisible();
  await expect(unsaved).toHaveCount(0);
  // Typing what is already saved is nothing to save, and leaves nothing unsaved.
  await page.getByRole("textbox", { name: "Redirect URIs", exact: true }).fill("\n");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(unsaved).toHaveCount(0);

  // Someone else changes it: disabling is refused, reads it again, and then works.
  await admin.patch(`applications/${id}`, { category: "Elsewhere" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Disable" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Category", { exact: true })).toHaveValue("Elsewhere");
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();
  await menu.click();
  await page.getByRole("menuitem", { name: "Disable" }).click();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("Later still");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { name: "Later still" })).toBeVisible();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await menu.click();
  await page.getByRole("menuitem", { name: "Enable" }).click();
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();
});

test("deleting an application asks for its name", async ({ page, admin }) => {
  const app = unique("e2e-deleted");
  const { id } = await admin.post("applications", { name: app, type: "web" });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto(`/console/admin/applications/${id}`);
  await page.getByRole("button", { name: "Actions" }).click();
  await page.getByRole("menuitem", { name: "Delete…" }).click();
  const dialog = page.getByRole("alertdialog");
  const confirm = dialog.getByRole("button", { name: "Delete this application" });
  await expect(confirm).toBeDisabled();
  await dialog.getByRole("textbox").fill(app);
  await confirm.click();
  await expect(page).toHaveURL(/\/console\/admin\/apps$/);
  await page.getByRole("searchbox", { name: "Name" }).fill(app);
  await expect(page.getByText("Nothing here matches.")).toBeVisible();
});
