import { addAuthenticator, preferPasskeyButton } from "../conformance/katra";
import { enroll, expect, openTab, test, unique } from "./fixtures";

// Admin's people pages, as Ada (an administrator): a group and its members,
// an invitation into it whose link is shown once, the new person enrolling,
// then ending her session, disabling and enabling her, granting and revoking
// a role, and an edit that meets a change made underneath it. Ada, Grace and
// the group are this test's own.

test("Admin manages people, invitations, groups and roles", async ({ page, browser, admin: api }) => {
  test.slow();
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  const ada = await api.invite("Ada Lovelace", { role: "admin" });
  const graceName = unique("grace");
  await enroll(page, ada.link);
  await page.goto("/console/admin");
  await expect(page.getByRole("heading", { name: "Admin" })).toBeVisible();
  await expect(page.getByText("Your roles: Administrator.")).toBeVisible();
  const admin = page.getByRole("navigation", { name: "Console" });

  // A group, with Ada in it.
  await admin.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("link", { name: "New group" }).click();
  await page.getByRole("textbox", { name: "Name" }).fill("e2e-family");
  await page.getByRole("textbox", { name: "Description" }).fill("The family");
  await page.getByRole("button", { name: "Create the group" }).click();
  await expect(page.getByRole("heading", { name: "e2e-family" })).toBeVisible();
  await page.getByRole("combobox", { name: "Add a member" }).fill(ada.username);
  await page.getByRole("option", { name: /Ada Lovelace/ }).filter({ hasText: ada.username }).click();
  await expect(page.getByText("Added Ada Lovelace.")).toBeVisible();
  const members = page.getByRole("list", { name: "Members" }).getByRole("listitem");
  await expect(members).toHaveCount(1);
  await expect(members.first()).toContainText("Ada Lovelace");

  // An invitation for Grace into the group: its link appears once.
  await admin.getByRole("link", { name: "Invitations" }).click();
  await page.getByRole("link", { name: "New invitation" }).click();
  await expect(page.getByRole("radio", { name: /Enroll someone new/ })).toBeChecked();
  await page.getByRole("textbox", { name: "Username" }).fill(graceName);
  await page.getByRole("textbox", { name: "Display name" }).fill("Grace Hopper");
  await page.getByRole("textbox", { name: "Email" }).fill("grace@example.com");
  await page.getByRole("combobox", { name: "Groups to join" }).fill("e2e-fam");
  await page.getByRole("option", { name: /e2e-family/ }).click();
  await expect(page.getByRole("list", { name: "Groups they'll join" })).toContainText("e2e-family");
  await page.getByRole("button", { name: "Create the invitation" }).click();
  await expect(page.getByRole("heading", { name: "Invitation created" })).toBeVisible();
  await expect(page.getByText("This is the only time the link is shown.", { exact: false })).toBeVisible();
  const link = (await page.getByLabel("One-time link").textContent()) ?? "";
  expect(link).toMatch(/\/login\/invite#[A-Za-z0-9_-]+$/);
  // The link was not copied, so leaving asks first.
  page.once("dialog", (d) => void d.accept());
  await page.locator("#main").getByRole("link", { name: "Invitations", exact: true }).click();
  const invitations = page.getByRole("list", { name: "Invitations" }).getByRole("listitem");
  await expect(invitations.filter({ hasText: "Grace Hopper" })).toContainText("Pending");
  await expect(page.getByText(link)).toHaveCount(0);

  // Grace enrolls in another browser, joining the group, and signs in.
  const other = await browser.newContext();
  try {
    const grace = await other.newPage();
    await addAuthenticator(grace);
    await preferPasskeyButton(grace);
    await grace.goto(link);
    await grace.getByRole("button", { name: "Create a passkey" }).click();
    await expect(grace.getByRole("heading", { name: "You're all set" })).toBeVisible();
    await grace.goto("/console/");
    await expect(grace.getByRole("heading", { name: "Hello, Grace Hopper" })).toBeVisible();

    // Ada finds her, sees her session and ends it: Grace must sign in again.
    await admin.getByRole("link", { name: "People" }).click();
    // Any part of a name finds her, whatever its case.
    await page.getByRole("searchbox", { name: "Name, username or email address" }).fill("HOPPER");
    await page.getByRole("link", { name: "Grace Hopper" }).click();
    await expect(page.getByRole("heading", { name: "Grace Hopper" })).toBeVisible();
    await expect(page.getByText("Active: they can sign in.")).toBeVisible();
    await openTab(page, "Where they're signed in");
    const sessions = page.getByRole("list", { name: "Where they're signed in" }).getByRole("listitem");
    await expect(sessions).toHaveCount(1);
    await sessions.first().getByRole("button", { name: /^Sign out / }).click();
    await expect(page.getByText("Signed out that session.")).toBeVisible();
    await expect(page.getByText("They're not signed in anywhere.")).toBeVisible();
    await grace.goto("/console/");
    await expect(grace.getByRole("heading", { name: "Sign in" })).toBeVisible();
  } finally {
    await other.close();
  }

  // She is in the group, beside Ada.
  await admin.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("link", { name: "e2e-family" }).click();
  await expect(members).toHaveCount(2);
  await expect(page.getByRole("list", { name: "Members" })).toContainText("Grace Hopper");
  await page.getByRole("list", { name: "Members" }).getByRole("link", { name: "Grace Hopper" }).click();
  await expect(page.getByRole("heading", { name: "Grace Hopper" })).toBeVisible();
  const personURL = page.url();
  const graceID = new URL(personURL).pathname.split("/").at(-1)!;

  // Disable, then enable her.
  await page.getByRole("button", { name: "Disable", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disable Grace Hopper?" });
  await dialog.getByRole("button", { name: "Disable", exact: true }).click();
  await expect(page.getByText("Disabled. They've been signed out everywhere.")).toBeVisible();
  await expect(page.getByText("Disabled: they can't sign in.")).toBeVisible();
  await page.getByRole("button", { name: "Enable", exact: true }).click();
  await expect(page.getByText("Enabled. They can sign in again.")).toBeVisible();
  await expect(page.getByText("Active: they can sign in.")).toBeVisible();

  // Grant her Auditor, then revoke it.
  await admin.getByRole("link", { name: "Roles" }).click();
  await page.getByRole("combobox", { name: "To" }).fill(graceName);
  await page.getByRole("option", { name: /Grace Hopper/ }).click();
  // React Aria's radio is a visually hidden input inside its label: press the label.
  await page.getByRole("radiogroup", { name: "Role" }).getByText("Auditor", { exact: true }).click();
  await expect(page.getByRole("radio", { name: "Auditor" })).toBeChecked();
  await page.getByRole("button", { name: "Grant", exact: true }).click();
  await expect(page.getByText("Granted Auditor to Grace Hopper.")).toBeVisible();
  const bindings = page.getByRole("list", { name: "Who holds a role" }).getByRole("listitem");
  await expect(bindings.filter({ hasText: "Grace Hopper" })).toContainText("Auditor");
  await page.getByRole("button", { name: "Revoke Auditor from Grace Hopper" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(page.getByText("Revoked Auditor from Grace Hopper.")).toBeVisible();
  await expect(bindings.filter({ hasText: "Grace Hopper" })).toHaveCount(0);

  // An edit that meets a change made meanwhile is not saved over it: the
  // page shows the person as she now is.
  await page.goto(personURL);
  const displayName = page.getByRole("textbox", { name: "Display name" });
  await expect(displayName).toHaveValue("Grace Hopper");
  await displayName.fill("Grace B. Hopper");
  const changed = await api.fetch(`users/${graceID}`, {
    method: "PATCH",
    headers: { "If-Match": "*", "Content-Type": "application/merge-patch+json" },
    data: JSON.stringify({ display_name: "Amazing Grace" }),
  });
  expect(changed.status()).toBe(200);
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText(/^Someone else changed this while you were editing/)).toBeVisible();
  await expect(displayName).toHaveValue("Amazing Grace");
  await displayName.fill("Grace B. Hopper");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Grace B. Hopper" })).toBeVisible();
  expect(violations).toEqual([]);
});
