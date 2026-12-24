import { enroll, expect, tableRows, test, unique } from "./fixtures";

// Getting around the console: the command palette and, on a phone, the
// one-row bar and its drawer. Each test's people are its own.

test("the palette finds pages, actions and people by part of a name", async ({ page, admin }) => {
  const surname = unique("Murrayfield");
  const kath = await admin.invite(`Kath ${surname}`);
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();

  const palette = page.getByRole("dialog", { name: "Search or jump to" });
  const input = palette.getByRole("searchbox");
  await page.keyboard.press("Control+k");
  await expect(input).toBeFocused();
  await page.keyboard.type(surname.slice(3).toUpperCase());
  await expect(palette.getByRole("menuitem")).toHaveText([/^Kath .*Person$/]);
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/console/admin/people/${kath.id}$`));
  await expect(page.getByRole("heading", { name: `Kath ${surname}` })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Breadcrumbs" }).getByRole("listitem")).toHaveText(["People", `Kath ${surname}`]);

  await page.getByRole("button", { name: "Search or jump to…" }).click();
  await input.fill("audit");
  await palette.getByRole("menuitem", { name: /^Audit log/ }).click();
  await expect(page.getByRole("heading", { name: "Audit log", exact: true })).toBeFocused();
  await page.keyboard.press("Control+k");
  await input.fill("invite some");
  await palette.getByRole("menuitem", { name: "Invite someone" }).click();
  await expect(page).toHaveURL(/\/admin\/invitations\/new$/);
  await page.keyboard.press("Control+k");
  await input.fill("nothing like this");
  await expect(palette.getByRole("status")).toHaveText("Nothing matches “nothing like this”.");
  await page.keyboard.press("Escape");
  await expect(palette).toHaveCount(0);
});

test("on a phone every page is two taps away and shows its heading at once", async ({ page, admin }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/");
  for (const name of ["People", "Audit log", "Settings", "My account"]) {
    await page.getByRole("button", { name: "Menu" }).click();
    const drawer = page.getByRole("dialog", { name: "Menu" });
    await drawer.getByRole("link", { name }).click();
    await expect(drawer).toHaveCount(0);
    const heading = page.getByRole("heading", { name, exact: true, level: 1 });
    await expect(heading).toBeInViewport();
    await expect(heading).toBeFocused();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${name} fits`).toBe(true);
  }
});

test("someone without a role finds only their own pages", async ({ page, admin }) => {
  await enroll(page, (await admin.invite("Lin Member")).link);
  await page.goto("/console/");
  await expect(page.getByRole("navigation", { name: "Console" }).getByRole("link")).toHaveText(["Apps", "My account"]);
  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog", { name: "Search or jump to" });
  await expect(palette.getByRole("menuitem")).toHaveText([/^Apps/, /^My account/]);
});

test("leaving asks before losing what was typed, and tables sort, act and become cards", async ({ page, admin }) => {
  const prefix = unique("tbl");
  const group = await admin.post<{ id: string }>("groups", { name: `${prefix}-crew` });
  for (const n of ["b", "a"]) await admin.post("service-accounts", { name: `${prefix}-${n}` });
  const kath = await admin.invite("Kath Table");
  await admin.fetch(`groups/${group.id}/members`, { method: "POST", data: { type: "user", id: kath.id } });
  await enroll(page, (await admin.invite("Ada Lovelace", { role: "admin" })).link);

  // Typing, then going elsewhere: staying keeps it, agreeing goes.
  await page.goto("/console/admin/groups/new");
  const name = page.getByRole("textbox", { name: "Name", exact: true });
  await name.fill("half-typed");
  page.once("dialog", (d) => void d.dismiss());
  await page.getByRole("link", { name: "Settings" }).click();
  await expect(name).toHaveValue("half-typed");
  page.once("dialog", (d) => void d.accept());
  await page.getByRole("link", { name: "Service accounts" }).click();

  const accounts = tableRows(page, "Service accounts");
  await page.getByRole("searchbox", { name: "Name or description" }).fill(prefix);
  await expect(accounts).toHaveText([new RegExp(`${prefix}-b`), new RegExp(`${prefix}-a`)]);
  await page.getByRole("columnheader", { name: "Name" }).click();
  await expect(page.getByRole("columnheader", { name: "Name" })).toHaveAttribute("aria-sort", "ascending");
  await expect(accounts).toHaveText([new RegExp(`${prefix}-a`), new RegExp(`${prefix}-b`)]);
  const act = async (row: string, action: string) => {
    await page.getByRole("button", { name: `Actions for ${row}` }).click();
    await page.getByRole("menuitem", { name: action }).click();
  };
  await act(`${prefix}-a`, "Disable");
  await page.getByRole("alertdialog").getByRole("button", { name: "Disable" }).click();
  await expect(accounts.filter({ hasText: `${prefix}-a` })).toContainText("Disabled");
  await act(`${prefix}-a`, "Enable");
  await expect(accounts.filter({ hasText: `${prefix}-a` })).not.toContainText("Disabled");
  await act(`${prefix}-b`, "Delete…");
  const dialog = page.getByRole("alertdialog");
  await dialog.getByRole("textbox").fill(`${prefix}-b`);
  await dialog.getByRole("button", { name: "Delete this service account" }).click();
  await expect(accounts).toHaveCount(1);

  // People show their groups; on a phone each is a card that fits.
  await page.getByRole("link", { name: "People" }).click();
  await page.getByRole("searchbox").fill(kath.username);
  await expect(tableRows(page, "People")).toHaveText([new RegExp(`Kath Table.*${prefix}-crew.*–`)]);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("button", { name: `Actions for ${kath.username}` })).toBeInViewport();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.goto("/console/admin/apps");
  await page.getByRole("button", { name: /Sort by/ }).click();
  await page.getByRole("option", { name: "Name, descending" }).click();
  await expect(page.getByRole("columnheader", { name: "Name" })).toHaveAttribute("aria-sort", "descending");

  // A one-time link survives everything but agreeing to lose it.
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/console/admin/invitations/new");
  await page.getByRole("textbox", { name: "Username" }).fill(unique("once"));
  await page.locator(".skip-link").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#main$/);
  await expect(page.getByRole("textbox", { name: "Username" })).not.toHaveValue("");
  await page.getByRole("button", { name: "Create the invitation" }).click();
  await expect(page.getByRole("button", { name: "Copy link" })).toBeVisible();
  const again = async (agree: boolean) => {
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").getByRole("searchbox").fill("invite");
    const asked = page.waitForEvent("dialog").then((d) => (agree ? d.accept() : d.dismiss()));
    await page.getByRole("option", { name: "Invite someone" }).or(page.getByRole("menuitem", { name: "Invite someone" })).click();
    await asked;
  };
  await again(false);
  await expect(page.getByRole("button", { name: "Copy link" })).toBeVisible();
  page.once("dialog", (d) => void d.dismiss());
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Copy link" })).toBeVisible();
  await again(true);
  await expect(page.getByRole("textbox", { name: "Username" })).toHaveValue("");
});
