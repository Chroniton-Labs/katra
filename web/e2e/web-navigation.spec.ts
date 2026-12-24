import { enroll, expect, test, unique } from "./fixtures";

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
