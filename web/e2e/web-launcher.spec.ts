import type { Locator } from "@playwright/test";
import { enroll, expect, test, unique } from "./fixtures";

// Apps, the console's landing page: the relying party's applications and a
// link to it (registered by TestE2E in web/e2e_test.go, under the category
// "Test") as tiles for Ada, searchable, opening where they point. Other
// tests add tiles of their own, only under other categories.

const rp = process.env.KATRATEST_E2E_RP ?? "";

test("Apps shows Ada's tiles, filters them and opens a link", async ({ page, admin }) => {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await enroll(page, (await admin.invite("Ada Lovelace")).link);
  await page.goto("/console/");
  await expect(page.getByRole("heading", { name: "Hello, Ada Lovelace" })).toBeVisible();

  const tiles = page.getByRole("list", { name: "Test" }).getByRole("link");
  await expect(tiles).toHaveCount(3);
  const rs256 = tiles.filter({ hasText: "Test RP (RS256)" });
  await expect(rs256).toHaveAttribute("href", `${rp}/rs256/`);
  await expect(rs256).not.toContainText("Doesn't sign in through Katra");
  // A tile with no icon shows initials; the link's icon comes from Katra.
  await expect(rs256.locator(".tile-initials")).toHaveText("TR");
  const docs = tiles.filter({ hasText: "Test RP docs" });
  await expect(docs).toContainText("Doesn't sign in through Katra");
  const icon = docs.locator("img");
  await expect(icon).toHaveAttribute("src", /^\/icons\/[0-9a-f]{64}\.png$/);
  await expect.poll(() => icon.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(64);
  // The console itself is not a tile.
  await expect(page.getByRole("link", { name: /Katra console/ })).toHaveCount(1);

  // "/" focuses search; typing filters.
  await page.getByRole("heading", { name: "Hello, Ada Lovelace" }).click();
  await page.keyboard.press("/");
  const search = page.getByRole("searchbox", { name: "Search apps" });
  await expect(search).toBeFocused();
  await page.keyboard.type("ml-dsa");
  await expect(tiles).toHaveText([/Test RP \(ML-DSA-65\)/]);
  await search.fill("nothing like this");
  await expect(page.getByText("Nothing matches “nothing like this”.")).toBeVisible();
  await search.fill("relying party works");
  await expect(tiles).toHaveCount(1);

  // After a sign-in, the application's tile says so.
  await page.goto(`${rp}/rs256/login`);
  await expect(page.getByText(/^Signed in as Ada Lovelace/)).toBeVisible();
  await page.goto("/console/");
  await expect(rs256).toContainText("Used just now");

  // A tile is a plain link: it opens in this tab.
  await docs.click();
  await expect(page.getByRole("heading", { name: "Test RP (RS256)" })).toBeVisible();
  expect(page.url()).toBe(`${rp}/rs256/`);
  expect(violations).toEqual([]);
});

test("Ada pins apps, reorders them every way, and finds them so in another browser", async ({ page, admin, browser }) => {
  // Tiles only this Ada sees, beside the shared ones that come and go.
  const ada = await admin.invite("Ada Lovelace");
  const group = await admin.post("groups", { name: unique("e2e-pins") });
  const joined = await admin.fetch(`groups/${group.id}/members`, { method: "POST", data: { type: "user", id: ada.id } });
  expect(joined.status()).toBe(204);
  const category = unique("Pins");
  const link = (name: string) => admin.post<{ id: string }>("links", { name: unique("e2e-pin"), display_name: name, url: "https://pin.example.com/", category, audience: { groups: [group.id] } });
  for (const name of ["Pin A", "Pin B", "Pin C"]) await link(name);
  await enroll(page, ada.link);
  await page.goto("/console/");
  const pinned = page.getByRole("grid", { name: "Pinned" }).getByRole("row");
  const option = async (tile: string, name: string) => {
    await page.getByRole("button", { name: `Options for ${tile}` }).click();
    await page.getByRole("menuitem", { name, exact: true }).click();
  };
  const saved = () => page.waitForResponse((r) => r.url().endsWith("/me/launcher") && r.request().method() === "PUT" && r.ok());

  // To a button in a pinned tile with the keyboard: the grid sends focus set by a script to the row.
  const tabTo = async (tile: string, button: Locator) => {
    await pinned.filter({ hasText: tile }).focus();
    await expect(async () => {
      await page.keyboard.press("Tab");
      await expect(button).toBeFocused({ timeout: 200 });
    }).toPass();
  };

  await expect(pinned).toHaveCount(0);
  for (const name of ["Pin A", "Pin B", "Pin C"]) {
    const done = saved();
    await option(name, "Pin");
    await done;
  }
  await expect(pinned).toHaveText([/Pin A/, /Pin B/, /Pin C/]);
  // A pinned tile is not shown twice, and nobody without a role is offered Manage.
  await expect(page.getByRole("link", { name: /Pin A/ })).toHaveCount(1);
  await page.getByRole("button", { name: "Options for Pin A" }).click();
  await expect(page.getByRole("menuitem")).toHaveText(["Unpin", "Move later", "Open in a new tab", "Copy link"]);
  await page.keyboard.press("Escape");

  // Pinning by keyboard: focus stays with the tile, and it is said while searching too.
  await page.getByRole("searchbox", { name: "Search apps" }).fill("pin b");
  let done = saved();
  await tabTo("Pin B", page.getByRole("button", { name: "Options for Pin B" }));
  await page.keyboard.press("Enter");
  await page.getByRole("menuitem", { name: "Unpin" }).press("Enter");
  await done;
  await expect(page.getByRole("status").filter({ hasText: "Unpinned Pin B." })).toBeVisible();
  await expect(page.getByRole("button", { name: "Options for Pin B" })).toBeFocused();
  // Leaving at once loses nothing.
  await page.keyboard.press("Enter");
  await page.getByRole("menuitem", { name: "Pin", exact: true }).press("Enter");
  await page.getByRole("link", { name: "My account" }).click();
  await page.getByRole("list", { name: "Me" }).getByRole("link", { name: "Apps" }).click();
  await expect(pinned).toHaveText([/Pin A/, /Pin C/, /Pin B/]);
  done = saved();
  await option("Pin C", "Move later");
  await done;

  // From the menu, announced.
  done = saved();
  await option("Pin C", "Move earlier");
  await done;
  await expect(pinned).toHaveText([/Pin A/, /Pin C/, /Pin B/]);
  await expect(page.getByText("Pin C is now 2 of 3.")).toBeAttached();

  // With the keyboard alone: pick the handle up, choose a place, drop.
  done = saved();
  const handleB = page.getByRole("button", { name: "Move Pin B" });
  await tabTo("Pin B", handleB);
  await page.keyboard.press("Enter");
  // The places to drop are focused one by one; the arrow keys go through them.
  const place = () => page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");
  await expect.poll(place).toMatch(/^Insert/);
  await expect(async () => {
    if ((await place()) !== "Insert before Pin A") await page.keyboard.press("ArrowLeft");
    expect(await place()).toBe("Insert before Pin A");
  }).toPass();
  await page.keyboard.press("Enter");
  await done;
  await expect(pinned).toHaveText([/Pin B/, /Pin A/, /Pin C/]);

  // With the mouse.
  done = saved();
  const handle = (await page.getByRole("button", { name: "Move Pin C" }).boundingBox())!;
  const first = (await pinned.first().boundingBox())!;
  await page.mouse.move(handle.x + handle.width / 2, handle.y + handle.height / 2);
  await page.mouse.down();
  await page.mouse.move(handle.x - 20, handle.y + 30, { steps: 5 });
  await page.mouse.move(first.x + 4, first.y + first.height / 2, { steps: 10 });
  await page.mouse.up();
  await done;
  await expect(pinned).toHaveText([/Pin C/, /Pin B/, /Pin A/]);

  done = saved();
  await option("Pin B", "Unpin");
  await done;
  await expect(pinned).toHaveText([/Pin C/, /Pin A/]);

  // Signed in on another browser, by a recovery link: the same pins, in the same order.
  const context = await browser.newContext({ baseURL: new URL(page.url()).origin });
  const other = await context.newPage();
  await enroll(other, await admin.recoveryLink(ada));
  await other.goto("/console/");
  await expect(other.getByRole("grid", { name: "Pinned" }).getByRole("row")).toHaveText([/Pin C/, /Pin A/]);
  // Narrowing keeps their order, and offers no moving.
  await other.getByRole("searchbox", { name: "Search apps" }).fill("pin");
  await expect(other.getByRole("button", { name: /^Move / })).toHaveCount(0);
  await context.close();
});
