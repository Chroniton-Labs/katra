import { expect, test } from "@playwright/test";
import { enroll } from "./ada";

// Apps, the console's landing page: the relying party's applications and a
// link to it (registered by TestE2E in web/e2e_test.go, under the category
// "Test") as tiles for Ada, searchable, opening where they point. Named to
// run after login.spec.ts, which makes Ada the owner.
test.describe.configure({ mode: "serial" });

const rp = process.env.KATRATEST_E2E_RP ?? "";

test("Apps shows Ada's tiles, filters them and opens a link", async ({ page }) => {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await enroll(page);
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

  // A tile is a plain link: it opens in this tab.
  await docs.click();
  await expect(page.getByRole("link", { name: "Sign in with Katra" })).toBeVisible();
  expect(page.url()).toBe(`${rp}/rs256/`);
  expect(violations).toEqual([]);
});
