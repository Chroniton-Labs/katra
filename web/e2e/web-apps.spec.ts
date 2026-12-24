import { crc32, deflateSync } from "node:zlib";
import { enroll, expect, openAdvanced, test, unique } from "./fixtures";

// Admin's Apps, as Ada (an administrator): an application and a link, each
// added from the one list (which asks first whether it signs in with Katra
// or just opens a URL), each given an icon on its own page (refusals
// worded by the API's problem type, removing and uploading again), both
// found in the list by kind and name, then both tiles, with their icons,
// in Ada's Apps launcher. Ada, the access policy and what she makes, under
// names no other test uses, are this test's own.

/** A size×size PNG, drawn and encoded here: an RGBA gradient. */
function png(size: number): Buffer {
  const stride = size * 4 + 1;
  const raw = Buffer.alloc(stride * size);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const o = y * stride + 1 + x * 4;
      raw.set([0x2a, 0x7a, (x * 255) / size, 0xff], o);
    }
  }
  const chunk = (type: string, data: Buffer) => {
    const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
    const out = Buffer.alloc(4 + body.length + 4);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc32(body), 4 + body.length);
    return out;
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header.set([8, 6, 0, 0, 0], 8); // 8 bits a channel, RGBA, deflate, no filter method, not interlaced
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", header), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

const iconURL = /^\/icons\/[0-9a-f]{64}\.png$/;

test("Admin adds an application and a link from Apps, gives each an icon, and both are tiles in Apps", async ({ page, admin: api }) => {
  test.slow();
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  const policy = await api.post<{ name: string }>("access-policies", { name: unique("e2e-apps"), rules: [{ effect: "allow", everyone: true }] });
  const appName = unique("e2e-notes");
  const linkName = unique("e2e-printer");
  const category = `E2E ${appName}`;
  await enroll(page, (await api.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/admin");
  const admin = page.getByRole("navigation", { name: "Console" });
  const file = page.locator('input[type="file"]');

  // An application: it signs in with Katra.
  await admin.getByRole("list", { name: "Access" }).getByRole("link", { name: "Apps" }).click();
  await page.getByRole("link", { name: "Add an app" }).click();
  await expect(page.getByRole("radio", { name: /^Signs in with Katra/ })).toBeChecked();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "New application" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill(appName);
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("E2E Notes");
  await page.getByRole("textbox", { name: "Redirect URIs", exact: true }).fill("https://notes.example.com/callback");
  await page.getByRole("button", { name: /Access policy/ }).click();
  await page.getByRole("option", { name: policy.name }).click();
  await page.getByRole("button", { name: "Create the application" }).click();
  await expect(page.getByRole("heading", { name: "E2E Notes" })).toBeVisible();
  await page.getByRole("button", { name: "Done", exact: true }).click(); // its first secret

  // Its tile: where it goes, and its category.
  await page.getByRole("tab", { name: "Apps launcher" }).click();
  await page.getByRole("textbox", { name: "Launch URL", exact: true }).fill("https://notes.example.com/");
  await page.getByRole("textbox", { name: "Category", exact: true }).fill(category);
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Saved.", { exact: true })).toBeVisible();

  // Its icon: the limits before a file is chosen; refusals, worded by the
  // problem type; then one accepted, shown, and the record still saves.
  await expect(page.getByText("No icon: the tile shows the name's initials.")).toBeVisible();
  await expect(page.getByText("PNG or WebP (a still image), at most 256 KB, each side 16 to 1024 pixels.", { exact: false })).toBeVisible();
  await file.setInputFiles({ name: "notes.svg", mimeType: "image/svg+xml", buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>') });
  await expect(page.getByRole("alert")).toHaveText("Only PNG and WebP images can be used.");
  await file.setInputFiles({ name: "notes.png", mimeType: "image/png", buffer: png(8) });
  await expect(page.getByRole("alert")).toContainText("That image can't be used: 8x8 pixels");
  await file.setInputFiles({ name: "notes.png", mimeType: "image/png", buffer: png(64) });
  await expect(page.getByText("Saved the icon.")).toBeVisible();
  const appIcon = page.getByRole("img", { name: "The icon of E2E Notes" });
  await expect(appIcon).toHaveAttribute("src", iconURL);
  await expect.poll(() => appIcon.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(64);
  await expect(page.getByRole("button", { name: "Replace the icon" })).toBeVisible();
  await expect(page.locator(".app-header img")).toHaveAttribute("src", iconURL);
  // The upload moved the application's version on; the form saves over it.
  await page.getByRole("tab", { name: "Settings" }).click();
  await openAdvanced(page);
  await page.getByRole("textbox", { name: "Description", exact: true }).fill("Where notes are kept");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Saved.", { exact: true })).toBeVisible();

  // A link: it just opens a URL.
  await page.getByRole("navigation", { name: "Breadcrumbs" }).getByRole("link", { name: "Apps" }).click();
  await page.getByRole("link", { name: "Add an app" }).click();
  await page.getByText("Just opens a URL").click();
  await expect(page.getByRole("radio", { name: /^Just opens a URL/ })).toBeChecked();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "New link" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill(linkName);
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("E2E Printer");
  await page.getByRole("textbox", { name: "URL", exact: true }).fill("https://printer.example.com/");
  await page.getByRole("textbox", { name: "Category", exact: true }).fill(category);
  await expect(page.getByRole("radio", { name: /^Everyone/ })).toBeChecked();
  await page.getByRole("button", { name: "Create the link" }).click();
  await expect(page.getByRole("heading", { name: "E2E Printer" })).toBeVisible();

  // Its icon: uploaded, removed, and uploaded again.
  await file.setInputFiles({ name: "printer.png", mimeType: "image/png", buffer: png(48) });
  await expect(page.getByText("Saved the icon.")).toBeVisible();
  await page.getByRole("button", { name: "Remove the icon" }).click();
  await expect(page.getByText("Removed the icon. The tile shows the name's initials.")).toBeVisible();
  await expect(page.getByRole("img", { name: "The icon of E2E Printer" })).toHaveCount(0);
  await file.setInputFiles({ name: "printer.png", mimeType: "image/png", buffer: png(48) });
  await expect(page.getByRole("img", { name: "The icon of E2E Printer" })).toHaveAttribute("src", iconURL);

  // Both in the one list, each marked as what it is, found by kind and name.
  await page.getByRole("navigation", { name: "Breadcrumbs" }).getByRole("link", { name: "Apps" }).click();
  const list = page.getByRole("list", { name: "Apps" });
  const search = page.getByRole("searchbox", { name: "Name" });
  await search.fill(appName);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem")).toContainText("Application");
  await expect(list.locator("img")).toHaveAttribute("src", iconURL);
  await search.fill(linkName);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem")).toContainText("Link");
  await page.getByRole("button", { name: /Show/ }).click();
  await page.getByRole("option", { name: "Applications only" }).click();
  await expect(page.getByText("Nothing here matches.")).toBeVisible();
  await search.fill(appName);
  await list.getByRole("link", { name: "E2E Notes" }).click();
  await expect(page.getByRole("heading", { name: "E2E Notes" })).toBeVisible();

  // Both are tiles in Ada's Apps, with their icons.
  await page.goto("/console/");
  const tiles = page.getByRole("list", { name: category }).getByRole("link");
  await expect(tiles).toHaveCount(2);
  const notes = tiles.filter({ hasText: "E2E Notes" });
  const printer = tiles.filter({ hasText: "E2E Printer" });
  await expect(notes).toHaveAttribute("href", "https://notes.example.com/");
  await expect(printer).toHaveAttribute("href", "https://printer.example.com/");
  await expect(printer).toContainText("Doesn't sign in through Katra");
  for (const [tile, width] of [
    [notes, 64],
    [printer, 48],
  ] as const) {
    const img = tile.locator("img");
    await expect(img).toHaveAttribute("src", iconURL);
    await expect.poll(() => img.evaluate((i: HTMLImageElement) => i.naturalWidth)).toBe(width);
  }
  expect(violations).toEqual([]);
});
