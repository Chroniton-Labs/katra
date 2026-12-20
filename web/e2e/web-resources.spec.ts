import { crc32, deflateSync } from "node:zlib";
import type { Page } from "@playwright/test";
import { enroll, expect, test } from "./fixtures";

// Admin's application pages, as Ada (an administrator): an access policy, a
// web application using it that signs with ML-DSA-65, its secret created
// and rotated (each shown once), an uploaded icon on a new link that then
// appears in Apps, a service account and its secret, and the console's own
// application shown read-only, not changed. Ada and what she makes, under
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

/** Ticks a React Aria checkbox or radio: its input is visually hidden inside its label, so press the label. */
async function choose(page: Page, label: string) {
  await page.getByText(label, { exact: true }).click();
}

test("Admin manages applications, policies, links, icons and service accounts", async ({ page, admin: api }) => {
  test.slow();
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  await enroll(page, (await api.invite("Ada Lovelace", { role: "admin" })).link);
  await page.goto("/console/admin");
  const admin = page.getByRole("navigation", { name: "Admin" });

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

  // A web application using it, signing with ML-DSA-65.
  await admin.getByRole("link", { name: "Applications" }).click();
  await page.getByRole("link", { name: "New application" }).click();
  await expect(page.getByRole("radio", { name: /^Web application/ })).toBeChecked();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-wiki-app");
  await page.getByRole("textbox", { name: "Redirect URIs", exact: true }).fill("https://wiki.example.com/callback");
  // The recommended, post-quantum algorithm is the one chosen to begin with.
  await expect(page.getByRole("radio", { name: /^ML-DSA-65 \(recommended\)\s*Post-quantum/ })).toBeChecked();
  await expect(page.getByRole("radio", { name: /^RS256/ })).toHaveAccessibleName(/Not post-quantum/);
  await page.getByRole("button", { name: /Access policy/ }).click();
  await page.getByRole("option", { name: "e2e-staff" }).click();
  await page.getByRole("button", { name: "Create the application" }).click();
  await expect(page.getByRole("heading", { name: "e2e-wiki-app" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Client ID" })).toBeVisible();
  await expect(page.getByText("/.well-known/openid-configuration")).toBeVisible();
  await expect(page.getByRole("radio", { name: /^ML-DSA-65/ })).toBeChecked();
  await expect(page.getByRole("button", { name: /e2e-staff.*Access policy/ })).toBeVisible();

  // Its secret: created, shown once; then rotated, keeping the first for a day.
  const keys = page.getByRole("list", { name: "Credentials" }).getByRole("listitem");
  const secret = page.getByLabel("Client secret", { exact: true });
  await page.getByRole("button", { name: "Create the secret" }).click();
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
  await page.getByRole("link", { name: "Open the policy e2e-staff" }).click();
  await expect(page.getByRole("list", { name: "Applications using it" })).toContainText("e2e-wiki-app");

  // An icon, uploaded and named.
  await admin.getByRole("link", { name: "Icons" }).click();
  await expect(page.getByText("PNG or WebP (a still image), at most 256 KB, each side 16 to 1024 pixels.", { exact: false })).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({ name: "wiki.png", mimeType: "image/png", buffer: png(64) });
  await expect(page.getByText("Give it a name, so it's easy to find when choosing an icon.")).toBeVisible();
  await expect(page.getByText("64×64 pixels", { exact: false })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-wiki-icon");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "e2e-wiki-icon" })).toBeVisible();

  // A link with it, for everyone.
  await admin.getByRole("link", { name: "Links" }).click();
  await page.getByRole("link", { name: "New link" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("e2e-wiki");
  await page.getByRole("textbox", { name: "Display name", exact: true }).fill("E2E Wiki");
  await page.getByRole("textbox", { name: "URL", exact: true }).fill("https://wiki.example.com/");
  await page.getByRole("textbox", { name: "Category", exact: true }).fill("E2E tools");
  await expect(page.getByRole("radio", { name: /^Everyone/ })).toBeChecked();
  await page.getByRole("radiogroup", { name: "Icon" }).getByText("e2e-wiki-icon", { exact: true }).click();
  await expect(page.getByRole("radio", { name: "e2e-wiki-icon" })).toBeChecked();
  await page.getByRole("button", { name: "Create the link" }).click();
  await expect(page.getByRole("heading", { name: "E2E Wiki" })).toBeVisible();

  // It appears in Apps, with the icon.
  await page.goto("/console/");
  const tiles = page.getByRole("list", { name: "E2E tools" }).getByRole("link");
  await expect(tiles).toHaveCount(1);
  await expect(tiles.first()).toContainText("E2E Wiki");
  await expect(tiles.first()).toHaveAttribute("href", "https://wiki.example.com/");
  const icon = tiles.first().locator("img");
  await expect(icon).toHaveAttribute("src", /^\/icons\/[0-9a-f]{64}\.png$/);
  await expect.poll(() => icon.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(64);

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

  // The console's own application is shown, read-only.
  await admin.getByRole("link", { name: "Applications" }).click();
  await page.getByRole("searchbox", { name: "Name" }).fill("katra-console");
  await page.getByRole("button", { name: "Filter" }).click();
  await page.getByRole("link", { name: "Katra console", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Katra console" })).toBeVisible();
  await expect(page.getByText("This is the console itself, built into Katra.", { exact: false })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveAttribute("readonly");
  await expect(page.getByRole("button", { name: "Save changes" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Delete this application" })).toHaveCount(0);
  expect(violations).toEqual([]);
});
