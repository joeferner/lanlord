// The device list's Filters dialog: not seen for N days, connected to, vendor, type and tag, each
// shown as a removable chip above the list and kept in the URL.
import { expect, test } from "./fixtures";

const SPEAKER = { mac: "00:a0:de:00:00:10", ip: "192.168.1.10" }; // YAMAHA CORPORATION
const PHONE = { mac: "02:00:00:00:00:11", ip: "192.168.1.11" };

test("the Filters dialog narrows the device list", async ({ page, network, request }) => {
  const sw = await (await request.post("/api/v1/devices", { data: { name: "Core switch", device_type: "switch" } })).json();
  await request.post("/api/v1/devices", {
    data: { name: "Kitchen speaker", macs: [SPEAKER.mac], device_type: "speaker", connected_to_id: sw.id, tags: ["audio"] },
  });
  await request.post("/api/v1/devices", { data: { name: "Alex phone", macs: [PHONE.mac], device_type: "phone" } });
  await network.sweepWith({ hosts: [SPEAKER, PHONE] });

  await page.goto("/");
  const table = page.getByRole("table");
  const rows = table.getByRole("row");
  await expect(rows.filter({ hasText: "Kitchen speaker" })).toBeVisible();
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();
  const dialog = page.getByRole("dialog");

  // Vendor: type part of the name and pick it.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await dialog.getByLabel("Vendor").fill("yam");
  await page.getByRole("option", { name: /YAMAHA CORPORATION/ }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(rows.filter({ hasText: "Kitchen speaker" })).toBeVisible();
  await expect(rows.filter({ hasText: "Alex phone" })).toHaveCount(0);
  await expect(page).toHaveURL(/vendor=YAMAHA/);
  await expect(page.getByRole("button", { name: /^Filters/ })).toHaveAccessibleName("Filters, 1 in use");
  await page.getByRole("button", { name: "Remove filter: Vendor: YAMAHA CORPORATION" }).click();
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();

  // Type and tag together; the dialog opens with the filters in use.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await dialog.getByLabel("Type").fill("pho");
  await page.getByRole("option", { name: /Phone/ }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();
  await expect(rows.filter({ hasText: "Kitchen speaker" })).toHaveCount(0);
  await page.getByRole("button", { name: /^Filters/ }).click();
  await expect(dialog.getByLabel("Type")).toHaveValue("Phone");
  await dialog.getByLabel("Tag").click();
  await page.getByRole("option", { name: /audio/ }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(page.getByText("No devices match the filters.")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();
  await expect(rows.filter({ hasText: "Kitchen speaker" })).toBeVisible();

  // Connected to.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await dialog.getByLabel("Connected to").fill("core");
  await page.getByRole("option", { name: /Core switch/ }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(page.getByRole("button", { name: "Remove filter: Connected to Core switch" })).toBeVisible();
  await expect(rows.filter({ hasText: "Kitchen speaker" })).toBeVisible();
  await expect(rows.filter({ hasText: "Alex phone" })).toHaveCount(0);

  // "Clear all" in the dialog.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await dialog.getByRole("button", { name: "Clear all" }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();
  await expect(page.getByLabel("Filters in use")).toHaveCount(0);
});

test("not seen for N days leaves out recent and never-seen devices", async ({ page, network, request }) => {
  await request.post("/api/v1/devices", { data: { name: "Core switch", device_type: "switch" } });
  await request.post("/api/v1/devices", { data: { name: "Alex phone", macs: [PHONE.mac] } });
  await network.sweepWith({ hosts: [PHONE] });

  await page.goto("/?not_seen=7");
  await expect(page.getByRole("button", { name: "Remove filter: Not seen for 7+ days" })).toBeVisible();
  await expect(page.getByText("No devices match the filters.")).toBeVisible();

  // Ten days later the phone, seen just now, has not been seen for a week; the switch never was.
  await page.clock.setFixedTime(Date.now() + 10 * 86_400_000);
  await page.reload();
  const rows = page.getByRole("table").getByRole("row");
  await expect(rows.filter({ hasText: "Alex phone" })).toBeVisible();
  await expect(rows.filter({ hasText: "Core switch" })).toHaveCount(0);

  // Changed in the dialog; a bad number cannot be applied.
  await page.getByRole("button", { name: /^Filters/ }).click();
  const dialog = page.getByRole("dialog");
  const days = dialog.getByLabel("Not seen for");
  await expect(days).toHaveValue("7");
  await days.fill("0");
  await expect(dialog.getByRole("button", { name: "Apply" })).toBeDisabled();
  await days.fill("30");
  await days.press("Enter");
  await expect(page).toHaveURL(/not_seen=30/);
  await expect(page.getByText("No devices match the filters.")).toBeVisible();

  // The clear button removes it.
  await page.getByRole("button", { name: /^Filters/ }).click();
  await dialog.getByRole("button", { name: "Clear days" }).click();
  await expect(days).toHaveValue("");
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(page).not.toHaveURL(/not_seen/);
  await expect(rows.filter({ hasText: "Core switch" })).toBeVisible();
});
