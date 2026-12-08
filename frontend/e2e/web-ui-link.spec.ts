// A device's web UI link: set in the edit sheet, opened from the list and
// from the device page.
import { expect, test } from "./fixtures";

const NAS = { mac: "aa:00:00:00:00:20", ip: "192.168.1.20", dhcp_hostname: "nas" };

test("a device's web UI is linked from the list and its page", async ({ page, network }) => {
  await network.sweepWith({ hosts: [NAS] });
  await page.goto("/");

  const row = page.getByRole("row").filter({ hasText: NAS.mac });
  await expect(row.getByRole("link", { name: "Open web UI" })).toHaveCount(0);

  await row.click();
  const sheet = page.getByRole("dialog", { name: "Edit device" });
  const field = sheet.getByLabel("Web UI");
  await field.fill("javascript:alert(1)");
  await sheet.getByRole("button", { name: "Save" }).click();
  await expect(sheet).toContainText("not an http or https URL");

  // No scheme: http:// is added. (A hostname: headless Chromium opens no
  // tab for a link to a private IP.)
  await field.fill("nas.invalid:5001/admin");
  await sheet.getByRole("button", { name: "Save" }).click();
  await expect(sheet).toBeHidden();

  const link = row.getByRole("link", { name: "Open web UI" });
  await expect(link).toHaveAttribute("href", "http://nas.invalid:5001/admin");
  await expect(link).toHaveAttribute("target", "_blank");
  // Opening it leaves the row alone: no edit sheet.
  const popup = page.waitForEvent("popup");
  await link.click();
  await (await popup).close();
  await expect(sheet).toBeHidden();

  const devices = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[] }[];
  const nas = devices.find((d) => d.macs.includes(NAS.mac))!;
  await page.goto(`/devices/${nas.id}`);
  await expect(page.getByRole("link", { name: "nas.invalid:5001/admin" })).toHaveAttribute("href", "http://nas.invalid:5001/admin");
});
