// Vendor names for MAC prefixes (the `vendor_overrides` setting), entered in
// Settings: they show for devices already found, private MACs included.
import { expect, test } from "./fixtures";

test("vendor names entered in Settings show in the device list", async ({ page, network }) => {
  await network.sweepWith({
    hosts: [
      { mac: "52:54:00:12:34:56", ip: "192.168.1.20" },
      { mac: "bc:24:11:aa:bb:cc", ip: "192.168.1.21" },
    ],
  });
  await page.goto("/");
  await expect(page.getByText("192.168.1.20").first()).toBeVisible();
  await expect(page.getByText("QEMU VM")).toHaveCount(0);

  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("menuitem", { name: "Settings" }).click();
  const names = page.getByLabel("Vendor names");
  await names.fill("bad");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(/vendor_overrides/)).toBeVisible();

  await names.fill("525400 QEMU VM\nbc-24-11 Proxmox VM");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("QEMU VM")).toBeVisible();
  await expect(page.getByText("Proxmox VM")).toBeVisible();

  // Stored normalized.
  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("menuitem", { name: "Settings" }).click();
  await expect(names).toHaveValue("52:54:00 QEMU VM\nBC:24:11 Proxmox VM");
});
