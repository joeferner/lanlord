// Tools → MAC lookup: vendor, kind and tracked device of pasted MACs.
import { expect, test } from "./fixtures";

const SPEAKER = { mac: "00:a0:de:12:34:56", ip: "192.168.1.10" };

test("MAC lookup names the vendor, flags private MACs and links tracked devices", async ({ page, network, request }) => {
  await network.sweepWith({ hosts: [SPEAKER] });
  const res = await request.patch("/api/v1/settings", {
    data: { vendor_overrides: [{ prefix: "bc:24:11", vendor: "Proxmox VM" }] },
  });
  expect(res.ok()).toBeTruthy();

  await page.goto("/tools");
  await page.getByRole("link", { name: "MAC lookup" }).click();
  await expect(page).toHaveURL(/\/tools\/mac-lookup$/);

  await page.getByLabel("MAC addresses").fill("00-A0-DE-12-34-56\nbc24.1100.0001, da:a1:19:00:00:01\nnope");
  const results = page.getByRole("region", { name: "Lookup results" });
  const row = (text: string) => results.getByRole("row").filter({ hasText: text });

  await expect(row("00:a0:de:12:34:56")).toContainText("YAMAHA CORPORATION");
  await expect(row("00:a0:de:12:34:56")).toContainText("Assigned by the vendor");
  await row("00:a0:de:12:34:56").getByRole("link").click();
  await expect(page).toHaveURL(/\/devices\/\d+$/);
  await page.goBack();

  await page.getByLabel("MAC addresses").fill("bc24.1100.0001, da:a1:19:00:00:01\nnope");
  await expect(row("bc:24:11:00:00:01")).toContainText("Proxmox VM");
  await expect(row("bc:24:11:00:00:01")).toContainText("Your name for it; registered to Proxmox Server Solutions GmbH");
  await expect(row("bc:24:11:00:00:01")).toContainText("Not tracked");
  await expect(row("da:a1:19:00:00:01")).toContainText("Random or private");
  await expect(row("nope")).toContainText("Not a MAC address");
});
