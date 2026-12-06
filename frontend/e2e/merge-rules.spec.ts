// Auto-merge rules: a phone with a rule for its name is merged into its old
// device automatically when it comes back under a new private MAC.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const OLD = "02:00:00:00:00:10";
const NEW = "02:00:00:00:00:11";

test("a rule merges a phone that comes back under a new MAC", async ({ page, network }) => {
  await network.sweepWith({ hosts: [ROUTER, { mac: OLD, ip: "192.168.1.10", dhcp_hostname: "Sams-iPhone" }] });
  const devices = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[] }[];
  const oldId = devices.find((d) => d.macs.includes(OLD))!.id;

  // The rule is made from the name the phone sent; generic names are refused.
  await page.goto(`/devices/${oldId}`);
  const card = page.locator('[data-slot="card"]').filter({ hasText: "Auto-merge" });
  const rule = card.getByRole("checkbox", { name: /New devices that send Sams-iPhone/ });
  await expect(card).toContainText("its DHCP host name");
  await expect(rule).not.toBeChecked();
  await rule.click();
  await expect(rule).toBeChecked();
  await card.getByLabel("Another name it sends").fill("iPhone");
  await card.getByRole("button", { name: "Add" }).click();
  await expect(card).toContainText("generic name");
  await page.screenshot({ path: test.info().outputPath("rules.png") });

  // How to give a phone a name of its own.
  await card.getByRole("button", { name: "How to name phones and tablets" }).click();
  const help = page.getByRole("dialog", { name: "Naming phones and tablets" });
  await expect(help).toContainText("Settings → General → About → Name");
  await expect(help).toContainText("Send device name");
  await page.screenshot({ path: test.info().outputPath("help.png") });
  await page.keyboard.press("Escape");
  await expect(help).toHaveCount(0);

  // The phone goes away (offline after 3 missed sweeps), then comes back under a new MAC.
  await network.set({ hosts: [ROUTER] });
  for (let i = 0; i < 3; i++) await network.sweep();
  await network.sweepWith({ hosts: [ROUTER, { mac: NEW, ip: "192.168.1.11", dhcp_hostname: "Sams-iPhone" }] });

  const after = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[] }[];
  expect(after.find((d) => d.macs.includes(NEW))!.id).toBe(oldId);
  await page.reload();
  await expect(page.getByText(/merged automatically by the rule "Sams-iPhone": it sent the DHCP host name Sams-iPhone/)).toBeVisible();
});
