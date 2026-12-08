// Tools → Subnet calculator: works out a subnet in the browser and lists the devices inside it.
import { expect, test } from "./fixtures";

const SPEAKER = { mac: "aa:00:00:00:00:10", ip: "192.168.1.10" };
const PRINTER = { mac: "aa:00:00:00:00:20", ip: "192.168.1.200" };

test("the subnet calculator starts at the scanned subnet and lists the devices inside", async ({ page, network }) => {
  await network.sweepWith({ hosts: [SPEAKER, PRINTER] });
  await page.goto("/tools");
  await page.getByRole("link", { name: "Subnet calculator" }).click();
  await expect(page).toHaveURL(/\/tools\/subnets$/);

  const input = page.getByLabel("Address and prefix or mask");
  await expect(input).toHaveValue("192.168.1.0/24");
  const calc = page.getByRole("region", { name: "Subnet calculator" });
  const devices = page.getByRole("region", { name: "Devices in this subnet" });
  await expect(calc).toContainText("192.168.1.255");
  await expect(calc).toContainText("254");
  await expect(devices).toContainText(SPEAKER.ip);
  await expect(devices).toContainText(PRINTER.ip);

  // A mask instead of a prefix; only the lower half of the /24.
  await input.fill("192.168.1.10 255.255.255.128");
  await expect(calc).toContainText("192.168.1.0/25");
  await expect(calc).toContainText("192.168.1.127");
  await expect(calc).toContainText("0.0.0.127");
  await expect(devices).toContainText(SPEAKER.ip);
  await expect(devices).not.toContainText(PRINTER.ip);

  await input.fill("10.1.2.3/22");
  await expect(calc).toContainText("10.1.0.0/22");
  await expect(calc).toContainText("10.1.3.254");
  await expect(calc).toContainText("1,022");
  await expect(calc).toContainText("255.255.252.0");
  await expect(devices).toContainText("No tracked device");

  await input.fill("10.0.0.0 255.0.255.0");
  await expect(calc).toContainText("255.0.255.0 is not a subnet mask.");
});
