// Tools → Addresses: the subnet as a grid of used, reserved and free addresses.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const SPEAKER = { mac: "aa:00:00:00:00:10", ip: "192.168.1.10" };
const PRINTER = { mac: "aa:00:00:00:00:20", ip: "192.168.1.20" };

test.use({ router: true });

test("the address map shows who holds each address and suggests a free one", async ({ page, network }) => {
  await network.sweepWith({
    hosts: [ROUTER, SPEAKER, PRINTER],
    router: {
      clients: [
        { mac: SPEAKER.mac, name: "Kitchen speaker" },
        { mac: PRINTER.mac, name: "Printer" },
      ],
      reservations: [PRINTER],
    },
  });
  await page.goto("/tools");
  await expect(page).toHaveURL(/\/tools\/addresses$/);
  await expect(page.getByRole("link", { name: "Tools" })).toHaveAttribute("aria-current", "page");

  const map = page.getByRole("region", { name: "Address map" });
  await expect(map).toContainText("192.168.1.0/24");
  // .1 is the router, .2 this machine.
  const suggestion = page.getByRole("region", { name: "Suggested address" });
  await expect(suggestion.getByRole("button", { name: "192.168.1.3" })).toBeVisible();

  await map.getByRole("button", { name: /^192\.168\.1\.10 · In use · Kitchen speaker$/ }).click();
  const details = page.getByRole("region", { name: "Selected address" });
  await expect(details.getByRole("link", { name: "Kitchen speaker" })).toBeVisible();
  await expect(details).toContainText("Online now");

  await map.getByRole("button", { name: /^192\.168\.1\.20 · In use · Printer$/ }).click();
  await expect(details).toContainText("Reserved on the router for Printer");

  // Addresses inside the DHCP pool are no good for a fixed address.
  const pool = page.getByRole("form", { name: "DHCP pool" });
  await pool.getByLabel("DHCP pool").fill("192.168.1.3 - 192.168.1.99");
  await pool.getByRole("button", { name: "Save" }).click();
  await expect(pool.getByLabel("DHCP pool")).toHaveValue("192.168.1.3-192.168.1.99");
  await expect(suggestion.getByRole("button", { name: "192.168.1.100" })).toBeVisible();
  await map.getByRole("button", { name: "192.168.1.50 · Free, in the DHCP pool" }).click();
  await expect(details).toContainText("Inside the DHCP pool");
});
