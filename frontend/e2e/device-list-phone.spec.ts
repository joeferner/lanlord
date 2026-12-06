// On a phone (narrower than 900 px) the device list is a list of two-line entries instead of a
// table, with a menu to sort it.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };

test.use({ viewport: { width: 390, height: 844 } });

test("on a phone devices are a list, sorted from a menu", async ({ page, network }) => {
  await network.sweepWith({
    hosts: [
      ROUTER,
      { mac: "02:00:00:00:00:10", ip: "192.168.1.30", dhcp_hostname: "Alex-iPhone" },
      { mac: "02:00:00:00:00:11", ip: "192.168.1.20", dhcp_hostname: "Zoe-iPad" },
    ],
  });
  await page.goto("/");

  const list = page.getByRole("list", { name: "Devices" });
  await expect(list).toBeVisible();
  await expect(page.getByRole("table")).toHaveCount(0);
  const names = () => list.getByRole("listitem").filter({ hasText: /Alex-iPhone|Zoe-iPad/ }).allInnerTexts();
  // By address first: Zoe-iPad (.20) before Alex-iPhone (.30).
  await expect.poll(async () => (await names()).map((t) => /Alex-iPhone|Zoe-iPad/.exec(t)![0])).toEqual(["Zoe-iPad", "Alex-iPhone"]);

  await page.getByRole("combobox", { name: "Sort by" }).click();
  await page.getByRole("option", { name: "Name" }).click();
  await expect.poll(async () => (await names()).map((t) => /Alex-iPhone|Zoe-iPad/.exec(t)![0])).toEqual(["Alex-iPhone", "Zoe-iPad"]);
  await page.getByRole("button", { name: /sort descending/ }).click();
  await expect.poll(async () => (await names()).map((t) => /Alex-iPhone|Zoe-iPad/.exec(t)![0])).toEqual(["Zoe-iPad", "Alex-iPhone"]);

  // Nothing is wider than the screen.
  expect(await page.evaluate("document.documentElement.scrollWidth")).toBeLessThanOrEqual(390);

  // Tapping an entry opens the device.
  await list.getByRole("button", { name: /Alex-iPhone/ }).click();
  await expect(page.getByRole("dialog")).toContainText("Alex-iPhone");
});

test("on a phone a long list renders only the entries in view", async ({ page, network }) => {
  test.slow();
  const hosts = Array.from({ length: 1000 }, (_, i) => {
    const k = i + 10;
    const hex = (n: number) => n.toString(16).padStart(2, "0");
    return { mac: `00:a0:de:00:${hex(k >> 8)}:${hex(k & 255)}`, ip: `10.0.${k >> 8}.${k & 255}` };
  });
  await network.sweepWith({ cidr: "10.0.0.0/20", own_ip: "10.0.0.2", hosts });
  await page.goto("/");
  const list = page.getByRole("list", { name: "Devices" });
  await expect(list.getByText("10.0.0.10", { exact: true })).toBeVisible();
  expect(await list.getByRole("button").count()).toBeLessThan(100);
  await page.evaluate("window.scrollTo(0, document.body.scrollHeight)");
  await expect(list.getByText(hosts[999].ip, { exact: true })).toBeVisible();
});
