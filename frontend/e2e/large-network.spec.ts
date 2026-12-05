// A network of thousands of devices: the device list renders only the rows
// near the viewport, so it stays quick, and search, scrolling and the merge
// dialog's device picker still reach every device.
import { expect, test } from "./fixtures";

const COUNT = 2000;

/** 10.0.0.10, 10.0.0.11, ... with MACs to match. */
function hosts(n: number) {
  return Array.from({ length: n }, (_, i) => {
    const k = i + 10;
    return {
      mac: `00:a0:de:00:${(k >> 8).toString(16).padStart(2, "0")}:${(k & 255).toString(16).padStart(2, "0")}`,
      ip: `10.0.${k >> 8}.${k & 255}`,
    };
  });
}

test("thousands of devices", async ({ page, network }) => {
  test.slow();
  await network.sweepWith({ cidr: "10.0.0.0/20", own_ip: "10.0.0.2", hosts: hosts(COUNT) });
  await page.goto("/");

  await expect(page.getByRole("button", { name: new RegExp(`all ${COUNT + 1}`, "i") })).toBeVisible();
  await expect(page.getByText("10.0.0.10", { exact: true })).toBeVisible();
  // Not every row is in the page.
  expect(await page.locator("tbody tr").count()).toBeLessThan(200);

  // The last device is there at the bottom.
  const last = hosts(COUNT)[COUNT - 1];
  await page.evaluate("window.scrollTo(0, document.body.scrollHeight)");
  await expect(page.getByText(last.ip, { exact: true })).toBeVisible();

  // Search finds one of thousands, and clearing it brings them all back.
  await page.evaluate("window.scrollTo(0, 0)");
  const search = page.getByLabel("Search devices");
  await search.fill(last.mac);
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await expect(page.getByText(last.ip, { exact: true })).toBeVisible();
  await search.fill("");
  await expect(page.getByText("10.0.0.10", { exact: true })).toBeVisible();

  // Sorting the long list.
  await page.getByRole("button", { name: "Address", exact: true }).click();
  await expect(page.locator("tbody tr").first()).toContainText(last.ip);
});
