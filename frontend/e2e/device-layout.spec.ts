// The device page: long lists (timeline, IP history) scroll inside their card,
// with a fade at the bottom edge while there is more below.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const PHONE = "02:00:00:00:00:10";

test("long lists scroll inside their card with a fade at the bottom", async ({ page, network }) => {
  // 14 address changes.
  for (let i = 0; i < 15; i++) {
    await network.sweepWith({ hosts: [ROUTER, { mac: PHONE, ip: `192.168.1.${20 + (i % 7)}` }] });
  }
  const devices = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[] }[];
  await page.goto(`/devices/${devices.find((d) => d.macs.includes(PHONE))!.id}`);

  const timeline = page.locator('[data-slot="card"]').filter({ hasText: "Presence and address changes" });
  const fade = timeline.getByTestId("scroll-fade");
  await expect(timeline.getByText(/changed IP from/i).first()).toBeVisible();
  await expect(fade).toHaveCSS("opacity", "1");
  await timeline.screenshot({ path: test.info().outputPath("fade.png") });

  // Scrolled to the end: nothing more below.
  await timeline.getByText(/changed IP from/i).last().scrollIntoViewIfNeeded();
  await expect(fade).toHaveCSS("opacity", "0");
});
