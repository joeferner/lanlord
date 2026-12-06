// Publish to MQTT: a per-device switch, the connection's status in Settings,
// and the help on setting up Home Assistant.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const PHONE = "02:00:00:00:00:10";

test.describe("without a broker", () => {
  test("a device can be marked for publishing, and the help explains the setup", async ({ page, network }) => {
    await network.sweepWith({ hosts: [ROUTER, { mac: PHONE, ip: "192.168.1.20", dhcp_hostname: "Sams-iPhone" }] });
    await page.goto("/");

    await page.getByRole("row").filter({ hasText: PHONE }).click();
    const sheet = page.getByRole("dialog", { name: "Edit device" });
    await expect(sheet).toContainText("no MQTT broker set up yet");
    await sheet.getByRole("checkbox", { name: /Publish to MQTT/ }).click();

    // The help explains Home Assistant.
    await sheet.getByRole("button", { name: "About MQTT and Home Assistant" }).click();
    const help = page.getByRole("dialog", { name: "MQTT and Home Assistant" });
    await expect(help).toContainText("Not set up");
    await expect(help).toContainText("Mosquitto broker");
    await expect(help).toContainText("Track devices");
    await expect(help).toContainText("about 15 minutes after it leaves");
    await page.screenshot({ path: test.info().outputPath("help.png") });
    await page.keyboard.press("Escape");
    await expect(help).toBeHidden();

    await sheet.getByRole("button", { name: "Save" }).click();
    await expect(sheet).toBeHidden();
    const devices = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[]; mqtt_publish: boolean }[];
    const phone = devices.find((d) => d.macs.includes(PHONE))!;
    expect(phone.mqtt_publish).toBe(true);
    await page.goto(`/devices/${phone.id}`);
    await expect(page.getByText("Published to MQTT")).toBeVisible();
  });
});

test.describe("with a broker that does not answer", () => {
  test.use({ env: { LANLORD_MQTT__HOST: "127.0.0.1", LANLORD_MQTT__PORT: "9" } });

  test("Settings says why it is not connected", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("menuitem", { name: "Settings" }).click();
    const section = page.getByRole("region", { name: "MQTT" });
    await expect(section).toContainText("Not connected to 127.0.0.1:9", { timeout: 20_000 });
    await expect(section.getByRole("button", { name: "About MQTT and Home Assistant" })).toBeVisible();
  });
});
