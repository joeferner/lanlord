// An alert channel's device list: picked in the channel form, summed up in
// the channel list, and shown on a watched device's edit sheet.
import { expect, test } from "./fixtures";

test("a channel can take only some devices' alerts", async ({ page, request }) => {
  for (const [name, mac, tags] of [
    ["Kid's iPad", "aa:00:00:00:00:31", ["kids"]],
    ["Smart TV", "aa:00:00:00:00:32", ["iot"]],
  ] as const) {
    const res = await request.post("/api/v1/devices", { data: { name, macs: [mac], tags, watched: true } });
    expect(res.ok()).toBe(true);
  }
  const everything = await request.post("/api/v1/alerts/channels", {
    data: { name: "Everything", kind: "ntfy", url: "http://127.0.0.1:9", topic: "all" },
  });
  expect(everything.ok()).toBe(true);

  await page.goto("/");
  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("menuitem", { name: "Alerts" }).click();
  const dialog = page.getByRole("dialog", { name: "Alerts" });
  await dialog.getByRole("button", { name: "Add channel" }).click();
  await dialog.getByLabel("Name").fill("Kids");
  await dialog.getByLabel("Server URL").fill("http://127.0.0.1:9");
  await dialog.getByLabel("Topic").fill("kids");

  await dialog.getByRole("button", { name: "Only these" }).click();
  await expect(dialog.getByText("Nothing listed: this channel gets no alerts about devices.")).toBeVisible();
  await dialog.getByLabel("Only these devices").fill("kid");
  await page.getByRole("option", { name: /^kids/ }).click();
  await expect(dialog.getByText("Nothing listed")).toBeHidden();
  await dialog.getByRole("button", { name: "Add", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Edit Kids" })).toBeVisible();
  await expect(dialog.getByText("Only kids", { exact: true })).toBeVisible();

  const channels = (await (await request.get("/api/v1/alerts/channels")).json()) as {
    name: string;
    devices: { only: { kind: string; name: string }[] | null };
  }[];
  expect(channels.find((c) => c.name === "Kids")?.devices.only).toEqual([
    expect.objectContaining({ kind: "tag", name: "kids" }),
  ]);

  // Everything but IoT devices.
  await dialog.getByRole("button", { name: "Edit Everything" }).click();
  await dialog.getByLabel("Except").fill("io");
  await page.getByRole("option", { name: /^iot/ }).click();
  await dialog.locator("form").filter({ hasText: "Except" }).getByRole("button", { name: "Save" }).click();
  await expect(dialog.getByText("All devices except iot")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();

  const sheet = page.getByRole("dialog", { name: "Edit device" });
  await page.getByRole("row").filter({ hasText: "Kid's iPad" }).click();
  await expect(sheet.getByTestId("alert-channels")).toHaveText("Down/up alerts go to: Everything, Kids.");
  await sheet.getByRole("button", { name: "Cancel" }).click();
  await expect(sheet).toBeHidden();

  await page.getByRole("row").filter({ hasText: "Smart TV" }).click();
  await expect(sheet.getByTestId("alert-channels")).toContainText("No channel gets this device's down/up alerts");
});
