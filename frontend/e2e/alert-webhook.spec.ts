// A webhook alert channel: its URL, signing secret and body template are set
// in the form, test messages arrive as written, and the template is kept.
import { createHmac } from "node:crypto";
import { createServer, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test } from "./fixtures";

test("a webhook gets the body template, signed", async ({ page }) => {
  // A stand-in webhook receiver that records what it gets.
  const received: { url: string; headers: IncomingHttpHeaders; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk: Buffer) => (body += chunk.toString()));
    req.on("end", () => {
      received.push({ url: req.url ?? "", headers: req.headers, body });
      res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/webhook/lanlord`;

  try {
    await page.goto("/");
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("menuitem", { name: "Alerts" }).click();
    const dialog = page.getByRole("dialog", { name: "Alerts" });
    await dialog.getByRole("button", { name: "Add channel" }).click();
    await dialog.getByLabel("Service").click();
    await page.getByRole("option", { name: "Webhook" }).click();
    await dialog.getByLabel("Name").fill("Home Assistant");
    await dialog.getByLabel("Webhook URL").fill(url);
    await expect(dialog.getByLabel("Topic")).toHaveCount(0);
    await dialog.getByLabel("Signing secret (optional)").fill("s3cret");
    await dialog.getByLabel("Body template (optional)").fill('{"text": "{event}: {title}"}');

    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    const got = received.at(-1)!;
    expect(got.url).toBe("/api/webhook/lanlord");
    expect(got.headers["content-type"]).toBe("application/json");
    expect(JSON.parse(got.body)).toEqual({ text: "test: lanlord test alert" });
    const signature = "sha256=" + createHmac("sha256", "s3cret").update(got.body).digest("hex");
    expect(got.headers["x-lanlord-signature"]).toBe(signature);

    // An unknown placeholder is refused, naming it.
    await dialog.getByLabel("Body template (optional)").fill("{title} {ip_address}");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await expect(dialog).toContainText("unknown placeholder {ip_address}");

    await dialog.getByLabel("Body template (optional)").fill("{title} at {ip}");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await expect(dialog.getByRole("button", { name: "Edit Home Assistant" })).toBeVisible();

    // Editing shows the template; the secret is kept without being shown.
    await dialog.getByRole("button", { name: "Edit Home Assistant" }).click();
    await expect(dialog.getByLabel("Body template (optional)")).toHaveValue("{title} at {ip}");
    await expect(dialog.getByLabel("Signing secret (optional)")).toHaveAttribute(
      "placeholder",
      "Stored; leave empty to keep it",
    );
    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    expect(received.at(-1)!.body).toBe("lanlord test alert at ");
    expect(received.at(-1)!.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(received.at(-1)!.headers["x-lanlord-signature"]).toMatch(/^sha256=[0-9a-f]{64}$/);
  } finally {
    server.close();
  }
});
