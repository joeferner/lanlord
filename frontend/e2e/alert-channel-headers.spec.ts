// An alert channel's extra headers and TLS settings: set in the form, values
// kept (and not shown) when editing, and sent with test messages.
import { createServer, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test } from "./fixtures";

test("extra headers are sent, and kept without being shown", async ({ page }) => {
  // A stand-in ntfy server that records the headers it gets.
  const received: IncomingHttpHeaders[] = [];
  const server = createServer((req, res) => {
    received.push(req.headers);
    req.resume();
    req.on("end", () => res.end("{}"));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  try {
    await page.goto("/");
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("menuitem", { name: "Alerts" }).click();
    const dialog = page.getByRole("dialog", { name: "Alerts" });
    await dialog.getByRole("button", { name: "Add channel" }).click();
    await dialog.getByLabel("Name").fill("Phone");
    await dialog.getByLabel("Server URL").fill(url);
    await dialog.getByLabel("Topic").fill("lan");

    await dialog.getByText("Headers and TLS").click();
    await dialog.getByRole("button", { name: "Add header" }).click();
    await dialog.getByLabel("Header name").nth(0).fill("P-Access-Token-Id");
    await dialog.getByLabel("Value of P-Access-Token-Id").fill("id1");
    await dialog.getByRole("button", { name: "Add header" }).click();
    await dialog.getByLabel("Header name").nth(1).fill("P-Access-Token");
    await dialog.getByLabel("Value of P-Access-Token", { exact: true }).fill("secret1");
    await expect(dialog.getByRole("checkbox", { name: "Check the server's TLS certificate" })).toBeChecked();

    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    expect(received.at(-1)?.["p-access-token"]).toBe("secret1");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await expect(dialog.getByRole("button", { name: "Edit Phone" })).toBeVisible();

    const channels = (await (await page.request.get("/api/v1/alerts/channels")).json()) as { headers: string[] }[];
    expect(channels[0].headers).toEqual(["P-Access-Token-Id", "P-Access-Token"]);
    expect(JSON.stringify(channels)).not.toContain("secret1");

    // Editing: the section is open, values are not shown, and left empty
    // they are kept.
    await dialog.getByRole("button", { name: "Edit Phone" }).click();
    await expect(dialog.getByLabel("Header name").nth(1)).toHaveValue("P-Access-Token");
    const value = dialog.getByLabel("Value of P-Access-Token", { exact: true });
    await expect(value).toHaveValue("");
    await expect(value).toHaveAttribute("placeholder", "Stored; leave empty to keep it");
    await dialog.getByRole("button", { name: "Remove header P-Access-Token-Id" }).click();
    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    expect(received.at(-1)?.["p-access-token"]).toBe("secret1");
    expect(received.at(-1)?.["p-access-token-id"]).toBeUndefined();

    // A certificate that is not one is refused on saving.
    await dialog.getByLabel("Trusted CA certificate (optional)").fill("not a certificate");
    await dialog.locator("form").filter({ hasText: "Headers and TLS" }).getByRole("button", { name: "Save" }).click();
    await expect(dialog).toContainText("holds no -----BEGIN CERTIFICATE----- block");
  } finally {
    server.close();
  }
});
