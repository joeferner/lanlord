// An email alert channel: the SMTP server, encryption, addresses and password
// are set in the form, a test mail arrives with every recipient, and editing
// shows the settings again without the password.
import { createServer, type Socket } from "node:net";
import type { AddressInfo } from "node:net";
import { expect, test } from "./fixtures";

type Mail = { auth: string | null; from: string; to: string[]; data: string };

/** A stand-in SMTP server (no encryption) that records the mails it gets. */
function smtpServer(mails: Mail[]) {
  return createServer((socket: Socket) => {
    let mail: Mail = { auth: null, from: "", to: [], data: "" };
    let inData = false;
    let buffer = "";
    socket.write("220 fake ESMTP\r\n");
    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString();
      let end: number;
      while ((end = buffer.indexOf("\r\n")) >= 0) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (inData) {
          if (line === ".") {
            inData = false;
            mails.push(mail);
            mail = { auth: mail.auth, from: "", to: [], data: "" };
            socket.write("250 queued\r\n");
          } else {
            mail.data += line + "\n";
          }
          continue;
        }
        const upper = line.toUpperCase();
        const addr = () => line.slice(line.indexOf("<") + 1, line.lastIndexOf(">"));
        if (upper.startsWith("EHLO")) socket.write("250-fake\r\n250 AUTH PLAIN LOGIN\r\n");
        else if (upper.startsWith("AUTH PLAIN ")) {
          mail.auth = Buffer.from(line.slice(11), "base64").toString().split("\0").slice(1).join(":");
          socket.write("235 ok\r\n");
        } else if (upper.startsWith("MAIL FROM:")) {
          mail.from = addr();
          socket.write("250 ok\r\n");
        } else if (upper.startsWith("RCPT TO:")) {
          mail.to.push(addr());
          socket.write("250 ok\r\n");
        } else if (upper === "DATA") {
          inData = true;
          socket.write("354 go on\r\n");
        } else if (upper === "QUIT") socket.end("221 bye\r\n");
        else socket.write("250 ok\r\n");
      }
    });
  });
}

test("an email channel sends to every recipient", async ({ page }) => {
  const mails: Mail[] = [];
  const server = smtpServer(mails);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;

  try {
    await page.goto("/");
    await page.getByRole("button", { name: "Menu" }).click();
    await page.getByRole("menuitem", { name: "Alerts" }).click();
    const dialog = page.getByRole("dialog", { name: "Alerts" });
    await dialog.getByRole("button", { name: "Add channel" }).click();
    await dialog.getByLabel("Service").click();
    await page.getByRole("option", { name: "Email" }).click();
    await dialog.getByLabel("Name", { exact: true }).fill("Mail");
    // No URL or HTTP headers for email.
    await expect(dialog.getByLabel("Server URL")).toHaveCount(0);
    await dialog.getByText("TLS (for servers with their own certificate)").click();
    await expect(dialog.getByText("Extra HTTP headers")).toHaveCount(0);

    await dialog.getByLabel("SMTP server", { exact: true }).fill("127.0.0.1");
    await expect(dialog.getByLabel("Port", { exact: true })).toHaveAttribute("placeholder", "587");
    await dialog.getByLabel("Encryption", { exact: true }).click();
    await page.getByRole("option", { name: "None" }).click();
    await expect(dialog.getByLabel("Port", { exact: true })).toHaveAttribute("placeholder", "25");
    await dialog.getByLabel("Port", { exact: true }).fill(String(port));
    await dialog.getByLabel("From", { exact: true }).fill("alerts@lan.example");
    await dialog.getByLabel("To", { exact: true }).fill("me@lan.example\npartner@lan.example");
    await dialog.getByLabel("Password (optional)").fill("bridge-pw");

    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    const got = mails.at(-1)!;
    expect(got.auth).toBe("alerts@lan.example:bridge-pw");
    expect(got.to).toEqual(["me@lan.example", "partner@lan.example"]);
    expect(got.data).toContain("Subject: lanlord test alert");
    expect(got.data).toMatch(/^Date: /m);

    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await expect(dialog).toContainText("to me@lan.example, partner@lan.example · password set");

    // Editing shows the settings; the password is kept without being shown.
    await dialog.getByRole("button", { name: "Edit Mail" }).click();
    await expect(dialog.getByLabel("SMTP server", { exact: true })).toHaveValue("127.0.0.1");
    await expect(dialog.getByLabel("Port", { exact: true })).toHaveValue(String(port));
    await expect(dialog.getByLabel("To", { exact: true })).toHaveValue("me@lan.example\npartner@lan.example");
    await expect(dialog.getByLabel("Password (optional)")).toHaveAttribute("placeholder", "Stored; leave empty to keep it");
    await dialog.getByRole("button", { name: "Send test" }).click();
    await expect(dialog.getByRole("button", { name: "Sent" })).toBeVisible();
    expect(mails.at(-1)!.auth).toBe("alerts@lan.example:bridge-pw");

    // A bad address is refused, naming it.
    await dialog.getByLabel("To", { exact: true }).fill("me@lan.example; you@lan.example");
    // The channel's form, not the alert rules' form above it.
    const form = dialog.locator("form").filter({ has: page.getByLabel("SMTP server", { exact: true }) });
    await form.getByRole("button", { name: "Save" }).click();
    await expect(dialog).toContainText("is not an email address");
  } finally {
    server.close();
  }
});
