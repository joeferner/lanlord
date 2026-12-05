// Auth mode `proxy`: a forward-auth proxy names the user in headers. Here the
// browser plays the proxy: it connects from 127.0.0.1, which lanlord trusts,
// and sends the headers itself.
import { expect, test } from "./fixtures";

const LOGOUT_URL = "https://auth.example.com/logout";

test.use({
  env: {
    LANLORD_AUTH__MODE: "proxy",
    LANLORD_AUTH__PROXY__TRUSTED_PROXIES: "127.0.0.1/32",
    LANLORD_AUTH__PROXY__LOGOUT_URL: LOGOUT_URL,
  },
});

test.describe("an admin", () => {
  test.use({
    extraHTTPHeaders: {
      "Remote-User": "ada",
      "Remote-Name": "Ada Lovelace",
      "Remote-Email": "ada@example.com",
      "Remote-Groups": "staff,lanlord-admins",
    },
  });

  test("is logged in by the proxy and logs out there", async ({ page, network }) => {
    await page.goto("/");
    await network.sweepWith({ hosts: [{ mac: "aa:00:00:00:00:10", ip: "192.168.1.10" }] });
    await expect(page.getByText("192.168.1.10").first()).toBeVisible();

    await page.getByRole("button", { name: "Menu" }).click();
    await expect(page.getByText("Ada Lovelace")).toBeVisible();
    await expect(page.getByText("ada@example.com")).toBeVisible();
    await expect(page.getByText("read-only")).toHaveCount(0);
    await expect(page.getByRole("menuitem", { name: "Settings" })).toBeVisible();

    // The browser follows lanlord's redirect to the proxy (which is not there).
    const toProxy = page.waitForRequest(LOGOUT_URL);
    await page.getByRole("menuitem", { name: "Log out" }).click();
    await toProxy;
  });
});

test.describe("a viewer", () => {
  test.use({ extraHTTPHeaders: { "Remote-User": "bob", "Remote-Groups": "lanlord-viewers" } });

  test("is read-only", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "Menu" }).click();
    await expect(page.getByText("bob", { exact: true })).toBeVisible();
    await expect(page.getByText("read-only")).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Settings" })).toHaveCount(0);
  });
});

test.describe("someone the proxy did not log in", () => {
  test("is sent to a page that says why", async ({ request }) => {
    const res = await request.get("/devices");
    expect(res.url()).toMatch(/\/auth\/login\?return_to=%2Fdevices$/);
    expect(res.status()).toBe(403);
    expect(await res.text()).toContain("did not send the remote-user header");
  });
});
