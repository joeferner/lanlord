// Takes the README screenshots from a running lanlord that serves the demo
// database (examples/demo_seed.rs). Run it through scripts/screenshots.sh,
// which sets all of that up.
//
// Usage: node scripts/screenshots.mjs <base URL> <output folder>
//
// Two answers are replaced on the way to the browser, so the pages look like
// a normal install although the demo server scans nothing:
// - the scan status (scanning is off, and there is no router to poll),
// - the SSDP, mDNS and DHCP switches in the settings (off in the demo
//   database, so it learns nothing from the network it runs on).

import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { chromium } from "playwright";

const [base, out] = process.argv.slice(2);
if (!base || !out) {
  console.error("usage: node scripts/screenshots.mjs <base URL> <output folder>");
  process.exit(2);
}
await mkdir(out, { recursive: true });

const minutesAgo = (m) => new Date(Date.now() - m * 60_000).toISOString();

const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: 1280, height: 800 },
  deviceScaleFactor: 2,
  colorScheme: process.env.SCREENSHOT_THEME === "dark" ? "dark" : "light",
  locale: "en-US",
  // The demo household's routines are in US Central time.
  timezoneId: "America/Chicago",
});

await context.route("**/api/v1/scan", async (route) => {
  if (route.request().method() !== "GET") return route.continue();
  const devices = await (await fetch(`${base}/api/v1/devices`)).json();
  const online = devices.filter((d) => d.online).length;
  await route.fulfill({
    json: {
      enabled: true,
      running: false,
      interface: "eth0",
      cidr: "192.168.68.0/22",
      last_scan: {
        started_at: minutesAgo(2),
        duration_ms: 3400,
        hosts_found: online,
        new_devices: 0,
        came_online: 0,
        went_offline: 0,
        error: null,
      },
      next_scan_at: minutesAgo(-3),
      router: {
        kind: "deco",
        last_poll_at: minutesAgo(2),
        clients: devices.length - 4,
        online: online - 3,
        reservations: 3,
        error: null,
      },
    },
  });
});

await context.route("**/api/v1/settings", async (route) => {
  if (route.request().method() !== "GET") return route.continue();
  const response = await route.fetch();
  const settings = await response.json();
  await route.fulfill({ response, json: { ...settings, ssdp_enabled: true, mdns_enabled: true, dhcp_enabled: true } });
});

const page = await context.newPage();
page.on("pageerror", (err) => {
  console.error(`page error: ${err.message}`);
  process.exitCode = 1;
});

/** Waits for the page to settle: data loaded, fonts in, animations over. */
async function settle(text) {
  await page.getByText(text, { exact: true }).first().waitFor();
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(500);
}

async function shot(name, options = {}) {
  const path = join(out, `${name}.png`);
  await page.screenshot({ path, ...options });
  console.log(path);
}

// Device list.
await page.goto(base);
await settle("Living Room TV");
await shot("devices", { fullPage: true });

// Device page: the device with data on every card.
const devices = await (await fetch(`${base}/api/v1/devices`)).json();
const tv = devices.find((d) => d.name === "Living Room TV");
if (!tv) throw new Error("no 'Living Room TV' in the demo database; was it made by demo_seed?");
await page.goto(`${base}/devices/${tv.id}`);
await settle("mDNS");
await page.getByText("DHCP", { exact: true }).first().waitFor();
await settle("SSDP / UPnP");
await shot("device", { fullPage: true });

// Events feed.
await page.goto(`${base}/events`);
await settle("Living Room TV");
await shot("events");

// Settings, from the header menu.
await page.goto(base);
await settle("Living Room TV");
await page.getByRole("button", { name: "Menu" }).click();
await page.getByRole("menuitem", { name: "Settings" }).click();
await settle("Settings");
// The dialog focuses its first field; no focus ring in the picture.
await page.getByRole("dialog").focus();
await page.waitForTimeout(400); // the field's border fades out
await shot("settings");

await browser.close();
