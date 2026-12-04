// The fake network (src/fake.rs) drives the real sweep code: devices join,
// change address, go offline and come back, and the open pages follow live.
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const SPEAKER = "aa:00:00:00:00:10";

test.use({ router: true });

test("the events feed follows the network as it changes", async ({ page, network, request }) => {
  // The router answers every sweep, so that a sweep without the speaker
  // counts as a miss (and not as this machine's link being down).
  const router = { clients: [{ mac: SPEAKER, name: "Kitchen speaker" }] };
  await page.goto("/events");

  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.10" }], router });
  const speaker = page.getByRole("listitem").filter({ hasText: "Kitchen speaker" });
  await expect(speaker.filter({ hasText: "joined the network at 192.168.1.10" })).toBeVisible();

  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.11" }], router });
  await expect(speaker.filter({ hasText: "changed IP from 192.168.1.10 to 192.168.1.11" })).toBeVisible();

  // Offline after 3 missed sweeps (the default).
  await network.set({ hosts: [ROUTER], router: { clients: [{ ...router.clients[0], online: false }] } });
  for (let i = 0; i < 2; i++) await network.sweep();
  const devices = (await (await request.get("/api/v1/devices")).json()) as { macs: string[]; online: boolean }[];
  expect(devices.find((d) => d.macs.includes(SPEAKER))?.online, "still online after 2 misses").toBe(true);
  await network.sweep();
  await expect(speaker.filter({ hasText: "went offline" })).toBeVisible();

  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.11" }], router });
  await expect(speaker.filter({ hasText: "came online at 192.168.1.11" })).toBeVisible();
});

test("a sweep that finds only this machine is not a miss", async ({ page, network, request }) => {
  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.10" }] });
  await page.goto("/");

  // This machine's link is down: nobody answers.
  const sweep = await network.sweepWith({ hosts: [] });
  expect(sweep.error).toMatch(/nothing answered the sweep/);
  await expect(page.getByText(/nothing answered the sweep/)).toBeVisible();
  const devices = (await (await request.get("/api/v1/devices")).json()) as { macs: string[]; online: boolean }[];
  expect(devices.find((d) => d.macs.includes(SPEAKER))?.online).toBe(true);

  // The link is back: the banner goes away.
  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.10" }] });
  await expect(page.getByText(/nothing answered the sweep/)).toBeHidden();
});

test("a failing router shows a banner, and sweeps go on", async ({ page, network }) => {
  await page.goto("/");
  const sweep = await network.sweepWith({ hosts: [ROUTER], router: { error: "login failed: wrong password" } });
  expect(sweep.error).toBeNull();
  await expect(page.getByText(/login failed: wrong password/)).toBeVisible();
  await expect(page.getByText(/Devices are still found by the network sweep/)).toBeVisible();
});

test("a change made while the page connects still shows", async ({ context, network }) => {
  await network.sweepWith({ hosts: [ROUTER, { mac: SPEAKER, ip: "192.168.1.10" }] });

  // Hold the live-update stream back until after the next sweep. A page of
  // its own: `page.goto` would wait for the stream.
  let connect!: () => void;
  const held = new Promise<void>((r) => (connect = r));
  const page = await context.newPage();
  await page.route("**/api/v1/stream", async (route) => {
    await held;
    await route.continue();
  });
  await page.goto("/");
  await expect(page.getByText(/3 hosts in/)).toBeVisible();

  // Announced while the page is not listening yet.
  await network.sweepWith({ hosts: [] });
  connect();
  await expect(page.getByText(/nothing answered the sweep/)).toBeVisible();
});
