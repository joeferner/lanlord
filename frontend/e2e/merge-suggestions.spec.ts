// Merge suggestions: a phone that came back under a new private MAC is
// suggested for merging into its old, offline device when both have the same
// specific name (here: in the router's client list).
import { expect, test } from "./fixtures";

const ROUTER = { mac: "aa:00:00:00:00:01", ip: "192.168.1.1" };
const OLD = "02:00:00:00:00:10";
const NEW = "02:00:00:00:00:11";
const GUEST = "02:00:00:00:00:12";

test.use({ router: true });

test("a phone under a new MAC is suggested for merging into its old device", async ({ page, network }) => {
  // The phone, named in lanlord, and a guest's phone with a generic name.
  await network.sweepWith({
    hosts: [ROUTER, { mac: OLD, ip: "192.168.1.10" }, { mac: GUEST, ip: "192.168.1.12" }],
    router: { clients: [{ mac: OLD, name: "Sams-iPhone" }, { mac: GUEST, name: "iPhone" }] },
  });
  // Back under a new MAC; the old one and the guest are gone (offline after 3 missed sweeps).
  await network.set({
    hosts: [ROUTER, { mac: NEW, ip: "192.168.1.11" }],
    router: {
      clients: [
        { mac: OLD, name: "Sams-iPhone", online: false },
        { mac: GUEST, name: "iPhone", online: false },
        { mac: NEW, name: "Sams-iPhone" },
      ],
    },
  });
  for (let i = 0; i < 3; i++) await network.sweep();

  await page.goto("/");
  const newRow = page.getByRole("row").filter({ hasText: NEW });
  await expect(newRow.getByLabel("Maybe another device")).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: GUEST }).getByLabel("Maybe another device")).toHaveCount(0);

  // The device's page says why, and merging starts with the old device picked.
  const ids = (await (await page.request.get("/api/v1/devices")).json()) as { id: number; macs: string[] }[];
  const newId = ids.find((d) => d.macs.includes(NEW))!.id;
  const oldId = ids.find((d) => d.macs.includes(OLD))!.id;
  await page.goto(`/devices/${newId}`);
  const banner = page.getByRole("status").filter({ hasText: "Maybe the same device as" });
  await expect(banner).toContainText("both go by the router name Sams-iPhone");
  await page.screenshot({ path: test.info().outputPath("banner.png") });
  await banner.getByRole("button", { name: /Merge into/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/MAC addresses, history and tags move to/)).toBeVisible();
  await dialog.getByRole("button", { name: "Merge", exact: true }).click();

  await expect(page).toHaveURL(new RegExp(`/devices/${oldId}$`));
  await expect(page.getByText(NEW).first()).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Maybe the same device as" })).toHaveCount(0);
});
