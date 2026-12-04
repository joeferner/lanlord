// Importing devices from CSV (components/ImportDialog.tsx): the preview,
// confirming, cancelling, and files that cannot be imported.
import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

const LAPTOP = "aa:00:00:00:0d:01";
const SWITCH = "aa:00:00:00:0d:02";

test.beforeEach(async ({ network, request }) => {
  // A laptop found on the network (no name yet) and a switch added by hand.
  await network.sweepWith({ hosts: [{ mac: LAPTOP, ip: "192.168.1.40" }] });
  const res = await request.post("/api/v1/devices", { data: { name: "Switch", macs: [SWITCH], tags: ["infra"] } });
  expect(res.status()).toBe(201);
});

/** Opens the import dialog from the device list (`reload: false`: from the page as it is). */
async function openImport(page: Page, { reload = true } = {}) {
  if (reload) await page.goto("/");
  await page.getByRole("button", { name: "Import CSV" }).click();
  const dialog = page.getByRole("dialog", { name: "Import devices" });
  await expect(dialog).toBeVisible();
  return dialog;
}

/** Picks a file through the dialog's file button. */
async function choose(page: Page, file: string | { name: string; csv: string }) {
  const chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: /^Choose (a CSV|another) file$/ }).click();
  await (await chooser).setFiles(
    typeof file === "string" ? file : { name: file.name, mimeType: "text/csv", buffer: Buffer.from(file.csv) },
  );
}

async function devices(request: import("@playwright/test").APIRequestContext) {
  const res = await request.get("/api/v1/devices");
  expect(res.ok()).toBe(true);
  return (await res.json()) as { name: string | null; macs: string[]; [k: string]: unknown }[];
}

const EDITED = {
  name: "devices.csv",
  csv: [
    "MAC,Name,Location,Tag,watched,notes",
    "AA-00-00-00-0D-01,Work laptop,Office,laptop; work,yes,x",
    "aa:00:00:00:0d:03,New camera,office,,,",
    "bogus,Broken,,,,",
    `${SWITCH},Switch,,infra,,`,
  ].join("\n"),
};

test("previews a file, then imports it", async ({ page, request }) => {
  const dialog = await openImport(page);
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();

  await choose(page, EDITED);
  await expect(dialog.getByText("devices.csv")).toBeVisible();
  await expect(
    dialog.getByText("1 device to add, 1 device to change, 1 unchanged, 1 row with errors.", { exact: true }),
  ).toBeVisible();
  await expect(dialog.getByText("New location: Office")).toBeVisible();
  await expect(dialog.getByText("Columns not imported: notes")).toBeVisible();

  const rows = dialog.getByRole("listitem").filter({ has: page.getByText(/^line \d+$/) });
  const laptop = rows.filter({ hasText: "line 2" });
  // Labelled with the device's name before the import (none yet: its MAC).
  await expect(laptop.getByText(LAPTOP)).toBeVisible();
  await expect(laptop.getByText("Changed", { exact: true })).toBeVisible();
  for (const change of ["name: Work laptop", "location: Office", "tags: laptop; work", "watched: false → true"]) {
    await expect(laptop.getByRole("listitem").filter({ hasText: change })).toBeVisible();
  }
  await expect(rows.filter({ hasText: "line 3" }).getByText("New", { exact: true })).toBeVisible();
  const broken = rows.filter({ hasText: "line 4" });
  await expect(broken.getByText("Error", { exact: true })).toBeVisible();
  await expect(broken).toContainText("bogus");

  // Unchanged rows are hidden until asked for.
  await expect(rows.filter({ hasText: "line 5" })).toHaveCount(0);
  await dialog.getByLabel("Show unchanged rows").check();
  await expect(rows.filter({ hasText: "line 5" }).getByText("Unchanged", { exact: true })).toBeVisible();

  // The preview wrote nothing.
  expect(await devices(request)).toHaveLength(3);

  await dialog.getByRole("button", { name: "Import 2 devices" }).click();
  await expect(
    dialog.getByText("Imported: 1 device added, 1 device changed, 1 unchanged, 1 row with errors skipped.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(dialog.getByText("Created location: Office")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Choose another file" })).toBeDisabled();
  await dialog.getByRole("button", { name: "Close" }).first().click();
  await expect(dialog).toBeHidden();

  // The list shows the imported devices without a reload.
  await expect(page.getByText("Work laptop")).toBeVisible();
  await expect(page.getByText("New camera")).toBeVisible();

  const list = await devices(request);
  expect(list).toHaveLength(4);
  const imported = list.find((d) => d.name === "Work laptop");
  expect(imported).toMatchObject({
    macs: [LAPTOP],
    name_source: "user",
    location_name: "Office",
    tags: ["laptop", "work"],
    watched: true,
  });
  expect(list.find((d) => d.name === "New camera")).toMatchObject({ macs: ["aa:00:00:00:0d:03"] });
});

test("an unedited export changes nothing", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Switch")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Export CSV" }).click();
  const file = await (await download).path();

  const dialog = await openImport(page);
  await choose(page, file);
  await expect(dialog.getByText("3 unchanged.", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
});

test("cancelling writes nothing and starts over next time", async ({ page, request }) => {
  let dialog = await openImport(page);
  await choose(page, EDITED);
  await expect(dialog.getByRole("button", { name: "Import 2 devices" })).toBeEnabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  expect(await devices(request)).toHaveLength(3);

  // Reopened without a reload: the last file and its preview are gone.
  dialog = await openImport(page, { reload: false });
  await expect(dialog.getByRole("button", { name: "Choose a CSV file" })).toBeVisible();
  await expect(dialog.getByText(/to add|to change/)).toHaveCount(0);
  await expect(dialog.getByText("devices.csv")).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();
});

test("a file that is not a device list says why", async ({ page }) => {
  const dialog = await openImport(page);
  await choose(page, { name: "numbers.csv", csv: "a,b\n1,2\n" });
  await expect(dialog.getByText(/needs a header row with a name or macs column/)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Import", exact: true })).toBeDisabled();

  // Another file can be tried right away.
  await choose(page, EDITED);
  await expect(dialog.getByText(/needs a header row/)).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Import 2 devices" })).toBeEnabled();
});
