// Selecting several devices in the list to edit or delete them together. The checkboxes show only
// while selecting.
import { expect, test } from "./fixtures";

async function addDevices(request: import("@playwright/test").APIRequestContext, names: string[], extra = {}) {
  for (const [i, name] of names.entries()) {
    const mac = `aa:00:00:00:01:${(i + 16).toString(16)}`;
    // Addresses in name order: the list sorts by address.
    await request.post("/api/v1/devices", { data: { name, macs: [mac], ip: `192.168.1.${i + 10}`, known: false, ...extra } });
  }
}

test("select all, mark known, edit and delete", async ({ page, request }) => {
  await addDevices(request, ["Plug one", "Plug two", "Plug three"], { tags: ["old"] });
  await request.post("/api/v1/locations", { data: { name: "Garage" } });

  await page.goto("/");
  const table = page.getByRole("table");
  const rows = table.getByRole("row");
  await expect(rows.filter({ hasText: "Plug three" })).toBeVisible();
  await expect(table.getByRole("checkbox")).toHaveCount(0);

  // "Select all" takes the devices shown, not the one the startup sweep found.
  await page.getByLabel("Search devices").fill("plug");
  await page.getByRole("button", { name: "Select devices" }).click();
  const bar = page.getByRole("toolbar", { name: "Selected devices" });
  await expect(bar).toContainText("Select devices");
  await table.getByRole("checkbox", { name: "Select all 3 devices" }).click();
  await expect(bar).toContainText("3 selected");

  // The quick action for the common case right after install.
  await bar.getByRole("button", { name: "Mark known" }).click();
  await expect(bar).toContainText("Marked 3 known");
  await expect(page.getByLabel("Filter by status")).toContainText("unknown 1");
  await expect(bar.getByRole("button", { name: "Mark known" })).toHaveCount(0);

  // Edit: only the fields changed apply.
  await bar.getByRole("button", { name: "Edit" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Edit 3 devices");
  await dialog.getByLabel("Location").click();
  await page.getByRole("option", { name: "Garage" }).click();
  await dialog.getByLabel("Add tags").fill("plugs");
  await page.getByRole("option", { name: /plugs/ }).click();
  await dialog.getByRole("button", { name: "old" }).click();
  await dialog.getByRole("button", { name: "Apply to 3 devices" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(bar).toContainText("Updated 3 devices");
  for (const name of ["Plug one", "Plug two", "Plug three"]) {
    const row = rows.filter({ hasText: name });
    await expect(row).toContainText("Garage");
    await expect(row).toContainText("plugs");
    await expect(row).not.toContainText("old");
  }

  // Delete two of them: untick one first.
  await rows.filter({ hasText: "Plug two" }).click();
  await expect(bar).toContainText("2 selected");
  await bar.getByRole("button", { name: "Delete" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("Delete 2 devices?");
  await confirm.getByRole("button", { name: "Delete 2" }).click();
  await expect(bar).toContainText("Deleted 2");
  await expect(rows.filter({ hasText: "Plug one" })).toHaveCount(0);
  await expect(rows.filter({ hasText: "Plug three" })).toHaveCount(0);
  await expect(rows.filter({ hasText: "Plug two" })).toBeVisible();

  await bar.getByRole("button", { name: "Done selecting" }).click();
  await expect(bar).toHaveCount(0);
  await expect(table.getByRole("checkbox")).toHaveCount(0);
});

test("ctrl-click starts selecting, shift-click selects a range, Esc stops", async ({ page, request }) => {
  await addDevices(request, ["Alpha", "Bravo", "Charlie", "Delta"]);

  await page.goto("/");
  const table = page.getByRole("table");
  const rows = table.getByRole("row");
  await expect(rows.filter({ hasText: "Delta" })).toBeVisible();

  await rows.filter({ hasText: "Alpha" }).click({ modifiers: ["ControlOrMeta"] });
  const bar = page.getByRole("toolbar", { name: "Selected devices" });
  await expect(bar).toContainText("1 selected");
  // No sheet opened.
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await rows.filter({ hasText: "Charlie" }).click({ modifiers: ["Shift"] });
  await expect(bar).toContainText("3 selected");
  await expect(rows.filter({ hasText: "Bravo" })).toHaveAttribute("aria-selected", "true");
  await expect(rows.filter({ hasText: "Delta" })).not.toHaveAttribute("aria-selected", "true");

  // A filter that hides ticked devices leaves them out of the count.
  await page.getByLabel("Search devices").fill("alpha");
  await expect(bar).toContainText("1 selected");
  await page.getByLabel("Search devices").fill("");

  await page.locator("body").press("Escape");
  await expect(bar).toHaveCount(0);
  await expect(table.getByRole("checkbox")).toHaveCount(0);

  // Without selecting, a click opens the device again.
  await rows.filter({ hasText: "Bravo" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
});
