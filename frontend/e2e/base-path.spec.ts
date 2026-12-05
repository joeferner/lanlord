// Served under a path prefix behind a reverse proxy (`base_path`): the page,
// its API requests, live updates and client-side routes all stay under it.
import { expect, test } from "./fixtures";

test.use({ basePath: "/lanlord" });

test("the web UI works under a path prefix", async ({ page, network }) => {
  const paths: string[] = [];
  page.on("request", (r) => paths.push(new URL(r.url()).pathname));

  // Waits for live updates (`/lanlord/api/v1/stream`) too.
  await page.goto("/lanlord/");
  await network.sweepWith({ hosts: [{ mac: "aa:00:00:00:00:10", ip: "192.168.1.10" }] });
  await expect(page.getByText("192.168.1.10").first()).toBeVisible();
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute("href", /^\/lanlord\/api\/v1\/devices\.csv/);

  await page.getByRole("link", { name: "Events" }).click();
  await expect(page).toHaveURL(/\/lanlord\/events$/);
  const joined = page.getByText("joined the network at 192.168.1.10");
  await expect(joined).toBeVisible();

  // A client-side route reloads: the server answers it with the page, whose
  // scripts load from under the prefix.
  await page.reload();
  await expect(joined).toBeVisible();

  // The prefix alone, without a trailing slash.
  await page.goto("/lanlord");
  await expect(page.getByRole("link", { name: "Export CSV" })).toBeVisible();

  expect(paths.filter((p) => p !== "/lanlord" && !p.startsWith("/lanlord/"))).toEqual([]);
});
