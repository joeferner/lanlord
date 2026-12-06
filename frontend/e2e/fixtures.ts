// Test fixtures: a lanlord of its own for every test, and its fake network.
//
//   import { test, expect } from "./fixtures";
//   test("...", async ({ page, network }) => {
//     await network.set({ hosts: [{ mac: "aa:00:00:00:00:10", ip: "192.168.1.10" }] });
//     await network.sweep();
//     await page.goto("/");
//   });
//
// `baseURL` points at the test's lanlord, so `page.goto("/")` and the
// `request` fixture (`request.get("/api/v1/devices")`) reach it.
//
// `page.goto` also waits until the page's live updates are connected: a
// change the server announces before that (a sweep right after the page
// loads) would otherwise not show until the slow safety-net poll.
import { type ChildProcess, spawn } from "node:child_process";
import { closeSync, openSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Page, test as base, expect } from "@playwright/test";
import { LANLORD_BIN } from "./paths";

/** A host that answers sweeps. A MAC listed twice answers for both addresses. */
export interface FakeHost {
  mac: string;
  ip: string;
  /**
   * Sleeps through broadcasts (a Wi-Fi device in power save): answers only the requests a sweep sends to the MAC of
   * a device that was online and missed the broadcasts. Default false.
   */
  misses_broadcasts?: boolean;
  /** The DHCP host name it sends, heard just before each sweep it answers (with an iOS fingerprint). */
  dhcp_hostname?: string;
}

/** A client in the fake router's client list. */
export interface FakeClient {
  mac: string;
  ip?: string;
  name?: string;
  /** Default true. */
  online?: boolean;
  /** `wired`, `2.4 GHz`, `5 GHz`, ... */
  connection?: string;
  /** MAC of the mesh unit a Wi-Fi client is connected to. */
  access_point?: string;
}

/** The fake network; see src/fake.rs. Fields left out take their defaults. */
export interface FakeState {
  /** Default 192.168.1.0/24. Hosts outside it do not answer. */
  cidr?: string;
  /** This machine, which answers every sweep. Default 02:00:00:00:00:01. */
  own_mac?: string;
  /** Default 192.168.1.2. */
  own_ip?: string;
  hosts?: FakeHost[];
  /** Used only when the test's lanlord has a router (`test.use({ router: true })`). */
  router?: {
    clients?: FakeClient[];
    /** `null`: the router cannot list them. */
    reservations?: FakeHost[] | null;
    /** Polls fail with this message. */
    error?: string | null;
  };
}

/** The summary of a sweep, as `GET /api/v1/scan` shows it. */
export interface SweepSummary {
  started_at: string;
  duration_ms: number;
  hosts_found: number;
  new_devices: number;
  came_online: number;
  went_offline: number;
  error: string | null;
}

/** Drives the fake network of a test's lanlord. */
export class FakeNetwork {
  constructor(private readonly url: string) {}

  /** Replaces the network. Takes effect at the next sweep. */
  async set(state: FakeState) {
    const res = await fetch(`${this.url}/fake-network`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(state),
    });
    if (!res.ok) throw new Error(`fake network: ${res.status} ${await res.text()}`);
  }

  /** Sweeps now; resolves when the sweep is recorded. */
  async sweep(): Promise<SweepSummary> {
    const res = await fetch(`${this.url}/fake-network/sweep`, { method: "POST" });
    if (!res.ok) throw new Error(`fake sweep: ${res.status} ${await res.text()}`);
    return (await res.json()) as SweepSummary;
  }

  /** Sets the network and sweeps it. */
  async sweepWith(state: FakeState) {
    await this.set(state);
    return this.sweep();
  }
}

interface Lanlord {
  url: string;
}

interface Options {
  /** Give the test's lanlord a fake router. Default false. */
  router: boolean;
  /** Its `base_path` (e.g. `/lanlord`); pages are then at `${basePath}/...`. Default: served at the root. */
  basePath: string;
  /** More `LANLORD_*` settings, e.g. another auth mode. Default: none. */
  env: Record<string, string>;
}

export const test = base.extend<{ lanlord: Lanlord; network: FakeNetwork } & Options>({
  router: [false, { option: true }],
  basePath: ["", { option: true }],
  env: [{}, { option: true }],

  lanlord: async ({ router, basePath, env: extraEnv }, use, testInfo) => {
    const dir = await mkdtemp(join(tmpdir(), "lanlord-e2e-"));
    const log = join(dir, "lanlord.log");
    const port = await freePort();
    const url = `http://127.0.0.1:${port}`;
    // Only the settings below: nothing from the environment that runs the tests.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("LANLORD_")));
    const out = openSync(log, "w");
    const server = spawn(LANLORD_BIN, [], {
      cwd: dir,
      stdio: ["ignore", out, out],
      env: {
        ...env,
        LANLORD_DATABASE_URL: `sqlite://${dir}/lanlord.db?mode=rwc`,
        LANLORD_LISTEN: `127.0.0.1:${port}`,
        LANLORD_AUTH__MODE: "none",
        LANLORD_FAKE_NETWORK__ENABLED: "true",
        LANLORD_FAKE_NETWORK__ROUTER: String(router),
        LANLORD_BASE_PATH: basePath,
        RUST_LOG: "lanlord=info",
        ...extraEnv,
      },
    });
    closeSync(out); // the server has its own copy
    try {
      await waitReady(url, server, log);
      await use({ url });
    } finally {
      await stop(server);
      if (testInfo.status !== testInfo.expectedStatus) {
        await testInfo.attach("lanlord.log", { path: log, contentType: "text/plain" });
      }
      await rm(dir, { recursive: true, force: true });
    }
  },

  baseURL: async ({ lanlord }, use) => use(lanlord.url),

  network: async ({ lanlord }, use) => use(new FakeNetwork(lanlord.url)),

  page: async ({ page }, use) => {
    const goto = page.goto.bind(page);
    page.goto = async (...args) => {
      const response = await goto(...args);
      await waitLive(page);
      return response;
    };
    await use(page);
  },
});

export { expect };

/**
 * Waits until the page's live-update stream is connected: until then the
 * menu button carries a warning dot (components/Layout.tsx), rendered with it.
 */
export async function waitLive(page: Page) {
  await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
  await expect(page.locator('[title^="Live updates disconnected"]')).toHaveCount(0);
}

/** A port nothing listens on right now. */
function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.once("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => (typeof addr === "object" && addr ? ok(addr.port) : fail(new Error("no port"))));
    });
  });
}

async function waitReady(url: string, server: ChildProcess, log: string) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (server.exitCode !== null) break;
    try {
      if ((await fetch(`${url}/readyz`)).ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`lanlord did not start; its log:\n${await readFile(log, "utf8")}`);
}

async function stop(server: ChildProcess) {
  if (server.exitCode !== null) return;
  const exited = new Promise((r) => server.once("exit", r));
  server.kill("SIGTERM");
  const timer = setTimeout(() => server.kill("SIGKILL"), 5_000);
  await exited;
  clearTimeout(timer);
}
