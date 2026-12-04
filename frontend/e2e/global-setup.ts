// Builds what the tests run: the frontend (served from frontend/dist) and
// lanlord with the `fake-network` feature, in a target folder of its own so
// that it does not replace the normal debug build. Set E2E_SKIP_BUILD=1 when
// both are built already (CI builds them in steps of their own).
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { LANLORD_BIN, REPO } from "./paths";

export default function globalSetup() {
  if (!process.env.E2E_SKIP_BUILD) {
    const run = (cmd: string, args: string[], cwd: string) => execFileSync(cmd, args, { cwd, stdio: "inherit" });
    run("npm", ["run", "build"], `${REPO}/frontend`);
    run(
      "cargo",
      ["build", "--features", "fake-network", "--bin", "lanlord", "--target-dir", "target/e2e"],
      REPO,
    );
  }
  if (!existsSync(LANLORD_BIN)) {
    throw new Error(`no lanlord at ${LANLORD_BIN}; build it with the fake-network feature (see e2e/global-setup.ts)`);
  }
}
