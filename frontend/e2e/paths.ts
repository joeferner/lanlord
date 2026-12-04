import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The repository root. */
export const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

/** lanlord built with the `fake-network` feature; LANLORD_BIN overrides it. */
export const LANLORD_BIN = process.env.LANLORD_BIN ?? `${REPO}/target/e2e/debug/lanlord`;
