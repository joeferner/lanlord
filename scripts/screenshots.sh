#!/usr/bin/env bash
# Takes the README screenshots (docs/screenshots/*.png) from a made-up network.
# See usage below, or run: scripts/screenshots.sh --help
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  cat <<'USAGE'
Usage: scripts/screenshots.sh [options]

Builds the frontend and lanlord, fills a new SQLite database with a made-up
home network (examples/demo_seed.rs), serves it on 127.0.0.1 with scanning
off, and saves screenshots of the device list, a device page, the events
feed and the settings to docs/screenshots/.

Nothing comes from the network this runs on: scanning and the SSDP, mDNS and
DHCP listeners are off, no router is configured, and LANLORD_* variables
from the environment (and .env) are not used.

Options:
  --out DIR   where to save the PNGs (default: docs/screenshots)
  --dark      dark theme
  --port N    port for the demo server (default: 8687)
  --keep      leave the demo server running afterwards, to look around
  -h, --help  show this help
USAGE
}

out=docs/screenshots
theme=light
port=8687
keep=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      out=${2:?--out needs a folder}
      shift
      ;;
    --dark) theme=dark ;;
    --port)
      port=${2:?--port needs a number}
      shift
      ;;
    --keep) keep=true ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "screenshots.sh: unknown option: $1" >&2
      echo "Try: scripts/screenshots.sh --help" >&2
      exit 2
      ;;
  esac
  shift
done
out=$(realpath -m "$out")

# Only the settings below: no config file, router or listen address from the
# environment.
while IFS= read -r var; do
  unset "$var"
done < <(compgen -e | grep '^LANLORD_' || true)

echo "Building the frontend..." >&2
(
  cd frontend
  [[ -d node_modules ]] || npm ci
  npm run build
  npx playwright install chromium
)

echo "Building lanlord and the demo seed..." >&2
cargo build --bin lanlord --example demo_seed

work=$(mktemp -d)
server=
cleanup() {
  [[ -n $server ]] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

target/debug/examples/demo_seed "$work/demo.db"

base="http://127.0.0.1:$port"
LANLORD_DATABASE_URL="sqlite://$work/demo.db" \
  LANLORD_LISTEN="127.0.0.1:$port" \
  LANLORD_SCAN__ENABLED=false \
  LANLORD_AUTH__MODE=none \
  RUST_LOG=warn \
  target/debug/lanlord >"$work/lanlord.log" 2>&1 &
server=$!
for _ in $(seq 1 50); do
  curl -fs -o /dev/null "$base/readyz" && break
  kill -0 "$server" 2>/dev/null || { cat "$work/lanlord.log" >&2; exit 1; }
  sleep 0.2
done
curl -fs -o /dev/null "$base/readyz" || { echo "lanlord did not start; log:" >&2; cat "$work/lanlord.log" >&2; exit 1; }

(cd frontend && SCREENSHOT_THEME=$theme node scripts/screenshots.mjs "$base" "$out")

if $keep; then
  echo "Demo server: $base (Ctrl-C to stop)" >&2
  wait "$server"
fi
