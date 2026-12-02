#!/usr/bin/env bash
# Builds lanlord, grants the binary raw-socket rights (needed for the ARP
# sweep; lost on every rebuild) and runs it. Arguments are passed through.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build
sudo setcap cap_net_raw,cap_net_admin+eip target/debug/lanlord
exec target/debug/lanlord "$@"
