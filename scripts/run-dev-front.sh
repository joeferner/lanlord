#!/usr/bin/env bash
# Installs the frontend dependencies and starts the Vite dev server on
# http://localhost:5173. It reloads on save and proxies /api to the backend
# (start that with scripts/run-dev.sh). Arguments are passed to Vite.
set -euo pipefail
cd "$(dirname "$0")/../frontend"
npm install
exec npm run dev -- "$@"
