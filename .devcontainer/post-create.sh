#!/usr/bin/env bash
# Runs once after the container is created.
set -euo pipefail

# New volumes are owned by root; hand them to the dev user.
sudo chown vscode:vscode /home/vscode/.config/gh /home/vscode/.claude

# Chromium (and its system libraries) for the Playwright MCP server in .mcp.json,
# which lets Claude Code drive the web UI. Installed with the playwright that
# @playwright/mcp bundles so the browser build matches; keep the version in
# step with .mcp.json.
npx -y -p @playwright/mcp@0.0.86 playwright install --with-deps chromium
