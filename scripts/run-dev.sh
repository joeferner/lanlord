#!/usr/bin/env bash
# Builds lanlord, grants the binary raw-socket rights and runs it.
# See usage below, or run: scripts/run-dev.sh --help
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  cat <<'USAGE'
Usage: scripts/run-dev.sh [options] [-- lanlord arguments...]

Builds lanlord, grants the binary raw-socket rights (needed for the ARP sweep;
lost on every rebuild, so this asks for sudo) and runs it.

Options:
  --postgres  use the Postgres from compose.yaml (started if needed) instead
              of SQLite
  --oidc      log in with the Authentik from compose.yaml (profile `oidc`,
              started if needed); users (password = username):
              admin (admin role), viewer (read-only), outsider (refused)
  -h, --help  show this help

Arguments after `--` are passed to lanlord, e.g.
  scripts/run-dev.sh --postgres -- --config lanlord.toml

Settings such as the router password can go in a .env file in the project
root (KEY=value lines, git-ignored; see .env.example), which keeps them out
of your shell history.

Logging defaults to RUST_LOG=lanlord=debug.

Variables already set in the environment win over .env, and both win over
the ones set here, e.g. RUST_LOG, LANLORD_LISTEN, or LANLORD_AUTH__OIDC__REDIRECT_URL
for the Vite dev server (http://localhost:5173/auth/callback).
USAGE
}

postgres=false
oidc=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --postgres) postgres=true ;;
    --oidc) oidc=true ;;
    -h | --help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "run-dev.sh: unknown option: $1 (lanlord arguments go after --)" >&2
      echo "Try: scripts/run-dev.sh --help" >&2
      exit 2
      ;;
  esac
  shift
done

# KEY=value lines from .env, except variables the environment already sets.
# Values may be quoted as in a shell ("..." or '...').
if [[ -f .env ]]; then
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#"${line%%[![:space:]]*}"} # trim leading blanks
    [[ -z $line || $line == \#* ]] && continue
    line=${line#export }
    key=${line%%=*}
    if [[ ! $key =~ ^[A-Za-z_][A-Za-z0-9_]*$ || $line != *=* ]]; then
      echo "run-dev.sh: .env: ignoring line that is not KEY=value: $key..." >&2
      continue
    fi
    [[ -n ${!key+x} ]] && continue
    eval "export $line"
  done <.env
fi

services=()
$postgres && services+=(postgres)
$oidc && services+=(authentik-server authentik-worker)
if [[ ${#services[@]} -gt 0 ]]; then
  echo "Starting ${services[*]} (docker compose)..." >&2
  docker compose --profile oidc up -d --wait "${services[@]}"
fi

if $postgres; then
  : "${LANLORD_DATABASE_URL:=postgres://lanlord:lanlord@localhost:${POSTGRES_PORT:-5432}/lanlord}"
  export LANLORD_DATABASE_URL
fi

if $oidc; then
  issuer="http://localhost:${AUTHENTIK_PORT:-9000}/application/o/lanlord/"
  # Authentik applies its blueprint after it reports healthy; wait for the app.
  for _ in $(seq 1 60); do
    curl -fs -o /dev/null "${issuer}.well-known/openid-configuration" && break
    sleep 2
  done
  curl -fs -o /dev/null "${issuer}.well-known/openid-configuration" \
    || { echo "Authentik has no lanlord application at $issuer; see: docker compose logs authentik-worker" >&2; exit 1; }

  listen="${LANLORD_LISTEN:-0.0.0.0:8686}"
  port="${listen##*:}"
  : "${LANLORD_AUTH__MODE:=oidc}"
  : "${LANLORD_AUTH__OIDC__ISSUER_URL:=$issuer}"
  : "${LANLORD_AUTH__OIDC__CLIENT_ID:=lanlord}"
  : "${LANLORD_AUTH__OIDC__CLIENT_SECRET:=lanlord-dev-secret}"
  : "${LANLORD_AUTH__OIDC__REDIRECT_URL:=http://localhost:${port}/auth/callback}"
  export LANLORD_AUTH__MODE LANLORD_AUTH__OIDC__ISSUER_URL LANLORD_AUTH__OIDC__CLIENT_ID \
    LANLORD_AUTH__OIDC__CLIENT_SECRET LANLORD_AUTH__OIDC__REDIRECT_URL
  echo "OIDC login via $issuer (users: admin/admin, viewer/viewer, outsider/outsider)" >&2
fi

# Debug logs from lanlord (each probe run, SSDP fetches, ...) unless
# RUST_LOG is set in the environment or .env.
: "${RUST_LOG:=lanlord=debug}"
export RUST_LOG

cargo build
sudo setcap cap_net_raw,cap_net_admin+eip target/debug/lanlord
exec target/debug/lanlord "$@"
