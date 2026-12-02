# netscan

netscan watches your home or small-office network and keeps a history of every device that joins it. It scans one
subnet on a schedule and shows which devices are online or offline. You can name devices and assign them to
locations, and get alerts when an unknown device appears or a device you care about goes down. It runs as a single
Rust binary with an embedded React web UI, stores data in SQLite or Postgres, and has a documented REST API. It is
built to run on Kubernetes (Helm chart) but works anywhere. Integrations such as OIDC login and router APIs are
optional.

> **Status:** early development. Today netscan sweeps the subnet with ARP, tracks which devices are online, and lets you
> edit them in the web UI or through the REST API. History, alerts, login and router integrations come next. See the
> [roadmap](spec.md#roadmap).

## Development

### Environment

The easiest setup is the VS Code devcontainer in [`.devcontainer/`](.devcontainer/) (**Dev Containers: Reopen in
Container**). It includes Rust, Node, sqlx-cli, the Docker CLI with Compose, and network tools (nmap, arp-scan,
tcpdump). It uses host networking, so the scanner can reach your LAN and the ports it opens are reachable on the host.

Without the devcontainer you need a recent stable Rust toolchain and Node.js 22 or newer.

### Running the app

The backend serves the API and the web UI on port 8686. The ARP sweep needs raw-socket rights (`CAP_NET_RAW`), which
the devcontainer user does not have, and `setcap` has to be repeated after every build. The script does both:

```sh
scripts/run-dev.sh             # cargo build + sudo setcap + run; arguments are passed through
```

Plain `cargo run` works too, but every sweep fails with a permission error, shown in the UI. That's fine when you only
work on the API or UI. To turn scanning off instead, set `NETSCAN_SCAN__ENABLED=false`.

By default netscan sweeps the subnet of the interface with the default route (lowest metric) once at startup and then
every 5 minutes. Each sweep records history events (new device, online, offline, IP change), shown on the **Events**
page and on each device's page. The interval, the number of missed sweeps before a device counts as offline
(default 3) and how many days of history to keep (default 90) are edited under **Settings** in the UI.

- Web UI: <http://localhost:8686/>
- API docs (try the endpoints): <http://localhost:8686/api/docs>
- OpenAPI spec: <http://localhost:8686/api/openapi.json>

The UI is embedded from `frontend/dist`. Until you build it, `/` shows a hint page. To work on the UI, run the Vite dev
server next to the backend. It reloads on save and proxies `/api` to the backend:

```sh
cd frontend
npm install
npm run dev                    # http://localhost:5173
```

`npm run build` writes `frontend/dist`. Debug builds of the backend read it from disk, so a restart is not needed.
Release builds (`cargo build --release`) embed it into the binary, so build the frontend first.

### Changing the API

The frontend's TypeScript types are generated from the OpenAPI spec, which is generated from the Rust code
(`utoipa` annotations on the handlers). After changing an endpoint or a request/response type, run:

```sh
cd frontend && npm run gen:api   # updates frontend/openapi.json and src/api/schema.d.ts
```

Commit the generated files together with the Rust change.

### UI components

The UI uses [shadcn/ui](https://ui.shadcn.com) on [Base UI](https://base-ui.com). shadcn components are copied into
`frontend/src/components/ui/` and are ours to edit. Add one with `npx shadcn@latest add <component>` from `frontend/`.
Theme colors (teal primary) are CSS variables in `src/index.css`. Dark mode follows the OS setting.

### Database

SQLite is the default. Migrations live in `migrations/sqlite` and `migrations/postgres` and run at startup. Every
schema change needs a migration for **both**. To develop against Postgres, start it with Docker Compose:

```sh
docker compose up -d
NETSCAN_DATABASE_URL=postgres://netscan:netscan@localhost:5432/netscan cargo run
```

### Tests and checks

```sh
cargo test                                   # unit + API tests (in-memory SQLite)
cargo fmt --check && cargo clippy --all-targets -- -D warnings
(cd frontend && npm run lint && npm run build)
```

To run the API tests against Postgres (they delete all rows in the database you point them at):

```sh
docker compose up -d
NETSCAN_TEST_DATABASE_URL=postgres://netscan:netscan@localhost:5432/netscan_test cargo test -- --test-threads=1
```

### Configuration

Settings come from defaults, then an optional TOML file (`--config netscan.toml` or `NETSCAN_CONFIG`), then
environment variables. Nested keys use `__` in variable names.

| Setting          | Environment variable      | Default                                   |
| ---------------- | ------------------------- | ----------------------------------------- |
| `listen`         | `NETSCAN_LISTEN`          | `0.0.0.0:8686`                            |
| `database_url`   | `NETSCAN_DATABASE_URL`    | `sqlite://netscan.db?mode=rwc`            |
| `auth.mode`      | `NETSCAN_AUTH__MODE`      | `none` (only mode for now)                |
| `scan.enabled`   | `NETSCAN_SCAN__ENABLED`   | `true`                                    |
| `scan.interface` | `NETSCAN_SCAN__INTERFACE` | interface of the default route            |
| `scan.cidr`      | `NETSCAN_SCAN__CIDR`      | the interface's IPv4 subnet (/16 at most) |
| `oui.path`       | `NETSCAN_OUI__PATH`       | none (built-in vendor list only)          |

Logging uses `RUST_LOG` (default `netscan=info,tower_http=info`).

The UI gets live updates from a Server-Sent Events stream at `/api/v1/stream`. Behind a reverse proxy, make sure it
does not buffer that path (netscan sends `X-Accel-Buffering: no`, which nginx and ingress-nginx honor) and allows
long-lived responses; without the stream the UI falls back to polling.

Vendor names come from a snapshot of the IEEE MAC registry built into the binary. For newer data without a new
release, download `oui.csv`, `mam.csv` and `oui36.csv` from <https://standards-oui.ieee.org/> and point `oui.path` at
one file or a directory of them (e.g. a mounted ConfigMap). They are added on top of the built-in list at startup.

### Updating the vendor list

`scripts/update-oui.sh` downloads the IEEE registry and rewrites `data/oui.tsv`, which is compiled into the binary.
Run it before a release and commit the result.

### Project layout

```
src/
  main.rs       CLI (`serve`, `openapi`)
  config.rs     configuration loading
  web.rs        top-level router: API, docs, health probes, embedded UI
  api/          REST handlers (/api/v1) and OpenAPI definitions
  db/           queries, written once for SQLite and Postgres
  scan/         interface detection, ARP sweep, sweep scheduler
  retention.rs  hourly pruning of old history
  oui.rs        MAC vendor lookup
data/oui.tsv    built-in MAC vendor list (scripts/update-oui.sh)
examples/       oui_compact: converts IEEE CSVs to data/oui.tsv
migrations/     SQL migrations per database
frontend/       React + TypeScript + Vite + Tailwind + shadcn/ui web UI (pages/ are the routes)
tests/          end-to-end API and presence tests
```

## License

[MIT](LICENSE)
