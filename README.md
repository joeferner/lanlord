# lanlord

lanlord watches your home or small-office network and keeps a history of every device that joins it. It scans one
subnet on a schedule and shows which devices are online or offline. You can name devices and assign them to
locations, and get alerts when an unknown device appears or a device you care about goes down. It runs as a single
Rust binary with an embedded React web UI, stores data in SQLite or Postgres, and has a documented REST API. It is
built to run on Kubernetes (Helm chart) but works anywhere. Integrations such as OIDC login and router APIs are
optional.

> **Status:** early development. Today lanlord sweeps the subnet with ARP, keeps presence and IP history, and lets you
> name, tag and locate devices in the web UI or through the REST API. Alerts, login and router integrations come next.
> See the [roadmap](spec.md#roadmap).

## Install

lanlord needs to be on the network it watches: it sends ARP requests on one interface, which takes a raw socket
(`NET_RAW`). Images for linux/amd64 and linux/arm64 are published to `ghcr.io/joeferner/lanlord`. The image runs as a
non-root user (uid 10001) and keeps its SQLite database in `/data`.

### Docker

```sh
docker run -d --name lanlord --network host -v lanlord-data:/data ghcr.io/joeferner/lanlord
```

Then open <http://localhost:8686/>. Host networking puts the container on your LAN; Docker grants `NET_RAW` by
default. Pick the subnet or port with environment variables (see [Configuration](#configuration)), e.g.
`-e LANLORD_SCAN__CIDR=192.168.1.0/24 -e LANLORD_LISTEN=0.0.0.0:9000`.

### Kubernetes (Helm)

```sh
helm install lanlord oci://ghcr.io/joeferner/charts/lanlord \
  --namespace lanlord --create-namespace \
  --set nodeSelector."kubernetes\.io/hostname"=my-node
```

The pod uses the node's network (`hostNetwork: true`) and is pinned to a node on the subnet you want to watch. The
web UI listens on that node at `port` (default 8686), and a ClusterIP Service and optional Ingress point at it.
There is one replica, replaced with the `Recreate` strategy. SQLite lives on a PersistentVolumeClaim; for Postgres
set `database.url` or `database.existingSecret`. See [charts/lanlord/values.yaml](charts/lanlord/values.yaml) for
every option.

Because of host networking and the raw socket, the namespace must allow the `privileged`
[Pod Security](https://kubernetes.io/docs/concepts/security/pod-security-standards/) level:

```sh
kubectl label namespace lanlord pod-security.kubernetes.io/enforce=privileged
```

The container drops all capabilities except `NET_RAW` and leaves `allowPrivilegeEscalation` on. The binary gets
`NET_RAW` from a file capability, which the kernel ignores under `no_new_privs`.

### Health and metrics

- `/healthz`: the process is up (liveness).
- `/readyz`: the database answers (readiness).
- `/metrics`: Prometheus metrics in OpenMetrics format, such as `lanlord_scans_total`,
  `lanlord_scan_duration_seconds`, `lanlord_scan_last_success_timestamp_seconds`, `lanlord_new_devices_total`,
  `lanlord_presence_changes_total` and `lanlord_devices{status,known,watched}`. The chart can create a Prometheus
  Operator ServiceMonitor (`serviceMonitor.enabled`).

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
work on the API or UI. To turn scanning off instead, set `LANLORD_SCAN__ENABLED=false`.

By default lanlord sweeps the subnet of the interface with the default route (lowest metric) once at startup and then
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
LANLORD_DATABASE_URL=postgres://lanlord:lanlord@localhost:5432/lanlord cargo run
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
LANLORD_TEST_DATABASE_URL=postgres://lanlord:lanlord@localhost:5432/lanlord_test cargo test -- --test-threads=1
```

### Configuration

Settings come from defaults, then an optional TOML file (`--config lanlord.toml` or `LANLORD_CONFIG`), then
environment variables. Nested keys use `__` in variable names.

| Setting          | Environment variable      | Default                                   |
| ---------------- | ------------------------- | ----------------------------------------- |
| `listen`         | `LANLORD_LISTEN`          | `0.0.0.0:8686`                            |
| `database_url`   | `LANLORD_DATABASE_URL`    | `sqlite://lanlord.db?mode=rwc`            |
| `auth.mode`      | `LANLORD_AUTH__MODE`      | `none` (only mode for now)                |
| `scan.enabled`   | `LANLORD_SCAN__ENABLED`   | `true`                                    |
| `scan.interface` | `LANLORD_SCAN__INTERFACE` | interface of the default route            |
| `scan.cidr`      | `LANLORD_SCAN__CIDR`      | the interface's IPv4 subnet (/16 at most) |
| `oui.path`       | `LANLORD_OUI__PATH`       | none (built-in vendor list only)          |

Logging uses `RUST_LOG` (default `lanlord=info,tower_http=info`).

The UI gets live updates from a Server-Sent Events stream at `/api/v1/stream`. Behind a reverse proxy, make sure it
does not buffer that path (lanlord sends `X-Accel-Buffering: no`, which nginx and ingress-nginx honor) and allows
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
  metrics.rs    Prometheus metrics (/metrics)
data/oui.tsv    built-in MAC vendor list (scripts/update-oui.sh)
examples/       oui_compact: converts IEEE CSVs to data/oui.tsv
migrations/     SQL migrations per database
frontend/       React + TypeScript + Vite + Tailwind + shadcn/ui web UI (pages/ are the routes)
tests/          end-to-end API and presence tests
charts/lanlord/ Helm chart
Dockerfile      multi-arch image (cross-compiles; no QEMU for the Rust build)
.github/        CI (checks, tests on SQLite and Postgres, image and chart) and release workflows
```

### Releasing

Set the version in `Cargo.toml`, commit, and push a matching tag (`git tag v0.2.0 && git push origin v0.2.0`). The
release workflow publishes the image (`X.Y.Z`, `X.Y` and `latest`) and the Helm chart to GHCR and creates a GitHub
release.

## License

[MIT](LICENSE)
