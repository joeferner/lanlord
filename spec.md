I would like to build a tool similar to https://github.com/netalertx/NetAlertX and https://github.com/aceberg/WatchYourLAN to run
on my local k8s cluster to monitor device connection history.

The project is intended to be **public** so others can use it: nothing may be hard-coded to my environment
(Deco, Authentik, my subnet). Every integration is optional and configurable.

# Requirements

- Fast modern web interface
- Scan the network on a periodic basis for new devices
- Show a list of online and offline devices
- Keep a history of online/offline devices
- Fields
  - Name
  - Location (Drop down with ability to add new)
  - Tags (free-form, multiple per device, e.g. IoT, family, work)
  - MAC (one or more, see Randomized MACs)
  - Vendor (from MAC OUI lookup) and inferred device type / icon
  - IP Address (IP Address history)
  - Comments
  - Static IP Checkbox
  - Watched Checkbox (enables up/down alerts, see Alerts)
- OIDC/OAuth (I use Authentik, but any OIDC provider should work)
- Integration with Deco unofficial API to get names and static IP
- Storage in a configurable SQL database (I use Postgres but would like sqlite as an option for development)
- Ideally some device introspection like Fing does to determine additional info
  - mDNS / Bonjour
  - UPnP/SSDP
  - SNMP
  - DHCP fingerprinting
  - nmap -O -sV
- Alerts for new devices and for watched devices going down/up
- Prometheus metrics
- Public REST API with API tokens, an OpenAPI spec and an HTML API UI for trying the endpoints manually
- Written in Rust
- Deployed with a Helm chart

# Design Decisions

## Deployment / Scanning

- Runs as a single pod on the k8s cluster with `hostNetwork: true` and the `NET_RAW` + `NET_ADMIN` capabilities so it can
  ARP scan and receive mDNS/SSDP/DHCP broadcast traffic on the LAN.
  - The pod has to be pinned (nodeSelector/affinity) to a node with an interface on the LAN.
  - `replicas: 1` (`Recreate` strategy) so that two scanners never run at once.
  - The web UI port must not collide with other hostNetwork services on the node; make it configurable.
- Scope is a **single subnet**. The interface and CIDR are configurable, with the defaults auto-detected from the host's
  default route.
- Discovery:
  - Active: periodic ARP sweep of the subnet (**default every 5 minutes**, configurable in the UI), plus one at startup
    and on demand ("Scan now"). Two paced request rounds, then a 2 s wait for replies; any ARP packet seen during the
    sweep counts as presence. Subnets larger than /16 are refused. If raw sockets are not permitted the server still
    runs and the error is shown in the UI.
  - Passive (continuous): listen for ARP, DHCP, mDNS and SSDP traffic so that devices are noticed between sweeps.
  - Router integration (e.g. Deco) polled on the same interval as the sweep.
- Ship as a multi-arch container image (amd64/arm64) published to GHCR, and a **Helm chart**.

## Device Presence and History

- A device is **online** if it was seen (by ARP reply, passive traffic or the router client list) within the last N sweeps
  (**default N = 3**, a runtime setting). Each device counts consecutive missed sweeps; any sighting resets it.
- New MACs found by a sweep become new devices. The machine running lanlord is recorded as a device too.
- History records state transitions (online → offline, offline → online) with timestamps, plus IP address changes.
- Retention: raw events are pruned after a configurable number of days (**default 90**).
- Views: device list (filter by online/offline, location, tag, watched, new/unknown), device detail with timeline
  (presence and IP history), and an events feed.

## Device Names

- Each field that can be filled in automatically stores where its value came from (`user`, `router`, `mdns`, `dhcp`, ...).
- The router (Deco) name is used automatically for new devices and for devices with no name set.
- A name set by the user is never overwritten by automatic sources. Clearing it lets automatic names fill in again.
- The Watched flag is never set automatically (not even for static-IP devices).

## Randomized / Private MACs

- Detect locally administered MACs (the second-least-significant bit of the first octet) and flag them in the UI.
- Modern phones, tablets and laptops use a private MAC per network that mostly stays fixed, but changes when the
  network is forgotten and rejoined, the device is reset, or the OS rotates it (e.g. iOS "Rotating"). Each change leaves
  an offline duplicate behind, so the main problem is clutter, not identity.
- **Forget stale random-MAC devices** automatically: a device whose MACs are all random, offline and not seen for
  `forget_random_mac_days` (default 30; 0 = never), that the user never touched (no user name, type, location, comments,
  tags or grace period; not known, not watched), is deleted with its history.
- A device can have multiple MACs. Users can **merge** a newly seen device into an existing one, which moves its MAC and
  history to the existing device, e.g. to keep a name, watch flag and history across a MAC change.
- **Merge suggestions**: a new random-MAC device that sends the same specific identity as an offline one (DHCP host name
  with the same fingerprint, mDNS host name, router nickname) is suggested for merging. Generic names (`iPhone`,
  `phone`, `android-…`) never are. Merges are never automatic: a wrong merge mixes two devices' history.

## Deep Introspection

- Passive listeners (mDNS, SSDP, DHCP fingerprinting) run continuously and update device info as data arrives.
- UPnP descriptions are fetched as SSDP announcements arrive: when a root device is new or rebooted, or once a day
  (see the roadmap, phase 7). Rescan can force one.
- Active probes (`nmap -O -sV`, SNMP) run:
  - once automatically when a device is first seen
  - on demand from a "Rescan" button on the device page
- Active probes run in a rate-limited background job queue so they never block the presence sweep.
- Results are stored per device with a timestamp (raw output kept for inspection, key fields parsed: OS guess, open
  ports/services, hostname, model, manufacturer).
- `nmap` is shelled out to (bundled in the image); everything else is native Rust where practical.

## Router Integrations (Deco first)

- Router integrations sit behind a `RouterIntegration` trait so that others can add support for their routers
  (OpenWrt, UniFi, pfSense, ...). All of them are optional and disabled by default.
- **Deco** (router mode, so it is the DHCP server) provides the client list (names, MAC, IP, online state) and DHCP
  address reservations.
- Use: device names (see Device Names), the Static IP flag (from reservations) and online presence as an extra signal.
- The unofficial API uses an encrypted login with the Deco admin password. It will probably have to be ported to Rust from an
  existing implementation (e.g. the Python `tplinkrouterc6u` library).
- Read-only in v1 (no creating reservations from lanlord).

## Alerts

- Event types:
  - **New device**: a MAC that has never been seen before joins the network.
  - **Watched device down**: a device with the *Watched* flag is offline longer than a grace period.
  - **Watched device back up**: sent only if a "down" alert was sent before it.
- Up/down alerts apply **only to watched devices** (e.g. printers, speakers, servers), never to devices like phones that
  come and go.
- **Down grace period** so that reboots and firmware updates don't trigger alerts: **default 10 minutes**, configurable
  globally and per device.
- Notification channels behind a pluggable `Notifier` trait so that more channels can be added later. v1 ships:
  - ntfy
  - Gotify
- Configure channels and route event types to them in the UI.

## Authentication / Authorization

- OIDC login (any provider; tested with Authentik), Authorization Code flow with PKCE; server-side sessions.
- Role mapping from a configurable claim (default `groups`) with configurable group names:
  - **admin**: edit devices, locations, tags, settings, alert channels, API tokens
  - **viewer**: read-only
- API tokens (created by admins, scoped admin or read-only, hashed in the DB) for the REST API, for scripts and Home Assistant.
- Auth mode `none` for local development and for users who put their own auth proxy in front (logs a warning at startup).

## Configuration

- **Infrastructure settings** come from environment variables or a config file (ConfigMap/Secret): database URL, OIDC
  issuer/client ID/secret, group→role mapping, listen address/port, network interface/CIDR, router integration host and
  credentials.
- **Runtime settings** are edited in the UI and stored in the DB: scan interval, offline threshold, grace periods,
  retention, forgetting stale random-MAC devices, alert channels and rules, introspection toggles.
- Every setting has a documented default; the app starts with zero configuration (SQLite, auth `none`,
  auto-detected interface).

## API and Metrics

- Versioned REST API (`/api/v1`) that the React app also uses: no private endpoints.
- OpenAPI 3.1 spec generated from the Rust code with `utoipa` (handlers, request/response schemas, error type, auth
  schemes), served at `/api/openapi.json`.
- Interactive HTML API UI at `/api/docs` (Scalar, via `utoipa-scalar`; Swagger UI as a fallback) for trying the endpoints
  manually, including authentication with an API token.
- The frontend's TypeScript API client is generated from the OpenAPI spec so the two can't drift apart.
- Server-Sent Events endpoint so the UI updates live (device online/offline, new device).
- `/metrics` Prometheus endpoint: devices total/online/offline/new, scan duration, scan errors, router poll status,
  introspection queue depth, alerts sent/failed.
- `/healthz` and `/readyz` for k8s probes.

## Tech Stack

- **Backend**: Rust, `tokio`, `axum`, `utoipa`.
- **DB**: `sqlx` with Postgres (production) and SQLite (development); migrations for both, run at startup. Queries are
  written once and compiled for both backends (native pools, not sqlx's `Any` driver, which cannot decode SQLite
  booleans or timestamps). Postgres uses native `BOOLEAN`/`TIMESTAMPTZ` columns.
- **Frontend**: React + TypeScript (Vite), built to static files and embedded in the Rust binary (`rust-embed`), so the
  image contains only one artifact. Tailwind CSS with shadcn/ui components on Base UI primitives (copied into the repo,
  accessible dialogs/selects/menus), TanStack Query for data fetching, `openapi-fetch` + `openapi-typescript` for the
  generated API client. (TanStack Table can be added when the device list needs more than sorting and filtering.)
- **Packet capture / ARP**: `pnet` or raw sockets for ARP; UDP listeners for mDNS (own DNS parser: only A/PTR/SRV/TXT are needed) and SSDP; a filtered packet socket for DHCP.
- **OUI database**: IEEE OUI list bundled at build time and refreshable.

## Development Environment

- VS Code devcontainer (`.devcontainer/`, based on `devcontainer-templates/rust`) with host networking and
  `NET_RAW`/`NET_ADMIN`, so the scanner can be run against the real LAN during development. Includes Node (for the
  frontend), Docker CLI + Compose (host daemon; `compose.yaml` starts Postgres for development and tests), nmap,
  arp-scan, snmp tools, sqlite3, psql and sqlx-cli.
- The container user is non-root: give the dev binary raw-socket rights with
  `sudo setcap cap_net_raw,cap_net_admin+eip target/debug/lanlord` (or run it with `sudo`).

## Open Source Project Hygiene

- License: MIT.
- README with screenshots, quick start (`docker run` and Helm), and a configuration reference.
- GitHub Actions CI: fmt, clippy, tests (SQLite + Postgres), frontend lint/build, image build, Helm lint; release
  workflow publishes the image and chart.
- CONTRIBUTING notes on how to add a router integration or notifier.

# Roadmap

We build this in small, usable steps. Each phase ends with something that runs.

1. **Skeleton + MVP scan**
   - [x] Cargo project, axum server, config loading, SQLite + Postgres via sqlx with migrations.
   - [x] ARP sweep of one subnet on an interval; devices table (MAC, IP, first/last seen, online state). Also: scan
     status + "Scan now" (`/api/v1/scan`), runtime settings (`/api/v1/settings`, Settings dialog).
   - [x] REST API (list/get/update devices, locations) with OpenAPI spec and `/api/docs`. Also: add/delete devices by
     hand, location rename/delete, `/healthz`, `/readyz`.
   - [x] React app: device list (online/offline), edit name/location/comments/static IP.
   - [x] Auth mode `none` only.
2. **History & richer devices**
   - [x] Presence and IP history, device detail timeline, events feed, retention pruning. Events are `new`,
     `online`, `offline` (stamped with the last sighting) and `ip_change`, served by `/api/v1/events` and
     `/api/v1/devices/{id}/events` (newest first, cursor paging). History older than the `retention_days` setting
     (default 90) is pruned hourly.
   - [x] Tags: free-form, several per device, unique ignoring case. Assigned with `tags` on the device endpoints
     (unknown tags are created, unused ones deleted); `/api/v1/tags` lists, renames and deletes them;
     `/api/v1/devices?tag=` filters. UI: tag picker in the edit panel, Tags column and filter, Tags dialog.
   - [x] OUI vendor lookup: IEEE MA-L/MA-M/MA-S snapshot compiled in (`data/oui.tsv`, refreshed by
     `scripts/update-oui.sh`), longest prefix wins, no vendor for locally administered MACs. `oui.path` adds newer
     IEEE CSVs at startup. `vendor` on devices; Vendor column, search, edit panel and device page.
   - [x] Device-type icons: 18 types (`device_type` on devices). Guessed from the name and single-purpose vendors
     (`src/device_type.rs`), or set by the user (`device_type_user`; `null` = automatic). Icon in the list and on the
     device page, type picker in the edit panel.
   - [x] Random-MAC flag: `random_mac` on devices (a locally administered MAC), `?random_mac=` filter; marked next to
     the MAC in the list ("Random MAC" instead of a vendor), the edit panel and the device page.
   - [x] Live updates via SSE: `GET /api/v1/stream` sends `change` events naming the topics that changed (devices,
     events, scan, settings, locations, tags), from the scanner, retention pruning and API writes. The UI refetches
     only those; polling drops to every 5 minutes while connected. Streams close on shutdown.
3. **Packaging & first deploy**
   - [x] Multi-arch container image: `Dockerfile` cross-compiles for linux/amd64 and linux/arm64 (Debian slim, non-root
     uid 10001, `cap_net_raw` file capability, SQLite in `/data`).
   - [x] Helm chart (`charts/lanlord`): `hostNetwork`, `NET_RAW`, node pinning via nodeSelector/affinity, one replica
     with `Recreate`, configurable port, PVC for SQLite or a Postgres URL/Secret, Service, optional Ingress and
     ServiceMonitor.
   - [x] `/healthz`, `/readyz`, `/metrics` (Prometheus/OpenMetrics: sweeps, durations, new devices, presence changes,
     device counts by status/known/watched).
   - [x] CI: fmt, clippy, tests on SQLite and Postgres, OpenAPI/TS types up to date, frontend lint/build, Helm lint,
     image build + smoke test. Release on `vX.Y.Z` tags publishes the image and chart to GHCR.
   - [ ] First deploy to a real cluster.
4. **Authentication**
   - [x] OIDC login, group-based roles. `auth.mode = oidc`: Authorization Code + PKCE via `/auth/login`,
     `/auth/callback`, `POST /auth/logout` (also ends the provider session through `end_session_endpoint` when
     offered). Sessions in the database (hashed token, sliding expiry, `session_days`, default 7). Role from
     `groups_claim` (ID token, else userinfo): `admin_group` → admin, `viewer_group` → viewer (empty: everyone),
     neither → refused. API: reads need viewer, writes admin, cross-origin writes refused; `GET /api/v1/me`.
     `/healthz`, `/readyz`, `/metrics` and the API docs stay public. UI hides edit controls from viewers and shows
     the user with a logout button. Helm `config.auth.*`.
   - [x] API tokens (also usable in `/api/docs`). `Authorization: Bearer lanlord_…`; role admin or viewer, optional
     expiry (days), SHA-256 hash stored with a display prefix, `last_used_at` (updated at most once a minute).
     `/api/v1/tokens` (list, create, revoke) needs an admin session, not a token. A request with a token is judged
     by the token alone; token requests skip the cross-origin check. UI: Tokens dialog in the header (admins).
5. **Alerts**
   - [x] New-device and watched up/down alerts with grace period; ntfy and Gotify notifiers; alert settings UI.
     Settings `alert_new_devices`, `alert_ignore_random_mac` (no new-device alerts for random MACs) and
     `alert_down_grace_minutes` (default 10, counted from when the device is marked offline; per-device override
     `alert_grace_minutes`). More than 3 new devices in one sweep send one summary. Down alerts are sent once and
     stored on the device (`down_alerted`), so restarts neither repeat them nor lose the up alert; unwatching a
     device forgets it. Checked after every sweep and every 30 s. Channels (`/api/v1/alerts/channels`, admins
     only; tokens write-only): ntfy or Gotify behind the `Notifier` trait, each enabled or not and routed to
     new-device and/or watched alerts, with a test button (`POST …/{id}/test`). `lanlord_alerts_total` metric.
     UI: Alerts dialog in the header, grace override in the device edit panel.
6. **Deco integration**
   - [x] `RouterIntegration` trait, Deco client (port of the unofficial API), name auto-fill, static IP from
     reservations. Config `router.kind` (`none` | `deco`), `router.url`, `router.username` (`admin`),
     `router.password`, `router.tls_verify` (default off: self-signed). Polled alongside every sweep (60 s timeout):
     `admin/client?form=client_list` and `form=addr_reservation` (`getlist`); the session is kept and renewed when it
     expires. Online clients inside the swept subnet count as seen (ARP wins for the IP). Router names are stored per
     MAC (`mac_names`, ready for mDNS/DHCP names) and fill in devices without a user-set name, at once when the user
     clears a name. `static_ip_source` (`user` | `router` | `null`): reservations set the flag unless the user did;
     `PATCH static_ip: null` hands it back. A reservation list the firmware lacks leaves flags alone. Poll status in
     `GET /api/v1/scan` (`router`) and the scan bar; `lanlord_router_polls_total{router,result}`. Tested against a
     fake Deco (real crypto). On real hardware (3-unit mesh): login, `device_list` and reservations work, but
     `client_list` hangs until the Deco answers 502 after 60 s (`tplinkrouterc6u` suggests rebooting the main unit
     then). The poll therefore uses each part on its own (reservations first; client list with a 40 s timeout) and
     reports the failed part; a hang or 5xx does not trigger a new login. `traffic_stat` (`list`) answers with the
     MACs of online clients (no names or IPs): a possible presence fallback.
   - [x] Router details on the device page (`GET /api/v1/devices/{id}/router`, the Deco card): each poll also reads
     the units (`admin/device?form=device_list`: model, role, firmware, backhaul, internet status) and each unit's
     client list (`client_list` with the unit's MAC, 10 s each) to learn which unit a client is on. Stored as of the
     latest poll in `router_clients` (name, IP, online, band or wire, Deco client type, unit, reservation IP, raw
     entry) and `router_nodes`; a part the router could not read leaves what is stored alone. Router poll timeout
     raised to 120 s. Units are named `Deco <unit name>` (a router name: below user names, above mDNS and SSDP).
7. **Passive discovery**
   - [x] mDNS. Listens on UDP 5353 (shared: `SO_REUSEADDR`/`SO_REUSEPORT`) on the scan interface and queries at
     startup and after every sweep, from its own port (answers come back directly, RFC 6762 §6.7):
     `_services._dns-sd._udp.local`, then the instances of every listed type (plus well-known ones) and a reverse
     lookup of every online device's address. Records are matched to devices by address: a service's SRV host is
     resolved through the `A`/reverse records seen (sleep proxies answer for others), else the sender. Goodbyes are
     ignored; unchanged records are written at most every 10 minutes; records not seen for 30 days are dropped.
     Stored per MAC in `mdns_hosts` and `mdns_services` (TXT as JSON). The `mdns` name candidate (after router,
     DHCP; before SSDP): Google Cast `fn` (not cast groups), AirPlay/RAOP/companion-link/device-info/HomeKit instance
     names, printer instance names, file sharing/SSH/web instance names, then the host name unless it looks like a
     serial or ID. Models (Cast `md`, Apple model identifiers, `usb_MDL`/`ty`, RAOP `am`) and manufacturers
     (AirPlay `manufacturer`, `usb_MFG`, Apple) fill in after UPnP's; services hint at the type (printing, HomeKit,
     Matter, SmartThings). `GET /api/v1/devices/{id}/mdns`; mDNS card on the device page; runtime setting
     `mdns_enabled`; metric `lanlord_mdns_responses_total`.
   - [x] SSDP/UPnP. Listens on UDP 1900 (shared with other UPnP software: `SO_REUSEADDR`/`SO_REUSEPORT`) on the
     scan interface, and sends an `M-SEARCH` for root devices at startup and after every sweep. Announcements from
     the swept subnet are matched to devices by their current IP. The description at `LOCATION` is fetched (5 s
     timeout, 64 KiB max, no redirects, only from the announcing IP itself) when a root device is new, its
     BOOTID/CONFIGID changed (per UUID: Rokus announce two UUIDs at one location), the last fetch is a day old, or an
     hour after a failed one; one fetch at a time. Stored per MAC and location in `upnp_devices` (raw XML kept).
     `friendlyName` of the first-seen root becomes the `ssdp` name candidate (after router, DHCP, mDNS; a leading
     `<ip> - ` is dropped). Manufacturer, model and UPnP device type feed the vendor column (when the OUI gives
     none) and the type guess. `GET /api/v1/devices/{id}/upnp`; UPnP card on the device page; runtime setting
     `ssdp_enabled`; metrics `lanlord_ssdp_announcements_total`, `lanlord_upnp_fetches_total{result}`. The UPnP
     description fetch moved here from phase 8; Rescan can force one later.
   - [x] DHCP fingerprinting. A packet socket (`AF_PACKET`, `CAP_NET_RAW` as for ARP) on the scan interface with a
     classic BPF filter for unfragmented IPv4 UDP to port 67 sees the DISCOVER/REQUEST/INFORM messages clients
     broadcast (not the DHCP server's replies, not unicast renewals). Matched by `chaddr`. Stored per MAC (no foreign
     key: the first DISCOVER comes before the sweep) in `dhcp_clients`: options 12, 60, 55, 81, 50, the option codes
     in order, message type and count; unchanged messages written at most every 10 minutes; pruned with the
     retention setting. Option 12 (or 81's first label) is the `dhcp` name candidate unless it looks generated;
     synced when the message changes and after sweeps that add devices. OS guess from the vendor class (`MSFT`,
     `android-dhcp-N`, `dhcpcd-…:<os>-…:<arch>:<hardware>`, `udhcp`) or an exact parameter list (Windows, macOS, iOS,
     dhclient, NetworkManager, lwIP); `Device.os`; feeds the type guess after mDNS. `GET
     /api/v1/devices/{id}/dhcp`; DHCP card; runtime setting `dhcp_enabled`; metric `lanlord_dhcp_messages_total`.
   - [x] Forget stale random-MAC devices: hourly with retention pruning, setting `forget_random_mac_days` (default 30,
     0 = never); only devices whose MACs are all random, offline, last seen before the cutoff and untouched by the user
     (see Randomized / Private MACs).
   - [ ] Merge devices (random MACs): manual merge on the device page (moves MACs, names, events, tags; keeps the
     target's user fields), plus merge suggestions from DHCP host name + fingerprint, mDNS host name and router
     nickname, ignoring generic names.
8. **Active introspection**
   - [ ] Job queue, nmap `-O -sV`, SNMP, results on the device page, Rescan button.
9. **CSV Export**
   - [ ] Export device list to CSV

# Out of Scope (v1)

- Multiple subnets / VLANs and distributed scanner agents
- Writing changes back to the router
- Email, webhook and other notification channels (the trait allows them later)
- IPv6 neighbor discovery (nice to have later)

# Open Questions

- ~~Final public project name~~: decided on **lanlord** (the working name "netscan" was generic and already used by
  other projects).

# NetAlertX

## Pros

- Maintained
- Has the basic functionality I want

## Cons

- Slow out of date web interface
- Settings are a mess
- No Deco integration
- No device deep introspection

# WatchYourLAN

Not maintained
