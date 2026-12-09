# lanlord

lanlord watches your home or small-office network and keeps a history of every device that joins it. It scans one
subnet on a schedule and shows which devices are online or offline. You can name devices and assign them to
locations, and get alerts when an unknown device appears or a device you care about goes down. It runs as a single
Rust binary with an embedded React web UI, stores data in SQLite or Postgres, and has a documented REST API. It is
built to run on Kubernetes (Helm chart) but works anywhere. Integrations such as OIDC login and router APIs are
optional.

> **Status:** early development. Today lanlord sweeps the subnet with ARP, keeps presence and IP history, and lets you
> name, tag and locate devices in the web UI or through the REST API, with optional OIDC login and API tokens. It sends
> new-device, up/down, static IP change and new open port alerts (ntfy, Gotify, webhook, email), reads names and reservations from TP-Link Deco
> routers, follows Z-Wave devices through Z-Wave JS UI, and learns names, models and operating systems from mDNS, SSDP/UPnP and DHCP. See the
> [open issues](https://github.com/joeferner/lanlord/issues) for what is planned.

## Screenshots

The devices below are made up (see [Screenshots](#screenshots-1) under Development).

![Device list: name, vendor and model, address, location and what each device is connected to, tags, and when it was last seen](docs/screenshots/devices.png)

<table>
  <tr>
    <td width="33%"><a href="docs/screenshots/device.png"><img src="docs/screenshots/device.png" alt="Device page: details, presence, IP history and timeline, then what the Deco, DHCP, SSDP/UPnP and mDNS report about it"></a></td>
    <td width="33%"><a href="docs/screenshots/events.png"><img src="docs/screenshots/events.png" alt="Events feed: devices joining, coming online, going offline and changing address"></a></td>
    <td width="33%"><a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" alt="Settings: scan interval, offline threshold, history, and the SSDP, mDNS and DHCP listeners"></a></td>
  </tr>
  <tr>
    <td align="center">Device page</td>
    <td align="center">Events</td>
    <td align="center">Settings</td>
  </tr>
</table>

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

If a Postgres operator keeps the password in its own Secret, point `database.passwordSecret` at it and leave the
password out of the URL. lanlord reads it from `LANLORD_DATABASE_PASSWORD` and picks up a rotated password when the pod
restarts. For example, with a CloudNativePG cluster and a managed role whose `kubernetes.io/basic-auth` Secret is
`pg-lanlord`:

```yaml
database:
  url: postgres://lanlord@pg-rw.postgres.svc:5432/lanlord
  passwordSecret:
    name: pg-lanlord # key defaults to `password`
```

### Behind a reverse proxy

At its own host name (`https://lanlord.example.com/`) lanlord needs nothing special. To serve it under a path
(`https://home.example.com/lanlord/`), set `base_path`:

```sh
LANLORD_BASE_PATH=/lanlord
```

lanlord then serves everything under `/lanlord/` (the web UI, `/lanlord/api/...`, `/lanlord/auth/...`,
`/lanlord/mcp`) and sends the browser there. It also still answers without the prefix, so a proxy may strip it or pass
it on, and health probes and Prometheus can keep using `/healthz`, `/readyz` and `/metrics` on the pod or container.
Opened directly rather than through the proxy, the UI is at `http://<host>:8686/lanlord/`. Login cookies are limited
to the prefix, so other apps on the same host do not get them.

With a prefix, the OIDC redirect URI includes it (`https://home.example.com/lanlord/auth/callback`), and so does the
MCP endpoint (`https://home.example.com/lanlord/mcp`). With Helm, set `config.basePath` and the ingress path:

```yaml
config:
  basePath: /lanlord
ingress:
  enabled: true
  hosts:
    - host: home.example.com
      paths:
        - path: /lanlord
          pathType: Prefix
```

The live updates are a long-lived Server-Sent Events response (`/api/v1/stream`); the proxy must not buffer it (lanlord
sends `X-Accel-Buffering: no`, which nginx honors) and must not time it out quickly. Examples with lanlord at
`192.168.1.5:8686`:

**nginx**

```nginx
location /lanlord/ {
    proxy_pass http://192.168.1.5:8686;  # no path: the prefix is passed on
    proxy_read_timeout 1h;               # live updates
}
```

**Traefik** (file provider)

```yaml
http:
  routers:
    lanlord:
      rule: Host(`home.example.com`) && PathPrefix(`/lanlord`)
      service: lanlord
  services:
    lanlord:
      loadBalancer:
        servers:
          - url: http://192.168.1.5:8686
```

**Caddy**

```caddyfile
home.example.com {
    handle /lanlord* {
        reverse_proxy 192.168.1.5:8686
    }
}
```

### Login (OIDC)

By default (`auth.mode = none`) there is no login and anyone who can reach lanlord can change everything; lanlord logs
a warning at startup. Use it only on a trusted network. If a login proxy already guards your apps, use
[`auth.mode = proxy`](#login-through-a-proxy-forward-auth) instead, so lanlord knows who is who.

With `auth.mode = oidc`, users log in with any OpenID Connect provider (Authentik, Keycloak, Authelia, Google, ...)
through the Authorization Code flow with PKCE. Their role comes from a groups claim in the ID token (or, if it is not
there, from the userinfo endpoint):

- **admin** (members of `auth.oidc.admin_group`, default `lanlord-admins`) can change devices, locations, tags and
  settings.
- **viewer** (members of `auth.oidc.viewer_group`, default `lanlord-viewers`) can look but not change. Set
  `viewer_group` to an empty string to let every user the provider authenticates in as a viewer.
- Anyone else is refused.

At the provider, create an OAuth2/OpenID client (confidential with a secret, or public) and register the redirect URI
`https://<lanlord host>/auth/callback` (with the prefix in front of `/auth` when lanlord is served
[under a path](#behind-a-reverse-proxy)). If the provider offers RP-initiated logout, logging out of lanlord also ends the
provider session; register `auth.oidc.post_logout_redirect_url` there if you set it. Make sure the groups claim is in
the ID token or userinfo: Authentik includes `groups` with the default `profile` scope, while Keycloak needs a group
mapper (or set `groups_claim = "realm_access.roles"` to use realm roles).

```sh
LANLORD_AUTH__MODE=oidc
LANLORD_AUTH__OIDC__ISSUER_URL=https://authentik.example.com/application/o/lanlord/
LANLORD_AUTH__OIDC__CLIENT_ID=lanlord
LANLORD_AUTH__OIDC__CLIENT_SECRET=...
LANLORD_AUTH__OIDC__REDIRECT_URL=https://lanlord.example.com/auth/callback
```

With Helm, set `config.auth.mode=oidc` and the `config.auth.oidc.*` values (the client secret preferably through
`config.auth.oidc.existingSecret`); the redirect URL defaults to the first ingress host (and `config.basePath`).

Logins are sessions stored in the database (the cookie holds a random token, the database only its hash), so they
survive restarts. A session lasts `session_days` (default 7) after the last visit. `/healthz`, `/readyz`, `/metrics`
and the API docs (`/api/docs`, `/api/openapi.json`) stay reachable without logging in; everything else needs a
session or an API token, and writes need the admin role.

### Login through a proxy (forward auth)

If Authelia, Authentik or oauth2-proxy already logs users in in front of your apps, let it do so for lanlord too:
with `auth.mode = proxy`, lanlord takes the user and their groups from the headers the proxy adds. The groups decide
the role as with OIDC (`auth.proxy.admin_group`, default `lanlord-admins`; `auth.proxy.viewer_group`, default
`lanlord-viewers`, empty for everyone the proxy lets through).

Anyone can send a `Remote-User` header, so lanlord believes these headers only on connections from
`auth.proxy.trusted_proxies`, the addresses the proxy connects from. Make that list as narrow as you can: lanlord
listens on the host network, so it can be reached without the proxy, and a request from anywhere else is not logged
in whatever its headers say. On Kubernetes the proxy (the ingress controller) connects from the pod network, e.g.
`10.42.0.0/16` on k3s. The proxy must also replace these headers on the requests it passes on rather than forward a
client's own; Authelia, Authentik and the examples below do.

```sh
LANLORD_AUTH__MODE=proxy
LANLORD_AUTH__PROXY__TRUSTED_PROXIES=10.42.0.0/16    # several: comma-separated
LANLORD_AUTH__PROXY__LOGOUT_URL=https://auth.example.com/logout
```

| Proxy        | Headers (`user_header`, `name_header`, `email_header`, `groups_header`)                        | Logout URL                                   |
| ------------ | ------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| Authelia     | `Remote-User`, `Remote-Name`, `Remote-Email`, `Remote-Groups` (the defaults)                      | `https://<authelia>/logout`                  |
| Authentik    | `X-authentik-username`, `X-authentik-name`, `X-authentik-email`, `X-authentik-groups`             | `https://<lanlord host>/outpost.goauthentik.io/sign_out` |
| oauth2-proxy | `X-Auth-Request-User`, `X-Auth-Request-Preferred-Username`, `X-Auth-Request-Email`, `X-Auth-Request-Groups` | `https://<lanlord host>/oauth2/sign_out` |

Groups may be separated by `,` or `|`. Without `logout_url` the web UI has no **Log out** item. When the proxy lets a
request through without a user, or with one in neither group, lanlord shows a page saying why.

**Caddy** with Authelia:

```caddyfile
lanlord.example.com {
    forward_auth authelia:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User Remote-Groups Remote-Name Remote-Email
    }
    reverse_proxy 192.168.1.5:8686
}
```

**Traefik** with Authelia (file provider):

```yaml
http:
  middlewares:
    authelia:
      forwardAuth:
        address: http://authelia:9091/api/authz/forward-auth
        authResponseHeaders: [Remote-User, Remote-Groups, Remote-Name, Remote-Email]
  routers:
    lanlord:
      rule: Host(`lanlord.example.com`)
      middlewares: [authelia]
      service: lanlord
```

API tokens work in this mode too and from any address, so scripts, Home Assistant and [MCP](#mcp-ai-assistants)
clients can call lanlord directly, or through the proxy if it passes requests with an `Authorization: Bearer` header
on (in Authelia, a `bypass` rule for `/api/` and `/mcp`). A browser logged in by the proxy cannot use `/mcp`. Writes
from the browser must come from lanlord's own pages (checked with `Sec-Fetch-Site`, or `Origin` against the forwarded
host), as with OIDC.

With Helm, set `config.auth.mode=proxy` and the `config.auth.proxy.*` values (`trustedProxies` is a list).

### API tokens

Scripts and integrations such as Home Assistant use API tokens instead of a login. An admin creates them in the web UI
(**Tokens** in the header), as read-only or admin, optionally expiring after 30, 90 or 365 days. The token is shown once;
lanlord stores only its hash and shows its first characters (`lanlord_Ab12…`) and when it was last used. Send it as a
bearer token:

```sh
curl -H "Authorization: Bearer lanlord_..." https://lanlord.example.com/api/v1/devices
```

In `/api/docs`, enter the token under authentication to try the endpoints with it. Revoking a token takes effect
immediately. Tokens cannot list or create tokens (that needs an admin logged in with a browser), so a leaked token
cannot be used to make new ones. Tokens are checked with `auth.mode = oidc` and `proxy`; with `none` the API is open
anyway.

### MCP (AI assistants)

lanlord serves an [MCP](https://modelcontextprotocol.io) endpoint at `/mcp` (Streamable HTTP, stateless), so AI
assistants can help identify devices and label them. Its tools:

| Tool | What it does | Role |
|---|---|---|
| `list_devices` | Devices, filtered by status, known, random MAC, tag, location, connected-to device, vendor, device type, days not seen, or `unnamed` (no name set by a person); 200 per page (`limit`, `offset`) | viewer |
| `get_device_evidence` | One device with its DHCP, mDNS, UPnP and router details, to work out what it is | viewer |
| `list_events` | New devices, online/offline and IP changes, for all devices or one | viewer |
| `list_locations` | Locations and their IDs | viewer |
| `list_addresses` | The address map: which IPs of the subnet are held, reserved or free, and a suggested free one | viewer |
| `update_device` | Name, device type, location, connection, comments, web UI link, known, tags | admin |

It needs an API token (not a login cookie), and the token's role applies: a read-only token is not offered
`update_device`. For example, with Claude Code:

```sh
claude mcp add --transport http lanlord https://lanlord.example.com/mcp \
  --header "Authorization: Bearer lanlord_..."
```

### Editing many devices at once

**Select** on the device list (admins), or Ctrl/Cmd-click on a device, shows checkboxes. Shift-click ticks a range,
and the header checkbox ticks every device shown. The bar at the bottom then marks the ticked devices as known, edits
them together (location, known, watched, type, add or remove tags), or deletes them. For example, to clean up old
devices, filter by **Not seen for** in Filters, tick them all and delete them. Esc or **Done** hides the checkboxes.
The API has the same actions: `POST /api/v1/devices/bulk-update` and `POST /api/v1/devices/bulk-delete`.

### Export and import (CSV)

**Export CSV** on the device list downloads the devices shown (`GET /api/v1/devices.csv`, with the list's filters).
**Import CSV** (admins) reads a file in the same format, to bring devices over from another tool or to edit many at once
in a spreadsheet (`POST /api/v1/devices/import`). Columns are found by name in any order (`mac` and `tag` work too);
imported are `name`, `macs`, `ip` (new devices only), `type`, `location` (created if missing), `connected_to` (a device
name, including devices the file adds), `connected_port`, `tags`, `comments`, `web_url`, `static_ip`, `watched` and
`known`, and the others are ignored. A row updates the device that has its MACs, or else adds one; a row without a MAC
matches a device without one by name. An empty cell leaves the field as it is, and a value the device already shows is
no change, so importing an unedited export changes nothing and automatic names stay automatic. The dialog shows what
each row would change, and rows it cannot import and why, before anything is written; the API does the same unless
given `apply=true`.

### Device names

A device you have not named takes the best name its sources give, in this order: the router, DHCP, mDNS (Bonjour),
SNMP, UPnP, NetBIOS and DNS; the sections below say what each one reports. Clearing a name you set brings the
automatic one back.

A local domain at the end of an automatic name is removed, so `nas.home.arpa`, `tv.lan` and `host.fritz.box` show as
`nas`, `tv` and `host`. Removed are common ones (`lan`, `local`, `home`, `home.arpa`, `localdomain`, `internal`,
`intranet`, `private`, `fritz.box`), the search domains of lanlord's own resolver (`/etc/resolv.conf`, usually the
router's domain) and those you list under **Local domains** in Settings (`local_domains`). Only listed domains go, the
longest that matches, so a name like `Mr. Smith's TV` or `my.device` stays as it is. The device page still shows each
source's full name.

### Router integration (TP-Link Deco)

lanlord can read your router's client list and DHCP reservations on every sweep (read-only). It then:

- counts clients the router reports online as seen, so devices that ignore ARP requests (sleeping phones) stay online.
  A router can keep a client "online" long after it left, so its word alone counts for an hour
  (`router_presence_max_minutes`; Settings: "Trust the router's "online" alone for"): after that, a device must also
  answer a sweep or be noticed passively, or drop off the router's list and come back. 0 always trusts the router,
- names devices after the router's client names, and the Deco units themselves `Deco <unit name>` (e.g. `Deco
  Basement`), unless you named the device yourself (clearing your name brings the router's back). The Deco gives
  some clients that send no host name another client's name; a router name that another device sends as its own host
  name, or that the router gives to several devices, is not used,
- ticks **Static IP** for devices with a DHCP address reservation, unless you set that box yourself (**Follow the
  router** in the edit panel hands it back),
- fills in **Connected to** for Wi-Fi clients with the Deco unit they are on (see [Connected to](#connected-to)),
- shows on the device page what the router reports: its name there, whether it is connected, by wire or which band,
  which Deco unit it is connected to, the Deco's own kind of device, and its reservation. A Deco unit's page shows the
  unit: model, main or satellite, backhaul, internet status, firmware and clients connected.

Supported: TP-Link Deco in router mode (the Deco is the DHCP server), through the unofficial local API its web UI uses.
Clients outside the swept subnet (e.g. the guest network) are ignored.

```sh
LANLORD_ROUTER__KIND=deco
LANLORD_ROUTER__URL=https://192.168.68.1     # the main Deco
LANLORD_ROUTER__PASSWORD=...                 # the Deco's local admin password
```

The Deco allows one web login at a time: lanlord keeps its session, but logging in on the Deco's web page logs lanlord
out (it logs in again at the next sweep) and vice versa. The Deco app is not affected. Some Decos stop answering the client list
(lanlord shows "Deco answered only in part"; reservations still work); other Deco tools suggest rebooting the main
Deco when that happens. Presence keeps working meanwhile: lanlord takes the online clients from the Deco's traffic
statistics, which have no names or addresses, and counts each one as seen at the address it last had. Older firmware without
reservations in its local API still provides names and presence. The scan bar shows the last poll and any error;
`lanlord_router_polls_total{router,result}` counts polls.

To add another router, see [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-router-integration).

### Z-Wave devices (Z-Wave JS UI)

lanlord can list the devices on a Z-Wave network next to the ones on the IP network, and alert when a watched one goes
offline. It reads them from [Z-Wave JS UI](https://github.com/zwave-js/zwave-js-ui): turn on its WebSocket server
(Settings → Home Assistant → **WS Server**, port 3000; it is on if Home Assistant connects to Z-Wave JS UI) and point
lanlord at it:

```sh
LANLORD_ZWAVE__URL=ws://zwave-js-ui.lan:3000
```

Each Z-Wave node, the USB stick included, becomes a device: named and placed as in Z-Wave JS UI (unless you set the
name or location in lanlord; clearing yours brings Z-Wave JS UI's back), with its manufacturer and model. Locations
that lanlord does not have yet are created. Z-Wave devices take tags, **Watched**, the down-alert grace period and alert
channels' device lists like any other; the device list's **Filters** → **Network** shows only them, or only the others.
A device's page shows what Z-Wave JS reports: status, node ID, network (home ID), Z-Wave or Long Range, power,
product, firmware, and lanlord's last ping. The first time lanlord reads a Z-Wave network it adds the nodes without
new-device alerts; nodes added to the network later get one. A node removed from the network goes offline, and its
device stays until you delete it.

A Z-Wave device is online while Z-Wave JS says it is alive (for battery devices, awake or asleep) and offline while
it is dead. Z-Wave JS only marks a device dead when talking to it fails, so a switch that was unplugged and that
nothing talks to would stay alive for ever. lanlord therefore pings every device that is always listening (mains
powered) or wakes every second or so (locks, shade motors), one at a time, every 5 minutes (`zwave_ping_minutes`;
Settings: "Ping Z-Wave devices every"; 0 turns it off). A device that does not answer is marked dead by Z-Wave JS,
in Home Assistant too, until it is heard again. Battery devices that sleep are not pinged: they would only answer
when they wake. lanlord does not change anything else in Z-Wave JS UI.

While lanlord cannot reach Z-Wave JS UI (it is restarting, say), Z-Wave devices keep their last state, so there is
no flood of down alerts. Settings shows the connection under System status, and after 10 minutes
(`zwave_connection_alert_minutes`; 0: never) an **integration down** alert goes to channels that take "Integrations
unreachable", followed by **back** when lanlord reconnects.

### Devices that sleep through sweeps

A sweep asks every address in the subnet who has it, in two rounds of broadcast ARP requests (one on a subnet larger
than /22, see below). A Wi-Fi device in power save often misses both: the access point sends broadcasts only at set times, and phones sleep through them. So the
devices that were online and did not answer are asked again, up to three times about 1.5 seconds apart, with a request
sent to their own MAC at the address they had. The access point keeps a frame for one device until it wakes, so it
still answers that one, and the sweep does not count it as missed. This adds a second or two to a sweep when anyone
is missing, and asks at most 256 devices. A device that moved to another address is found there by the broadcasts. A
device that has not been seen yet is not asked this way: it shows up once it answers a broadcast or sends ARP itself
(see below). `lanlord_scan_unicast_retries_total` counts the devices asked again and
`lanlord_scan_unicast_recovered_total` those that answered.

Some still drop off now and then. A device that went offline 4 times within 6 hours is marked **flapping** (an amber
pulse next to its status), and a watched one gets no down alert while it is: if it stays offline, the alert goes out
once those drops are older than the window. Set the count and window under Alerts (`flapping_offline_count`,
`flapping_window_hours`); a count of 0 turns this off.

### Between sweeps (passive presence)

Sweeps run every few minutes, and a phone that sleeps through one counts as missing it. Between sweeps lanlord keeps
listening and counts the traffic devices send anyway as a sighting:

- **ARP**: the sweep's raw socket stays open, so every ARP request or reply from the subnet (a device asking for the
  gateway, say) is seen. It gives the MAC and the address, and it is the only source that adds new devices before the
  next sweep.
- **DHCP**: a DISCOVER, REQUEST or INFORM, matched by MAC. A REQUEST also gives the device's address.
- **mDNS and SSDP**: any announcement or answer, matched by the sender's address (resolved with an ARP request). They
  never change a device's address.

Senders are only taken from the scanned subnet, and never at its network or broadcast address: some devices answer
ARP from the broadcast address, and devices from other subnets can share the segment. This applies to sweeps too.

A sighting does what a sweep finding the device does: it resets the missed-sweep count and updates last seen. New
devices and devices coming back are recorded as events and trigger the same alerts and probes as a sweep.

An offline device is not brought back by one sighting. Sleeping laptops and phones wake for a few seconds on a timer
(a Chromebook renews its DHCP lease about every 30 minutes) and are asleep again before the next sweep; counting each
wake-up would record an online/offline pair every time, with the MQTT updates and up/down alerts that go with it. So
the first sighting of an offline device only updates its last seen, and its page says it was heard (via DHCP, say) and
is likely asleep. It comes back online once it is heard again between 2 and 10 minutes after that first sighting, or
when a sweep finds it. Repeat sightings of a device that is already online are written at most once a
minute. A sighting never takes an address that another online device holds: a host with two interfaces on the
subnet (a laptop on a dock with Wi-Fi on) sends ARP with either address from either interface, and the sweep sorts out
which is whose. A sighting from an address the device already holds changes nothing; one from a new address means it
moved there, and until the next sweep that is its only address. `lanlord_sightings_total{source}` counts the sightings that were applied. Turn it off in Settings
(`passive_presence_enabled`); DHCP, mDNS and SSDP sightings also stop when those listeners are turned off.

### UPnP devices (SSDP)

TVs, streaming sticks, speakers, receivers, printers and routers announce themselves over SSDP. lanlord listens on UDP
port 1900 (shared with other UPnP software on the host) and asks once at startup and after every sweep. For each
device it reads the UPnP description once (and again when the device reboots or after a day) and shows its
manufacturer, model and the raw description on the device page. The device's own name (`friendlyName`) names devices
you have not named, after the router's, mDNS and SNMP names. The manufacturer stands in for the vendor in the devices list when the MAC registry has none
(random MACs), and both help guess the device type. Descriptions are fetched only from the announcing device's own
address. Turn it off in Settings (`ssdp_enabled`).

### Bonjour (mDNS)

Macs, iPhones, Google and Nest speakers, Chromecasts, AirPlay TVs and speakers, printers, NAS boxes and smart-home hubs
announce their host names and services over mDNS. lanlord listens on UDP port 5353 (shared with Avahi and other mDNS
software on the host) and asks at startup and after every sweep: which service types there are, which devices offer
them, and each online device's host name (reverse lookup of its address). Records are matched to devices by the
address their host name resolves to, so a sleep proxy answering for a sleeping Mac does not get the Mac's name. An
address from an earlier packet counts only for a few seconds, since addresses move; after that, a service belongs to
the device that sent it, or is skipped if a sleep proxy sent it.

The best name a device announces names devices you have not named, after the router's name and before UPnP: the name
set in the Google Home app, then AirPlay and other service names (`Living Room`), printer names, then the host name
unless it looks like a serial number or ID. The device page lists host names, services and their TXT records. Models
(Google Cast `md`, Apple model identifiers, printers' `usb_MDL`) and services (printing, HomeKit, Matter) help guess
the device type. Turn it off in Settings (`mdns_enabled`).

Host names, services and UPnP devices a device stops announcing are forgotten once the device has been seen for 30 days
without them. This also clears records that ended up on the wrong device when addresses moved. A device that is away
keeps what it announced, and so its name, until it comes back.

### DHCP fingerprints

Devices broadcast a DHCP request when they join or reconnect. lanlord is not the DHCP server; it only watches these
requests (a raw socket on the scan interface with a kernel filter for UDP ports 67 and 68: the same permission as the ARP
sweep, no privileged port, and no clash with a DHCP server on the same host). Requests carry the device's MAC, so they
are matched by MAC, and one that arrives before the sweep finds the device is used once it does.

The host name a device sends names devices you have not named (after the router's name, before mDNS and UPnP), unless
it looks generated (`android-1a2b…`). The vendor class (`MSFT 5.0`, `android-dhcp-14`, `dhcpcd-…:Raspberry Pi`) and
the list of options the client asks for (each DHCP client asks in its own order) give the operating system: Windows,
macOS, iOS, Android, Linux and microcontrollers (lwIP) are recognized; other lists are shown but not guessed. The OS
appears in the device details and helps guess the device type. Lease renewals go to the router directly and are not
seen. Turn it off in Settings (`dhcp_enabled`).

#### Unknown DHCP servers

A second DHCP server on the network (a router plugged in by a LAN port, a forgotten Pi-hole, a container that brought
its own) hands out wrong addresses, gateways or DNS servers. lanlord sees DHCP servers in two ways: in their replies,
when these are broadcast or sent to a relay agent (the capture also takes UDP port 68), and in a device's request
accepting an offer, which names the server it chose. Replies sent straight to a device are not seen on a switched
network, but the device's request is.

Trusted servers are the ones listed in `dhcp_trusted_servers` or, while that list is empty, the default gateway of the
scan interface. Any other server in the scanned subnet gets one **Unknown DHCP server** alert (to channels that take
them) and a `dhcp_server` event on its device, if lanlord knows it. If there is no default gateway and nothing is
listed, servers are only recorded. The Alerts dialog lists every server seen, with its device, how many clients it
served and whether it is trusted; **Trust** adds it to the list, along with the servers trusted until then (so trusting
your Pi-hole keeps the gateway trusted; **Untrust** the gateway if its DHCP should be off). Servers in other subnets
answer through a relay agent and are ignored. Servers not seen for the history period (`retention_days`) are forgotten,
and alerted on again if they come back. `GET /api/v1/dhcp/servers` lists them.

### Wake-on-LAN

**Wake** on a device's page (`POST /api/v1/devices/{id}/wake`, admins only) sends a Wake-on-LAN magic packet for each of
the device's MACs, as a UDP broadcast to port 9 on the scanned subnet (e.g. `192.168.1.255`). It needs no special
permission and works with scanning turned off. The device must have Wake-on-LAN turned on (in its BIOS or network
settings, usually only for a wired connection) and be on the scanned network: routers do not pass broadcasts to other
subnets. Nothing answers the packet, so the device shows as online once a sweep or a passive sighting finds it.

### Active probes and Rescan

Everything above comes from listening or from the router. Active probes ask a device directly what it runs (open
ports and services, operating system, model). They run from their own queue, one device at a time with a short pause
between devices and a 5-minute limit per probe, so they never hold up the presence sweep. Before probing, lanlord
checks with an ARP request that the device still holds the address it was last seen at; if another device (or nothing)
answers there, nothing is sent, and the run is recorded as failed with the reason. A device is probed once when
the sweep first sees it, and again when you press **Rescan** on its page (`POST /api/v1/devices/{id}/rescan`).
After each sweep, online devices that a probe has never run against (devices from before probing existed, or from
before a probe was added) are queued too, for only the probes they are missing; a failed run counts, so they are not
retried every sweep.
Online devices are also probed again once their results are older than `probe_refresh_hours` (Settings: "Probe online
devices again every", default 24; 0 turns this off), behind everything else in the queue, so that what changed shows.
Rescans go ahead of newly found devices and also read the device's UPnP descriptions again, whether or not they are
due. The device page shows the latest result of each probe with its raw output; a failed run keeps what the run
before found. When a run finds ports open that the last run that worked did not, or no longer finds ports it did, each
is recorded as a **port opened** or **port closed** event (the first run only sets what later runs are compared with).
A new version of the service on the same port is no change. `lanlord_probe_queue_depth` shows how many devices are waiting. Probes are off when scanning is
(`scan.enabled = false`). Settings turns each probe on and off (`disabled_probes`); nmap is off by default, the others
on. A probe turned on later runs on every online device after the next sweep. With all of them off, Rescan
only rereads UPnP descriptions. Settings also shows a probe that cannot run here, and why (nmap not installed, or turned
off in the configuration); the log says so at startup.

There are four probes, run quickest first: DNS, NetBIOS, SNMP and nmap. Where SNMP and nmap both report an OS or a
device type, SNMP's (what the device says about itself) wins over nmap's (a guess from how it answers). To write another probe, see
[CONTRIBUTING.md](CONTRIBUTING.md#adding-an-active-probe).

#### DNS

Windows PCs and plain Linux hosts often send no mDNS or SSDP, but the router (or Pi-hole) that handed out their address
usually has a name for it. lanlord asks its own resolver for the name of each device's address (a reverse lookup,
`PTR`), then looks that name up again: the name counts only if it leads back to the address, since a reverse record
can be left over from an earlier lease. The name is its first label (`nas.home.arpa` names the device `nas`), and names
that only spell out the address (`192-168-1-5.lan`, `dhcp-5`) do not count. It names devices you have not named, after
every other source. The device page shows the full name. Nothing is sent to the device, and each device is looked up
once (and again on Rescan), so the DNS server sees one lookup per device, not one per sweep.

#### NetBIOS

Windows PCs and Samba file servers (NAS boxes, Linux hosts sharing files) answer a NetBIOS node status request on UDP
port 137 with the names they registered. lanlord takes the computer name, which names devices you have not named after
UPnP and before DNS, and shows the workgroup or domain and whether file sharing is on. Other devices fail quickly (the
port is refused) or after about 3 seconds (no answer).

#### SNMP

Printers, NAS boxes, managed switches, access points and some routers answer SNMP. lanlord asks each device over SNMP
v2c (UDP port 161) with the read community `snmp.community` (default `public`), in two requests: the system group
(`sysDescr`, `sysObjectID`, `sysName`, `sysLocation`, `sysContact`, `sysUpTime`) and the Printer MIB (model from
`hrDeviceDescr`, printer name, serial number). From the answers:

- `sysName` names devices you have not named, after the router's, DHCP and mDNS names and before UPnP, unless it looks
  generated (`BRN3C2AF4AABBCC`).
- The enterprise number in `sysObjectID` gives the manufacturer (Brother, Synology, Cisco, ...), and for makers of one
  kind of device (printers, NAS boxes) the device type.
- `sysDescr` gives the operating system (`Linux 5.15`, `Cisco IOS`, `RouterOS`, ...) and, when it is a short product
  name as on many switches, the model. A printer's model comes from the Printer MIB, which also marks it as a printer.

These fill in the manufacturer, model and OS where UPnP, mDNS and DHCP said nothing. Devices without SNMP fail quickly
(the port is refused) or after a few seconds (no answer, also what a wrong community looks like); the device page
shows that as the run's error. v3 is not supported. Turn the probe off in Settings, or for good with
`snmp.enabled = false`.

#### nmap

lanlord runs `nmap -O -sV --version-light` against each device: nmap's 1000 most common TCP ports, the services and
versions on the open ones, and a guess at the operating system. Light version detection finds the same products on
home devices as the full set in about a third of the time; most devices take under a minute, and nmap gives up on one
after 4 minutes. The device page shows the open ports, the best OS guesses and nmap's XML output. From the results:

- The OS: the best guess when nmap is at least 95% sure of it and no other guess ties; otherwise the family the best
  guesses agree on (`Linux`), if they are 85% likely. SNMP's and DHCP's OS come first.
- The device type: a printer if TCP port 9100 (JetDirect) is open, or the device type of nmap's OS guess (router,
  access point, printer, camera, ...) when it is at least 95% sure.

nmap is a separate program. The container image includes it; elsewhere install it (`apt install nmap`) or point
`nmap.path` at it. If it is missing, the probe does not run, and Settings and the startup log say why. OS detection
needs raw sockets, like the ARP sweep: lanlord passes its own `NET_RAW` capability on to nmap, so nmap needs no
capability of its own. Without it nmap still finds ports and services (by connecting to them, `-sT`) but guesses no
OS, and Settings says so.

nmap is **off by default**: port scans are what intrusion detection systems (including the ones built into some
routers) look for, some devices log them, and scanning a whole network takes a while. Turn it on in Settings
("Active probes"); after the next sweep it scans every online device, one at a time, and again every
`probe_refresh_hours`. `nmap.enabled = false` removes it for good.

### Connected to

Each device can record what it is plugged into or connected to over Wi-Fi: a device whose type is router, switch or
access point, plus an optional port in free text (`3`, `a`, `port 3`). The device page shows it, and a switch's or
router's page lists the devices connected to it. A device that others are connected to cannot be deleted until they are
moved.

Switches are ordinary devices. A managed switch is found by the scan like anything else; add an unmanaged switch by
hand with no MAC address. A device without a MAC has no IP, is never online or offline (the list shows "—" and leaves it
out of the Online and Offline filters) and cannot be watched.

With the [router integration](#router-integration-tp-link-deco), Wi-Fi clients are connected to the Deco unit they are
on, and follow it as they roam. Wired clients are left to you: the Deco names its own unit even when a switch sits in
between. A link you choose is never changed by the router; choosing "Not set" hands Wi-Fi back to it.

### Web UI links

A device can have a link to its own web UI, such as `https://192.168.1.20:5001/` for a NAS's admin page. Set it in the
device's **Web UI** field; it opens in a new tab from the device list (next to the name) and from the device page.
lanlord does not guess one from the IP, since most devices have no web server and many use another port or HTTPS.
`http://` is added if the scheme is left out, and only `http` and `https` links are accepted.

### Vendor names

The vendor column comes from the IEEE MAC registry (a snapshot built into lanlord, refreshed every month). For MACs it
does not know, or names it gets wrong, add your own under **Settings → Vendor names**, one per line: a prefix of 2 to
12 hex digits in any notation, then the name.

```text
BC:24:11 Proxmox VM
52:54:00 QEMU VM
02:42 Docker
08:00:27 VirtualBox VM
```

They apply at once, also to devices already found, and to exports and the API. The longest matching prefix wins, and
they come before the registry. Unlike the registry, they also name locally administered MACs, which QEMU and Docker
use; such devices still count as having a random MAC. Through the API they are the `vendor_overrides` setting.

### Random (private) MACs

Phones, tablets and laptops use a private MAC per network. It usually stays the same, but changes when the network is
forgotten and rejoined, the device is reset, or the OS rotates it, and each change shows up as a new device. Such
devices are marked "Random MAC". Devices whose MACs are all random are forgotten (with their history) after 30 days
offline (`forget_random_mac_days`; 0 keeps them), unless you named them, marked them known or watched, or edited them in
any other way. New-device alerts can skip random MACs (`alert_ignore_random_mac`).

When a device you know comes back under a new MAC, open the new device and choose **Merge into…** to fold it into the
one you set up. The new device's MACs, history and tags move over and it is deleted; the device you merge into keeps
its name, location, comments, type and alert settings. A down alert sent for either device is followed by a "back
up" alert once the merged device is online. Merging cannot be undone, and is automatic only with a merge rule (below).

lanlord suggests such merges itself. A device whose MACs are all random gets a banner on its page (and a merge icon in
the devices list) when an offline device went by the same **specific** name: the same DHCP host name with the same
DHCP fingerprint, the same mDNS host name, or the same name in the router's client list. Generic names that many
devices send (`iPhone`, `iPhone-15-Pro`, `Galaxy-S23`, `MacBook-Pro`, `android-…`) never count, so give phones a name
of their own for this to work (the ⓘ next to **Auto-merge** on a device's page shows how). **Merge into…** in the
banner opens the merge with that device picked; **Not the same** turns the suggestion down for good. Through the API:
`GET /api/v1/merge-suggestions`.

To have lanlord merge on its own, tick a name under **Auto-merge** on the device's page (the specific names it sent are
offered) or type one. A new device that sends that name as its DHCP or mDNS host name is then merged into it, but only
when all of these hold: lanlord first saw the new device in the last 10 minutes and all its MACs are random; nobody
has named it or marked it known; no other device has a rule for the name; the device with the rule is offline (if it
is online, two devices use the name at once, and nothing is merged); and when both have a known operating system,
it is the same kind (so a guest's Android sending the same name is left alone). Router names never count, since
some routers give a new client the name of the one that had its address before. Generic names are refused. Each
automatic merge records a `merged` event naming the rule and the name that matched. Through the API:
`GET` and `PUT /api/v1/devices/{id}/merge-rules`.

### Ignoring devices

List MACs (any notation), IPv4 addresses and subnets (`172.17.0.0/16`) that lanlord should not track under **Ignore**
in Settings (`ignore_list`): Docker bridge addresses, a neighbor's access point, a test range, or lanlord's own host
when its MAC is not a real one. Sweeps, the router and passive sightings then add nothing for them. A device that
already exists and matches (by any of its MACs or addresses) is hidden: left out of the device list, CSV export,
events and metrics, never marked offline and never alerted on. Its history is kept, and removing the entry brings it
back. `GET /api/v1/devices?ignored=true` lists the hidden devices.

### Free addresses (Tools → Addresses)

**Tools → Addresses** shows the scanned subnet as a grid, one square per address: in use, offline (seen in the last 7
days, or longer ago), reserved on the router or marked as a fixed address, the gateway, ignored, and free. It also
suggests a free address to give a new device by hand. A device keeps the address it was last seen at, even offline,
until another device shows up there, so an address someone's laptop had yesterday does not show as free.

lanlord cannot see the router's DHCP pool, so enter it on the page (`dhcp_pools` in the settings, e.g.
`192.168.1.100-192.168.1.199`). The suggested address then lies outside it, and free addresses inside it are marked:
the router will hand those out sooner or later. Router reservations show only for devices lanlord has seen. Through
the API: `GET /api/v1/addresses`.

### Subnet calculator (Tools → Subnet calculator)

Enter an address with a prefix or a mask (`192.168.1.10/22`, `10.0.0.0 255.255.255.0`) to get its network,
broadcast, first and last host, host count, mask and wildcard. It starts at the scanned subnet and lists the tracked
devices with an address inside the range. It runs in the browser and calls no API.

### MAC lookup (Tools → MAC lookup)

Paste one or more MACs in any notation (`aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`) to get each
one's vendor, from the bundled IEEE registry or your own vendor names in Settings, whether it is random/private
(locally administered) or multicast, and the tracked device that has it. Through the API:
`GET /api/v1/mac-lookup?macs=aa:bb:cc:dd:ee:ff,…` (at most 256 at a time).

### MQTT and Home Assistant

lanlord can publish whether chosen devices are on the network over MQTT, for presence detection: Home Assistant turns
it into a home/away tracker per device, so a phone tells it who is home. Tick **Publish to MQTT** when editing a
device. It is separate from **Watched**, which sends alerts; publishing does not. The ⓘ next to the switch (and next
to MQTT in Settings, which shows whether lanlord is connected) explains the Home Assistant setup.

Configure the broker in the configuration file or environment (`LANLORD_MQTT__<NAME>`):

| Setting            | Default         | Meaning                                                                 |
| ------------------ | --------------- | ----------------------------------------------------------------------- |
| `host`             | empty (off)     | broker host name or address                                             |
| `port`             | `1883`          | usually 8883 with TLS                                                   |
| `username`         | empty           |                                                                         |
| `password`         | empty           | e.g. `LANLORD_MQTT__PASSWORD` from a Secret                             |
| `tls`              | `false`         | connect with TLS                                                        |
| `ca_file`          | none            | PEM CA file for a broker with a private CA; public web roots otherwise  |
| `client_id`        | `lanlord`       | must differ between lanlord instances on one broker                     |
| `topic_prefix`     | `lanlord`       | first level of lanlord's topics                                         |
| `discovery`        | `true`          | announce devices to Home Assistant (MQTT discovery)                     |
| `discovery_prefix` | `homeassistant` | Home Assistant's discovery prefix                                       |
| `public_url`       | empty           | deprecated: set the top-level `public_url`, which devices link to       |

Topics, all retained:

- `lanlord/status`: `online`, or `offline` while lanlord is not running (its last will).
- `lanlord/device/<id>/state`: `online` or `offline`.
- `lanlord/device/<id>/attributes`: JSON with the name, IPs, MACs, vendor, model, first and last seen, and the link.
- With discovery, `homeassistant/device_tracker/lanlord/device_<id>/config`: a `device_tracker` (`online` is home)
  whose unique ID is lanlord's device ID, with every MAC as a device connection, so Home Assistant merges it with the
  same device from other integrations. A device keeps its ID when another one is merged into it, so a phone that came
  back under a new private MAC keeps its entity once merged (see [Random (private) MACs](#random-private-macs)).

A device that stops being published (unticked, ignored, deleted or merged into another) has its topics cleared, which
removes it from Home Assistant; lanlord also clears what an earlier run left behind when it connects. A phone shows
as home a couple of minutes after joining Wi-Fi (passive presence), or at the next scan if that is sooner, and as away once it is offline: with the default
settings about 15 minutes after it leaves (three missed scans, five minutes apart).

In Home Assistant: run a broker (the Mosquitto broker add-on), make a user for lanlord, add the MQTT integration, and
point lanlord at the broker. Published devices then appear under the MQTT integration; add a phone's tracker to a
person under Settings → People → **Track devices**.

### Health and metrics

- `/healthz`: the process is up and, with scanning on, sweeps still finish (liveness). It fails if no sweep has
  finished within 15 minutes of when one was due, or the scanner has stopped, so that Kubernetes restarts lanlord. A
  sweep that fails (no raw-socket rights, no interface) still counts as finished; one that crashes is logged and
  counted as failed, and scanning goes on.
- `/readyz`: the database answers (readiness).
- `GET /api/v1/system/checks`: what works on this server and what does not, with what to do about it. Covered:
  raw-socket permission (`CAP_NET_RAW`), the network interface, the ARP socket (sweeps and passive ARP), the DHCP
  capture, the mDNS and SSDP listeners, and each active probe. Settings shows the same at the top, and the menu
  button shows an amber dot when something does not work. At startup lanlord also logs one summary once every part
  has reported (or after 15 seconds): what works, what is turned off, and a warning for each part that does not
  work fully. The advice is for containers when lanlord runs in one (Docker, Podman, Kubernetes), and `setcap`
  otherwise.
- `/metrics`: Prometheus metrics in OpenMetrics format, such as `lanlord_scans_total`,
  `lanlord_scan_duration_seconds`, `lanlord_scan_last_success_timestamp_seconds`, `lanlord_new_devices_total`,
  `lanlord_presence_changes_total`, `lanlord_devices{status,known,watched}`, `lanlord_router_polls_total`,
  `lanlord_ssdp_announcements_total`, `lanlord_upnp_fetches_total`, `lanlord_mdns_responses_total`, `lanlord_dhcp_messages_total`,
  `lanlord_sightings_total{source}`, `lanlord_scan_unicast_retries_total`, `lanlord_scan_unicast_recovered_total`,
  `lanlord_probe_queue_depth`, `lanlord_probe_runs_total{probe,result}` and
  `lanlord_db_table_rows{table}` (rows in each database table, to watch the database's size). The chart can create a Prometheus
  Operator ServiceMonitor (`serviceMonitor.enabled`).

### Dashboards (Homepage, Grafana)

`GET /api/v1/summary` returns device counts for dashboards, and is small and stable (fields are only ever added):

```json
{"total": 42, "online": 31, "offline": 11, "new": 1, "unknown": 3, "watched_offline": 0,
 "last_scan_at": "2026-12-06T17:10:36Z"}
```

`new` counts devices nobody has marked as known that lanlord first saw in the last 24 hours, the ones the web UI badges
**New**. `unknown` counts every device not marked as known, `new` included. Devices without a MAC and ignored devices
are not counted, as in the `lanlord_devices` metric.

For [Homepage](https://gethomepage.dev), create a read-only [API token](#api-tokens) and use the `customapi` widget
(the block display shows up to four fields):

```yaml
- lanlord:
    icon: mdi-lan
    href: https://lanlord.example.com
    widget:
      type: customapi
      url: https://lanlord.example.com/api/v1/summary
      headers:
        Authorization: Bearer {{HOMEPAGE_VAR_LANLORD_TOKEN}}
      mappings:
        - field: online
          label: Online
        - field: offline
          label: Offline
        - field: new
          label: New
        - field: unknown
          label: Unknown
```

A Grafana dashboard for `/metrics` is in [charts/lanlord/dashboards/lanlord.json](charts/lanlord/dashboards/lanlord.json):
devices online, offline, not known and watched-but-offline, presence changes, sweep duration and results, passive
sightings, router polls, alerts, probes and table sizes. Import it under **Dashboards → New → Import**. It picks the
Prometheus data source from a variable at the top, so it works whatever the data source is called, and an
**Instance** variable picks among several lanlords. With the Helm chart, `grafanaDashboard.enabled` creates a
ConfigMap labelled `grafana_dashboard: "1"`, which the Grafana sidecar in kube-prometheus-stack loads on its own.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run before a pull request and how to add a router
integration or an alert channel.

### Environment

The easiest setup is the VS Code devcontainer in [`.devcontainer/`](.devcontainer/) (**Dev Containers: Reopen in
Container**). It includes Rust, Node, sqlx-cli, the Docker CLI with Compose, and network tools (nmap, arp-scan,
tcpdump). It uses host networking, so the scanner can reach your LAN and the ports it opens are reachable on the host.
It also installs headless Chromium for the Playwright MCP server in [`.mcp.json`](.mcp.json), so Claude Code can drive
the web UI (approve the `playwright` server the first time Claude Code asks).

Without the devcontainer you need a recent stable Rust toolchain and Node.js 22 or newer.

### Running the app

The backend serves the API and the web UI on port 8686. The ARP sweep needs raw-socket rights (`CAP_NET_RAW`), which
the devcontainer user does not have, and `setcap` has to be repeated after every build. The script does both:

```sh
scripts/run-dev.sh             # cargo build + sudo setcap + run; lanlord arguments go after --; see --help
scripts/run-dev.sh --postgres  # ... against the Postgres from compose.yaml (started if needed)
scripts/run-dev.sh --oidc      # ... with OIDC login through a local Authentik (started if needed)
```

The script reads settings from a `.env` file in the project root if there is one (git-ignored; copy `.env.example`),
which keeps secrets such as the router password out of your shell history. Variables set in the shell win over it.

Plain `cargo run` works too, but every sweep fails with a permission error, shown in the UI. That's fine when you only
work on the API or UI. To turn scanning off instead, set `LANLORD_SCAN__ENABLED=false`.

By default lanlord sweeps the subnet of the interface with the default route (lowest metric) once at startup and then
every 5 minutes. Each sweep records history events (new device, online, offline, IP change), shown on the **Events**
page and on each device's page. The interval, the number of missed sweeps before a device counts as offline
(default 3) and how many days of history to keep (default 90) are edited under **Settings** in the UI.

Requests go out 2 ms apart, so a sweep of a /24 takes a few seconds but one of a /16 takes minutes. On a subnet larger
than /22 a sweep sends one round of broadcasts, not two: about two and a half minutes for a /16. The interval cannot be
set shorter than a sweep takes (`estimated_sweep_secs` in `GET /api/v1/scan`). If it already is, for example after
`scan.cidr` changed, sweeps run back to back and the interface check in **Settings** and the log say so. Traffic
between sweeps (ARP, DHCP, mDNS, SSDP) also counts as seeing a device; see
[Between sweeps](#between-sweeps-passive-presence).

A device can hold several addresses at once: a VM host on a trunk, or a container host whose containers share its MAC,
answers ARP for each of them. A sweep gives a device every address it answered for that no other device answered for,
and drops the ones it no longer answers for. An address belongs to one device at a time: when another device answers
for it, the old holder loses it. The device list and API show one main address (`ip`) and all of them (`ips`). The
main address stays while the device holds it, so answering for several is not an IP change. A device that moves
(its main address is gone, or a sighting comes from an address it did not hold) records one.

A sweep that nobody answers but lanlord itself, not even the router, while devices were online fails instead of
counting as a miss. That usually means lanlord's own network link is down, and counting it would send a down alert for
every watched device. The flip side: if everything else on the network really is off, devices keep their last state
until something answers again. Alerts can't flood from a lost database either: alert channels live in the database, so
a fresh one has none, and more than a few new devices in one sweep become a single summary alert.

A new-device alert waits a little so that it can say what the device is: names from mDNS and UPnP come in seconds
after the sweep, and the active probes' type, model and OS minutes later. It goes out once the device has been probed
(but not before a minute has passed), or after **Wait for details** in the Alerts dialog
(`alert_new_device_wait_minutes`, default 5; 0 sends it at once). A device you mark Known or name meanwhile gets no
alert. Waiting alerts are kept in memory, so restarting lanlord during the wait drops them.

A device marked **Static IP** (by you, or from a router reservation) that changes its main address gets an **IP
changed** alert, sent to channels that take "Static IP devices changing address". That includes a device whose address
another device took. Several changes between checks (every 30 seconds) are one alert from the first address to the
last, and a device that is back where it was gets none. Devices without Static IP change addresses all the time under
DHCP, so they get no alert; their IP changes are still on the Events page.

When a probe (nmap) finds ports newly open on a device, channels that take "New open ports" get one alert per device
listing them, such as **NAS: new open port 8080/tcp (http-proxy)**. Closed ports are on the Events page but not alerted
on. Ports are compared with the device's previous scan, so this needs nmap turned on and `probe_refresh_hours` above 0.

A channel can take some devices' alerts and not others, for example the kids' devices to one ntfy topic and the
servers to another. Under **Devices** in the channel's form, **Only these** limits it to the tags, locations and
devices you list, and **Except** leaves out the ones you list there (that also works with **All devices**: everything
but the IoT tag, say). This applies to down/up, IP-changed and open-port alerts. New-device and DHCP-server alerts are
not filtered, because a new device has no tags or location yet. A summary about several devices is split, so each
channel hears only about its own. A deleted tag, location or device drops off every list, and a tag stays in place
while a list names it, even when no device has it any more. An **Only these** list left empty sends nothing rather
than everything, and the channel list flags it. A watched device's edit panel says which channels get its down/up
alerts, or warns when none do.

Alerts about a device list what lanlord knows of it: MACs, vendor, type, model, OS, IP, location, what it is connected
to (and the port) and comments, leaving out what is empty. With `public_url` set, tapping an alert opens lanlord: the
device's page, or the device list or Events page for a summary. ntfy also shows an **Open in lanlord** button.

#### Webhooks

A **Webhook** channel POSTs each alert to a URL, for Home Assistant, n8n, Node-RED or anything else that takes HTTP.
Left as it is, the body is JSON with what the alert is about:

```json
{
  "event": "new_device",
  "title": "New device: Apple device (00:03:93:00:00:01)",
  "message": "MAC: 00:03:93:00:00:01\nVendor: Apple, Inc.\nIP: 192.168.1.20",
  "priority": "default",
  "link": "https://lanlord.example.com/devices/7",
  "time": "2026-12-09T10:00:00Z",
  "devices": [
    {
      "id": 7, "name": null, "label": "Apple device (00:03:93:00:00:01)", "ip": "192.168.1.20",
      "ips": ["192.168.1.20"], "macs": ["00:03:93:00:00:01"], "vendor": "Apple, Inc.", "manufacturer": null,
      "model": null, "os": null, "type": null, "location": null, "connected_to": null, "connected_port": null,
      "known": false, "watched": false, "last_seen": "2026-12-09T09:58:00Z"
    }
  ]
}
```

`event` is `new_device`, `device_down`, `device_up`, `dhcp_server`, `ip_change`, `open_ports`, `integration_down`,
`integration_up` or `test`. A summary
has the same event with every device in `devices`. An `ip_change` device also has `previous_ip`, an `open_ports`
device `new_ports`, and a `dhcp_server` alert a `dhcp_server` object (`ip`, `mac`, `client_mac`, `client_ip`), with
the server in `devices` if lanlord knows it. `link` is `null` without `public_url`. The event is also in the
`X-Lanlord-Event` header.

To send something else, write a **body template** with placeholders: `{event}`, `{title}`, `{message}`,
`{priority}`, `{link}`, `{time}`, and of the first device `{device_id}`, `{name}`, `{ip}`, `{mac}` and `{vendor}`. A
template that is JSON is sent as `application/json` with the values escaped, so put placeholders inside quotes; for
example, for [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api):

```json
{"message": "{title}\n{message}", "number": "+4412345", "recipients": ["+4498765"]}
```

Any other template is sent as plain text. Extra headers (under **Headers and TLS**) carry what the receiver needs to
let it in, such as `Authorization: Bearer …` for a Matrix room.

With a **signing secret**, each request has `X-Lanlord-Signature: sha256=<hex>`, the HMAC-SHA256 of the body with the
secret, computed over the exact bytes sent. Check it against the raw body before parsing it.

#### Email

An **Email** channel sends each alert as a plain-text mail over SMTP: the alert's title is the subject, and the body is
its text and, with `public_url` set, the link to lanlord. List up to 20 recipients; they all get the same mail. Urgent
alerts (a watched device down, an unknown DHCP server) are marked `Importance: high`.

| Service | SMTP server | Encryption | Port | Login |
|---|---|---|---|---|
| Gmail | `smtp.gmail.com` | STARTTLS | 587 | your address and an [app password](https://myaccount.google.com/apppasswords) |
| Office 365 | `smtp.office365.com` | STARTTLS | 587 | your address and password; the mailbox needs SMTP AUTH turned on |
| ProtonMail Bridge | the Bridge's host | STARTTLS | 1025 | the user name and password Bridge shows |
| A relay on your network | its host | None | 25 | often none |

The password is stored like the other channels' tokens and never shown again. Without a password lanlord does not log
in. The username defaults to the From address. With STARTTLS, lanlord does not send mail if the server does not offer
it. Choose **None** only for a server on your own network. Certificates are checked as for the other channels: for a
self-signed one, such as ProtonMail Bridge's, paste it under **TLS** or turn the check off.

Each step of the SMTP conversation gets 15 seconds. **Send test** shows what went wrong, for example the server's
answer to a refused login. A server that does not answer at all usually means the encryption does not match the port:
a server on port 465 expects TLS from the start, and one on 587 expects STARTTLS.

- Web UI: <http://localhost:8686/>
- API docs (try the endpoints): <http://localhost:8686/api/docs>
- OpenAPI spec: <http://localhost:8686/api/openapi.json>

The UI is embedded from `frontend/dist`. Until you build it, `/` shows a hint page. To work on the UI, run the Vite dev
server next to the backend. It reloads on save and proxies `/api` to the backend:

```sh
scripts/run-dev-front.sh       # npm install + npm run dev; http://localhost:5173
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

### Login and API tokens

`compose.yaml` also has an Authentik under the `oidc` profile, set up by a blueprint with a lanlord application and
three users (username = password): `admin` (in `lanlord-admins`), `viewer` (in `lanlord-viewers`) and `outsider` (in
no group, so refused). `scripts/run-dev.sh --oidc` starts it and sets the `LANLORD_AUTH__*` variables; the first start
takes a minute or two. Open <http://localhost:8686/>, log in, and create API tokens under **Tokens**. Authentik's own
admin UI is at <http://localhost:9000/> (`akadmin` / `akadmin`). With the Vite dev server, set
`LANLORD_AUTH__OIDC__REDIRECT_URL=http://localhost:5173/auth/callback` (also registered). Everything here is for
development only: its secrets are public. `docker compose --profile oidc down -v` removes it with its data.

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

| Setting             | Environment variable        | Default                                                      |
| ------------------- | --------------------------- | ------------------------------------------------------------ |
| `listen`            | `LANLORD_LISTEN`            | `0.0.0.0:8686`                                               |
| `base_path`         | `LANLORD_BASE_PATH`         | empty; e.g. `/lanlord` (see [Behind a reverse proxy](#behind-a-reverse-proxy)) |
| `public_url`        | `LANLORD_PUBLIC_URL`        | empty; lanlord's address as people open it, with the base path; alerts and MQTT link to device pages |
| `database_url`      | `LANLORD_DATABASE_URL`      | `sqlite://lanlord.db?mode=rwc`                               |
| `database_password` | `LANLORD_DATABASE_PASSWORD` | empty; Postgres password apart from the URL, overrides it    |
| `auth.mode`         | `LANLORD_AUTH__MODE`        | `none` (no login); `oidc`; `proxy`                           |
| `scan.enabled`      | `LANLORD_SCAN__ENABLED`     | `true`                                                       |
| `scan.interface`    | `LANLORD_SCAN__INTERFACE`   | interface of the default route                               |
| `scan.cidr`         | `LANLORD_SCAN__CIDR`        | the interface's IPv4 subnet (/16 at most)                    |
| `oui.path`          | `LANLORD_OUI__PATH`         | none (built-in vendor list only)                             |
| `router.kind`       | `LANLORD_ROUTER__KIND`      | `none`; `deco` (see [Router integration](#router-integration-tp-link-deco)) |
| `router.url`        | `LANLORD_ROUTER__URL`       | required with a router; `https://` if no scheme is given     |
| `router.username`   | `LANLORD_ROUTER__USERNAME`  | `admin`                                                      |
| `router.password`   | `LANLORD_ROUTER__PASSWORD`  | required with a router                                       |
| `router.tls_verify` | `LANLORD_ROUTER__TLS_VERIFY`| `false` (routers use self-signed certificates)               |
| `snmp.enabled`      | `LANLORD_SNMP__ENABLED`     | `true` (see [SNMP](#snmp))                                   |
| `snmp.community`    | `LANLORD_SNMP__COMMUNITY`   | `public`                                                     |
| `nmap.enabled`      | `LANLORD_NMAP__ENABLED`     | `true` (see [nmap](#nmap))                                   |
| `nmap.path`         | `LANLORD_NMAP__PATH`        | `nmap` (looked up on the `PATH`)                             |
| `mqtt.host`         | `LANLORD_MQTT__HOST`        | empty (MQTT off); see [MQTT and Home Assistant](#mqtt-and-home-assistant) |
| `zwave.url`         | `LANLORD_ZWAVE__URL`        | empty (off); Z-Wave JS UI's WebSocket server, e.g. `ws://zwave-js-ui.lan:3000` (see [Z-Wave devices](#z-wave-devices-z-wave-js-ui)) |

`database_password` needs no URL escaping, so it can hold `@`, `/`, `:` or `%`. It is ignored (with a warning) for
SQLite.

With `auth.mode = oidc` (see [Login (OIDC)](#login-oidc)), the `auth.oidc` settings, as
`LANLORD_AUTH__OIDC__<NAME>`:

| Setting                    | Default                    | Meaning                                                    |
| -------------------------- | -------------------------- | ---------------------------------------------------------- |
| `issuer_url`               | required                   | provider's issuer; discovery is read from it               |
| `client_id`                | required                   |                                                            |
| `client_secret`            | empty (public client)      |                                                            |
| `redirect_url`             | required                   | `https://<lanlord host>/auth/callback`                     |
| `post_logout_redirect_url` | empty                      | where the provider sends the browser after logout          |
| `scopes`                   | `["openid", "profile", "email"]` | e.g. `LANLORD_AUTH__OIDC__SCOPES='[openid, profile, groups]'` |
| `groups_claim`             | `groups`                   | claim with the groups; dotted path for nested claims       |
| `admin_group`              | `lanlord-admins`           | group whose members are admins                             |
| `viewer_group`             | `lanlord-viewers`          | group whose members are viewers; empty: every user         |
| `session_days`             | `7`                        | days a login lasts after the last visit (1 to 365)         |

With `auth.mode = proxy` (see [Login through a proxy](#login-through-a-proxy-forward-auth)), the `auth.proxy`
settings, as `LANLORD_AUTH__PROXY__<NAME>`:

| Setting           | Default           | Meaning                                                              |
| ----------------- | ----------------- | -------------------------------------------------------------------- |
| `trusted_proxies` | required          | networks the proxy connects from; a list, or comma-separated         |
| `user_header`     | `Remote-User`     | login name; requests without it are not logged in                    |
| `name_header`     | `Remote-Name`     | display name; the login name if missing                              |
| `email_header`    | `Remote-Email`    |                                                                      |
| `groups_header`   | `Remote-Groups`   | groups, separated by `,` or `\|`                                     |
| `admin_group`     | `lanlord-admins`  | group whose members are admins                                       |
| `viewer_group`    | `lanlord-viewers` | group whose members are viewers; empty: every user                   |
| `logout_url`      | empty             | the proxy's logout URL; empty: no **Log out** in the web UI          |

Logging uses `RUST_LOG` (default `lanlord=info,tower_http=info`).

The UI gets live updates from a Server-Sent Events stream at `/api/v1/stream`. Behind a reverse proxy, make sure it
does not buffer that path (lanlord sends `X-Accel-Buffering: no`, which nginx and ingress-nginx honor) and allows
long-lived responses; without the stream the UI falls back to polling.

Vendor names come from a snapshot of the IEEE MAC registry built into the binary. For newer data without a new
release, download `oui.csv`, `mam.csv` and `oui36.csv` from <https://standards-oui.ieee.org/> and point `oui.path` at
one file or a directory of them (e.g. a mounted ConfigMap). They are added on top of the built-in list at startup.

### Updating the vendor list

`scripts/update-oui.sh` downloads the IEEE registry and rewrites `data/oui.tsv`, which is compiled into the binary.
The **Refresh OUI list** workflow (`.github/workflows/oui-refresh.yml`) runs it on the 1st of every month, or by hand,
and opens a pull request when vendors changed. It needs "Allow GitHub Actions to create and approve pull requests" in
the repository's Actions settings, and since pull requests opened by the workflow do not start CI, close and reopen it
to run the checks.

### Screenshots

`scripts/screenshots.sh` retakes the README screenshots in `docs/screenshots/`. It fills a new SQLite database with a
made-up home network (`examples/demo_seed.rs`: a week of sweeps, a Deco poll, DHCP, UPnP and mDNS data, and user
edits, all going through the same database code as the scanner), serves it on 127.0.0.1 with scanning and the
listeners off, and photographs it with Playwright (`frontend/scripts/screenshots.mjs`). Nothing comes from the network
it runs on, and `LANLORD_*` variables are ignored. `--dark` takes them in the dark theme; `--keep` leaves the demo
server running to look around.

The **Screenshots** workflow (started by hand under Actions) does the same and pushes the result to the
`update-screenshots` branch to open a pull request from. Look the pictures over before merging.

### Project layout

```
src/
  main.rs       CLI (`serve`, `openapi`)
  config.rs     configuration loading
  web.rs        top-level router: API, docs, health probes, embedded UI
  api/          REST handlers (/api/v1) and OpenAPI definitions
  mcp.rs        MCP endpoint (/mcp): tools that call the REST API as the caller
  auth/         auth modes, sessions, roles; OIDC login (/auth/*)
  db/           queries, written once for SQLite and Postgres
  scan/         interface detection, ARP sweep and listener, sweep scheduler (also polls the router)
  presence.rs   passive sightings between sweeps (ARP, DHCP, mDNS, SSDP)
  router/       router integrations (RouterIntegration trait; deco/: TP-Link Deco client)
  ssdp/         SSDP listener and search, UPnP device descriptions
  mdns/         mDNS listener and queries, names and models from DNS-SD records
  dhcp/         DHCP request capture (raw socket + BPF filter), OS fingerprints
  probe/        active probe queue (Probe trait), rescans; snmp/: SNMP v2c probe; nmap/: nmap probe
  wake.rs       Wake-on-LAN magic packets
  mqtt.rs       publishes device presence over MQTT, with Home Assistant discovery
  zwave.rs      Z-Wave devices from Z-Wave JS UI's WebSocket server (zwave-js-server), node pings
  retention.rs  hourly pruning of old history, stale mDNS/UPnP records and stale random-MAC devices
  oui.rs        MAC vendor lookup
  metrics.rs    Prometheus metrics (/metrics)
data/oui.tsv    built-in MAC vendor list (scripts/update-oui.sh)
examples/       oui_compact: converts IEEE CSVs to data/oui.tsv; demo_seed: made-up network for screenshots
migrations/     SQL migrations per database
frontend/       React + TypeScript + Vite + Tailwind + shadcn/ui web UI (pages/ are the routes)
tests/          end-to-end API, auth (against a fake OIDC provider), presence, router (against a fake Deco), SSDP (against a fake UPnP device), mDNS, DHCP, probe-queue, SNMP (against a fake agent), nmap (against a fake nmap script) and Z-Wave (against a fake zwave-js-server) tests
charts/lanlord/ Helm chart; dashboards/lanlord.json is the Grafana dashboard
Dockerfile      multi-arch image (cross-compiles; no QEMU for the Rust build)
.github/        CI (checks, tests on SQLite and Postgres, image and chart), release and screenshot workflows
```

### Releasing

Set the version in `Cargo.toml`, commit, and push a matching tag (`git tag v0.2.0 && git push origin v0.2.0`). The
release workflow publishes the image (`X.Y.Z`, `X.Y` and `latest`) and the Helm chart to GHCR and creates a GitHub
release.

## Alternatives

Other self-hosted tools that watch the devices on a network:

- [NetAlertX](https://github.com/netalertx/NetAlertX) (formerly Pi.Alert): network scanner and presence detector
  with a large plugin system for scan methods, imports and notifications.
- [WatchYourLAN](https://github.com/aceberg/WatchYourLAN): lightweight ARP scanner with a web UI that lists hosts and
  notifies about new ones.

## License

[MIT](LICENSE)
