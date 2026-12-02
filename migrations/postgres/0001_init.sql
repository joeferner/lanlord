-- Runtime settings edited in the UI. `value` is JSON; missing keys use the
-- defaults in the code.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE locations (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE devices (
    id                  BIGSERIAL PRIMARY KEY,
    name                TEXT,
    -- where `name` came from: user, router, mdns, dhcp, ...
    name_source         TEXT,
    location_id         BIGINT REFERENCES locations (id) ON DELETE SET NULL,
    comments            TEXT,
    ip                  TEXT,
    static_ip           BOOLEAN NOT NULL DEFAULT FALSE,
    -- Where `static_ip` came from: `user` (automatic sources never change it)
    -- or `router` (a DHCP reservation); NULL: automatic, nothing set it yet.
    static_ip_source    TEXT,
    -- The kind of device as set by the user; NULL means detect it automatically.
    device_type         TEXT,
    -- The user recognizes the device. Devices found by the scanner start unknown.
    known               BOOLEAN NOT NULL DEFAULT FALSE,
    watched             BOOLEAN NOT NULL DEFAULT FALSE,
    -- Minutes a watched device may be offline before a down alert; NULL uses
    -- the `alert_down_grace_minutes` setting.
    alert_grace_minutes INTEGER,
    online              BOOLEAN NOT NULL DEFAULT FALSE,
    -- Consecutive sweeps the device was not seen in; it goes offline after
    -- `offline_after_sweeps` (a runtime setting).
    missed_sweeps       INTEGER NOT NULL DEFAULT 0,
    -- When the scanner marked the device offline (the grace period starts here).
    offline_since       TIMESTAMPTZ,
    -- A down alert was sent and no up alert yet.
    down_alerted        BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen          TIMESTAMPTZ,
    last_seen           TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX devices_location_id ON devices (location_id);

-- A device can own several MACs (randomized/private addresses get merged).
CREATE TABLE device_macs (
    mac        TEXT PRIMARY KEY,
    device_id  BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    first_seen TIMESTAMPTZ,
    last_seen  TIMESTAMPTZ
);

CREATE INDEX device_macs_device_id ON device_macs (device_id);

-- Device history: presence changes and IP changes, recorded by the scanner.
-- Pruned after `retention_days` (a runtime setting).
CREATE TABLE device_events (
    id          BIGSERIAL PRIMARY KEY,
    device_id   BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    -- new | online | offline | ip_change
    kind        TEXT NOT NULL,
    -- When it happened. For `offline` this is the device's last sighting.
    at          TIMESTAMPTZ NOT NULL,
    ip          TEXT,
    previous_ip TEXT
);

CREATE INDEX device_events_device_at ON device_events (device_id, at);
CREATE INDEX device_events_at ON device_events (at);

-- Free-form labels; a device can have several. Names are unique ignoring case.
CREATE TABLE tags (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX tags_name_lower ON tags (LOWER(name));

CREATE TABLE device_tags (
    device_id BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    tag_id    BIGINT NOT NULL REFERENCES tags (id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, tag_id)
);

CREATE INDEX device_tags_tag_id ON device_tags (tag_id);

-- Logins (auth mode `oidc`). The cookie holds a random token; only its
-- SHA-256 hash is stored, so a leaked database cannot be used to log in.
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    -- The provider's `sub` claim.
    subject    TEXT NOT NULL,
    name       TEXT,
    email      TEXT,
    -- admin | viewer, mapped from the groups claim at login.
    role       TEXT NOT NULL,
    -- Sent to the provider's end_session_endpoint as id_token_hint at logout.
    id_token   TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    -- Extended on activity (sliding expiry).
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sessions_expires_at ON sessions (expires_at);

-- API tokens for scripts and integrations (`Authorization: Bearer <token>`).
-- Only the SHA-256 hash of a token is stored; it is shown once, at creation.
CREATE TABLE api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    -- The token's first characters, so users can tell their tokens apart.
    prefix       TEXT NOT NULL,
    -- admin | viewer
    role         TEXT NOT NULL,
    -- Display name of the admin who created it (NULL in auth mode `none`).
    created_by   TEXT,
    created_at   TIMESTAMPTZ NOT NULL,
    -- NULL: never expires.
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
);

-- Where alerts are sent (ntfy, Gotify, ...).
CREATE TABLE alert_channels (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    -- ntfy | gotify
    kind            TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL,
    -- Server URL, e.g. https://ntfy.sh
    url             TEXT NOT NULL,
    -- ntfy topic
    topic           TEXT,
    -- ntfy access token or Gotify application token
    token           TEXT,
    -- Which alerts it gets
    new_devices     BOOLEAN NOT NULL,
    watched_devices BOOLEAN NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL
);

-- The tables below are kept per MAC, so what they say follows a MAC when
-- devices are merged.

-- Names automatic sources report for a MAC (`router`, `dhcp`, `mdns`, `ssdp`).
-- A device without a user-set name takes the best one of its MACs' names.
CREATE TABLE mac_names (
    mac        TEXT NOT NULL REFERENCES device_macs (mac) ON DELETE CASCADE,
    source     TEXT NOT NULL,
    name       TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, source)
);

-- What the router reports about each client, as of its latest poll.
CREATE TABLE router_clients (
    mac          TEXT PRIMARY KEY REFERENCES device_macs (mac) ON DELETE CASCADE,
    -- From the client list; NULL until a client list includes the MAC.
    name         TEXT,
    ip           TEXT,
    online       BOOLEAN NOT NULL DEFAULT FALSE,
    -- `wired`, `2.4 GHz`, `5 GHz`, `6 GHz` or `wireless`.
    connection   TEXT,
    -- The router's own label for the client, e.g. `phone`, `iot_device`.
    client_type  TEXT,
    -- MAC of the mesh unit (access point) the client is connected to.
    access_point TEXT,
    -- The client list entry as the router sent it (JSON; names decoded).
    raw          TEXT,
    -- Last client list that included the MAC.
    seen_at      TIMESTAMPTZ,
    -- Address of its DHCP reservation; NULL if it has none.
    reserved_ip  TEXT,
    updated_at   TIMESTAMPTZ NOT NULL
);

-- The router's own units (Deco mesh units), as of its latest poll.
CREATE TABLE router_nodes (
    mac        TEXT PRIMARY KEY,
    name       TEXT,
    model      TEXT,
    -- `main` (the gateway) or `satellite`.
    role       TEXT,
    ip         TEXT,
    firmware   TEXT,
    hardware   TEXT,
    -- Its internet connection works.
    online     BOOLEAN NOT NULL DEFAULT FALSE,
    -- How a satellite reaches the mesh: `wired`, `5 GHz`, ...
    backhaul   TEXT,
    raw        TEXT,
    updated_at TIMESTAMPTZ NOT NULL
);

-- UPnP root devices found over SSDP. One MAC can host several (e.g. a TV's
-- media renderer and its DIAL service).
CREATE TABLE upnp_devices (
    mac                TEXT NOT NULL REFERENCES device_macs (mac) ON DELETE CASCADE,
    -- Device description URL (SSDP LOCATION). Some devices announce one
    -- UUID at several locations, so the location is the key.
    location           TEXT NOT NULL,
    -- Root device UUID from the USN; the location if there is none.
    uuid               TEXT NOT NULL,
    -- SSDP SERVER header: OS and UPnP stack.
    server             TEXT,
    -- UPnP 1.1 BOOTID / CONFIGID: change on reboot / description change.
    boot_id            TEXT,
    config_id          TEXT,
    -- From the description.
    device_type        TEXT,
    friendly_name      TEXT,
    manufacturer       TEXT,
    model_name         TEXT,
    model_number       TEXT,
    model_description  TEXT,
    -- The description document as fetched (at most 64 KiB).
    description        TEXT,
    -- Last successful fetch; last attempt and why it failed.
    fetched_at         TIMESTAMPTZ,
    fetch_attempted_at TIMESTAMPTZ,
    fetch_error        TEXT,
    first_seen         TIMESTAMPTZ NOT NULL,
    last_seen          TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, location)
);

-- mDNS / DNS-SD host names (`<name>.local`) from address records and
-- reverse lookups.
CREATE TABLE mdns_hosts (
    mac        TEXT NOT NULL REFERENCES device_macs (mac) ON DELETE CASCADE,
    -- Without `.local`.
    hostname   TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, hostname)
);

-- DNS-SD service instances, e.g. `Living Room._airplay._tcp.local`.
CREATE TABLE mdns_services (
    mac        TEXT NOT NULL REFERENCES device_macs (mac) ON DELETE CASCADE,
    -- Service type, e.g. `_airplay._tcp`.
    service    TEXT NOT NULL,
    -- Instance name, e.g. `Living Room`.
    instance   TEXT NOT NULL,
    -- From the SRV record: host name (without `.local`) and port.
    hostname   TEXT,
    port       INTEGER,
    -- TXT record as a JSON object of strings.
    txt        TEXT,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, service, instance)
);

-- DHCP client messages seen on the network (lanlord is not the DHCP server;
-- clients broadcast them), latest per MAC. No foreign key: a device's first
-- DISCOVER comes before the sweep that adds it.
CREATE TABLE dhcp_clients (
    mac            TEXT PRIMARY KEY,
    -- Option 12.
    hostname       TEXT,
    -- Option 60, e.g. `MSFT 5.0`, `android-dhcp-14`.
    vendor_class   TEXT,
    -- Option 55, the requested options in the client's order: `1,3,6,15`.
    parameter_list TEXT,
    -- The option codes the message carried, in order.
    option_codes   TEXT,
    -- Option 81.
    fqdn           TEXT,
    requested_ip   TEXT,
    -- Type of the latest message: `DISCOVER`, `REQUEST`, ...
    message_type   TEXT NOT NULL,
    messages       BIGINT NOT NULL DEFAULT 1,
    first_seen     TIMESTAMPTZ NOT NULL,
    last_seen      TIMESTAMPTZ NOT NULL
);
