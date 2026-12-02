-- What the router reports about each client, as of its latest poll. Kept per
-- MAC (so it follows a MAC when devices are merged).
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
