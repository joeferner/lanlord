-- Timestamps are RFC 3339 text in UTC (sqlx's chrono encoding for SQLite).

CREATE TABLE locations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL UNIQUE,
    created_at TEXT    NOT NULL
);

CREATE TABLE devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT,
    -- where `name` came from: user, router, mdns, dhcp, ...
    name_source TEXT,
    location_id INTEGER REFERENCES locations (id) ON DELETE SET NULL,
    comments    TEXT,
    ip          TEXT,
    static_ip   BOOLEAN NOT NULL DEFAULT FALSE,
    watched     BOOLEAN NOT NULL DEFAULT FALSE,
    online      BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen  TEXT,
    last_seen   TEXT,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE INDEX devices_location_id ON devices (location_id);

-- A device can own several MACs (randomized/private addresses get merged later).
CREATE TABLE device_macs (
    mac        TEXT    PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    first_seen TEXT,
    last_seen  TEXT
);

CREATE INDEX device_macs_device_id ON device_macs (device_id);
