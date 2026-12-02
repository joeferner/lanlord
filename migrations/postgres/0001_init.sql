CREATE TABLE locations (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT   NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE devices (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT,
    -- where `name` came from: user, router, mdns, dhcp, ...
    name_source TEXT,
    location_id BIGINT REFERENCES locations (id) ON DELETE SET NULL,
    comments    TEXT,
    ip          TEXT,
    static_ip   BOOLEAN NOT NULL DEFAULT FALSE,
    watched     BOOLEAN NOT NULL DEFAULT FALSE,
    online      BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen  TIMESTAMPTZ,
    last_seen   TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX devices_location_id ON devices (location_id);

-- A device can own several MACs (randomized/private addresses get merged later).
CREATE TABLE device_macs (
    mac        TEXT   PRIMARY KEY,
    device_id  BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    first_seen TIMESTAMPTZ,
    last_seen  TIMESTAMPTZ
);

CREATE INDEX device_macs_device_id ON device_macs (device_id);
