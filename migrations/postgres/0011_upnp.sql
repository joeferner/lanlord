-- UPnP root devices found over SSDP, per MAC (so they follow a MAC when
-- devices are merged). One MAC can host several (e.g. a TV's media renderer
-- and its DIAL service).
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
