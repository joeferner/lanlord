-- Where `static_ip` came from: `user` (automatic sources never change it) or
-- `router` (a DHCP reservation); NULL: automatic, nothing set it yet.
ALTER TABLE devices ADD COLUMN static_ip_source TEXT;
-- Until now only users could set it.
UPDATE devices SET static_ip_source = 'user' WHERE static_ip;

-- Names automatic sources report for a MAC (`router`, later `mdns`, `dhcp`).
-- A device without a user-set name takes the best one of its MACs' names.
-- Kept per MAC so that names follow a MAC when devices are merged.
CREATE TABLE mac_names (
    mac        TEXT NOT NULL REFERENCES device_macs (mac) ON DELETE CASCADE,
    source     TEXT NOT NULL,
    name       TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, source)
);
