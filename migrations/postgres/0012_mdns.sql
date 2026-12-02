-- What devices say about themselves over mDNS / DNS-SD, per MAC (so it
-- follows a MAC when devices are merged).

-- Host names (`<name>.local`) from address records and reverse lookups.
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
