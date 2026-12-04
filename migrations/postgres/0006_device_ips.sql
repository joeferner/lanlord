-- Every address a device holds right now. A host can answer for several at
-- once (a VM host on a trunk, a macvlan parent), and an address belongs to one
-- device at a time. `devices.ip` stays the device's main address, always one
-- of its rows here; a sweep replaces a seen device's addresses with the ones
-- it was seen at.
CREATE TABLE device_ips (
    ip         TEXT PRIMARY KEY,
    device_id  BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    first_seen TIMESTAMPTZ,
    last_seen  TIMESTAMPTZ
);

CREATE INDEX device_ips_device_id ON device_ips (device_id);

-- Each stored address goes to the device seen there last; the others lose it.
INSERT INTO device_ips (ip, device_id, first_seen, last_seen)
SELECT DISTINCT ON (ip) ip, id, last_seen, last_seen FROM devices
WHERE ip IS NOT NULL
ORDER BY ip, last_seen DESC NULLS LAST, id DESC;

UPDATE devices SET ip = NULL
WHERE ip IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM device_ips i WHERE i.ip = devices.ip AND i.device_id = devices.id);
