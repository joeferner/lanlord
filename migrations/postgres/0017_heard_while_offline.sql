-- Passive sightings (DHCP, ARP, mDNS, SSDP) of an offline device. A device
-- that wakes for a few seconds on a timer, like a sleeping laptop renewing its
-- DHCP lease, would otherwise come online and go offline again on every
-- wake-up. Its first sighting only notes it; it comes online if it is still
-- heard a while later, or when a sweep finds it.
-- heard_since: the first such sighting since it went offline (NULL: none, or
-- the device is online).
-- heard_via: what heard it last (dhcp, arp, mdns, ssdp), shown on the device.
ALTER TABLE devices ADD COLUMN heard_since TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN heard_via TEXT;
