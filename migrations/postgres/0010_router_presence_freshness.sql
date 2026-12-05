-- The router's "online" flag can stay on long after a client left, so it
-- counts as presence only while something fresher backs it up (see the
-- router_presence_max_minutes setting).
--
-- devices.direct_seen: when the device itself was last heard (an ARP answer
-- or a passive sighting), as opposed to the router saying it is online.
-- router_clients.online_since: when the router's flag last turned on.
-- Both start from what is known now, so nothing is held back right after
-- upgrading.
ALTER TABLE devices ADD COLUMN direct_seen TIMESTAMPTZ;
UPDATE devices SET direct_seen = last_seen;
ALTER TABLE router_clients ADD COLUMN online_since TIMESTAMPTZ;
UPDATE router_clients SET online_since = seen_at WHERE online;
