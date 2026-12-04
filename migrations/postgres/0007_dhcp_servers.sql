-- DHCP servers seen on the network: in their replies (OFFER, ACK, NAK), and
-- named by clients' REQUESTs (option 54, the server a client chose). A server
-- that is not trusted (the `dhcp_trusted_servers` setting, or the default
-- gateway while that is empty) is alerted on once: `alerted`.
CREATE TABLE dhcp_servers (
    ip         TEXT PRIMARY KEY,
    -- Its MAC, from a reply's Ethernet header; NULL if only clients named it.
    mac        TEXT,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    alerted    BOOLEAN NOT NULL DEFAULT FALSE
);

-- Which clients each server answered or was chosen by, and the address it
-- gave them (if seen). Pruned with the other DHCP records.
CREATE TABLE dhcp_server_clients (
    server_ip  TEXT NOT NULL REFERENCES dhcp_servers (ip) ON DELETE CASCADE,
    client_mac TEXT NOT NULL,
    client_ip  TEXT,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (server_ip, client_mac)
);

-- Alert channels gain the alert type "unknown DHCP server".
ALTER TABLE alert_channels ADD COLUMN dhcp_servers BOOLEAN NOT NULL DEFAULT TRUE;
