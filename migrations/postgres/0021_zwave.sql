-- Z-Wave nodes read from Z-Wave JS UI (zwave-js-server). One row per node:
-- both its identity (like device_macs) and what Z-Wave JS reports about it
-- (like router_clients).
CREATE TABLE zwave_nodes (
    -- The network's home ID (32 bits; shown in hex) and the node ID in it.
    -- Long Range nodes have IDs of 256 and up.
    home_id            BIGINT NOT NULL,
    node_id            INTEGER NOT NULL,
    device_id          BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    -- Name and location as set in Z-Wave JS UI; NULL if not set.
    name               TEXT,
    location           TEXT,
    -- From the node's device config, e.g. `GE`, `12718 / ZW3103`,
    -- `Plug-In 2-Outlet Dimmer, 1 Controlled, 300S`.
    manufacturer       TEXT,
    product            TEXT,
    description        TEXT,
    firmware_version   TEXT,
    -- `zwave` or `long_range`.
    protocol           TEXT NOT NULL,
    -- The controller (the USB stick) itself.
    is_controller      BOOLEAN NOT NULL,
    -- Always listening (mains powered); FALSE for battery nodes.
    listening          BOOLEAN NOT NULL,
    -- Frequently listening nodes (locks, shade motors): `250ms` or `1000ms`;
    -- NULL otherwise.
    frequent_listening TEXT,
    -- Z-Wave JS's status: unknown | asleep | awake | dead | alive.
    status             TEXT NOT NULL,
    -- When `status` last changed.
    status_since       TIMESTAMPTZ,
    -- When Z-Wave JS last heard from the node.
    last_seen          TIMESTAMPTZ,
    -- Last ping lanlord sent, and whether the node answered.
    pinged_at          TIMESTAMPTZ,
    ping_ok            BOOLEAN,
    -- FALSE once the node is no longer in Z-Wave JS UI's node list
    -- (excluded from the network); the device stays until the user deletes it.
    present            BOOLEAN NOT NULL DEFAULT TRUE,
    -- The node as Z-Wave JS sent it, without its values (JSON).
    raw                TEXT,
    first_seen         TIMESTAMPTZ NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (home_id, node_id)
);

CREATE INDEX zwave_nodes_device_id ON zwave_nodes (device_id);

-- Where `location_id` came from: `user` (kept as is) or `zwave`; NULL: not set.
-- Until now only people set locations.
ALTER TABLE devices ADD COLUMN location_source TEXT;
UPDATE devices SET location_source = 'user' WHERE location_id IS NOT NULL;

-- Alerts about an integration lanlord cannot reach (Z-Wave JS UI for now).
ALTER TABLE alert_channels ADD COLUMN integrations BOOLEAN NOT NULL DEFAULT TRUE;
