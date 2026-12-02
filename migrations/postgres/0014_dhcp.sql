-- DHCP client messages seen on the network (lanlord is not the DHCP server;
-- clients broadcast them), latest per MAC. Keyed by MAC without a foreign
-- key: a device's first DISCOVER comes before the sweep that adds it.
CREATE TABLE dhcp_clients (
    mac            TEXT PRIMARY KEY,
    -- Option 12.
    hostname       TEXT,
    -- Option 60, e.g. `MSFT 5.0`, `android-dhcp-14`.
    vendor_class   TEXT,
    -- Option 55, the requested options in the client's order: `1,3,6,15`.
    parameter_list TEXT,
    -- The option codes the message carried, in order.
    option_codes   TEXT,
    -- Option 81.
    fqdn           TEXT,
    requested_ip   TEXT,
    -- Type of the latest message: `DISCOVER`, `REQUEST`, ...
    message_type   TEXT NOT NULL,
    messages       BIGINT NOT NULL DEFAULT 1,
    first_seen     TIMESTAMPTZ NOT NULL,
    last_seen      TIMESTAMPTZ NOT NULL
);
