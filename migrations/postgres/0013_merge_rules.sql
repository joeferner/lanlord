-- Opt-in auto-merge rules: a new device whose MACs are all random and that
-- sends one of these names (DHCP or mDNS host name) is merged into the
-- rule's device. `name_key` is the name's letters and digits, lowercase, for
-- matching (`Sam's iPhone` matches `Sams-iPhone`).
CREATE TABLE merge_rules (
    device_id  BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    name_key   TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, name_key)
);
CREATE INDEX merge_rules_name_key ON merge_rules (name_key);
