-- Results of active probes (nmap, SNMP, ...): the latest run of each probe
-- per device. Probes run once when a device is first seen and when someone
-- asks for a rescan.
CREATE TABLE probe_results (
    device_id BIGINT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    -- Which probe, e.g. `nmap`.
    probe     TEXT NOT NULL,
    -- The address that was probed.
    ip        TEXT NOT NULL,
    ran_at    TIMESTAMPTZ NOT NULL,
    -- Why the run failed; NULL if it worked.
    error     TEXT,
    -- The probe's output as it came, kept for inspection.
    raw       TEXT,
    -- What was parsed out of it (JSON: os, hostname, model, manufacturer,
    -- ports).
    fields    TEXT,
    PRIMARY KEY (device_id, probe)
);
