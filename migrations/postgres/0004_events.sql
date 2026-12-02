-- Device history: presence changes and IP changes, recorded by the scanner.
-- Pruned after `retention_days` (a runtime setting).
CREATE TABLE device_events (
    id          BIGSERIAL   PRIMARY KEY,
    device_id   BIGINT      NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    -- new | online | offline | ip_change
    kind        TEXT        NOT NULL,
    -- When it happened. For `offline` this is the device's last sighting.
    at          TIMESTAMPTZ NOT NULL,
    ip          TEXT,
    previous_ip TEXT
);

CREATE INDEX device_events_device_at ON device_events (device_id, at);
CREATE INDEX device_events_at ON device_events (at);
