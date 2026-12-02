-- Minutes a watched device may be offline before a down alert; NULL uses the
-- `alert_down_grace_minutes` setting.
ALTER TABLE devices ADD COLUMN alert_grace_minutes INTEGER;
-- When the scanner marked the device offline (the grace period starts here).
ALTER TABLE devices ADD COLUMN offline_since TEXT;
-- A down alert was sent and no up alert yet.
ALTER TABLE devices ADD COLUMN down_alerted BOOLEAN NOT NULL DEFAULT FALSE;

-- Where alerts are sent (ntfy, Gotify, ...).
CREATE TABLE alert_channels (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT    NOT NULL,
    -- ntfy | gotify
    kind            TEXT    NOT NULL,
    enabled         BOOLEAN NOT NULL,
    -- Server URL, e.g. https://ntfy.sh
    url             TEXT    NOT NULL,
    -- ntfy topic
    topic           TEXT,
    -- ntfy access token or Gotify application token
    token           TEXT,
    -- Which alerts it gets
    new_devices     BOOLEAN NOT NULL,
    watched_devices BOOLEAN NOT NULL,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL
);
