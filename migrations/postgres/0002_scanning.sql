-- Consecutive sweeps a device was not seen in; it goes offline after
-- `offline_after_sweeps` (a runtime setting).
ALTER TABLE devices ADD COLUMN missed_sweeps INTEGER NOT NULL DEFAULT 0;

-- Runtime settings edited in the UI. `value` is JSON; missing keys use the
-- defaults in the code.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
