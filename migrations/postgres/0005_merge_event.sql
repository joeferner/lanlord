-- Device events gain the kind `merged` (another device was merged into this
-- one); `detail` says which: its name and MACs.
ALTER TABLE device_events ADD COLUMN detail TEXT;
