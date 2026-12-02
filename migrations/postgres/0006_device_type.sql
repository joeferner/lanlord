-- The kind of device as set by the user; NULL means detect it automatically.
ALTER TABLE devices ADD COLUMN device_type TEXT;
