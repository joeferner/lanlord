-- The user recognizes the device. Devices found by the scanner start unknown;
-- existing devices the user already named are assumed known.
ALTER TABLE devices ADD COLUMN known BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE devices SET known = TRUE WHERE name_source = 'user';
