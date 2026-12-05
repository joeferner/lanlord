-- Devices that match the ignore_list setting (by a MAC or an address) are
-- hidden: left out of the device list, events and metrics, and never
-- marked offline. Recomputed when the list changes.
ALTER TABLE devices ADD COLUMN ignored BOOLEAN NOT NULL DEFAULT FALSE;
