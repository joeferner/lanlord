-- What a device is plugged into or connected to over Wi-Fi: a switch, router
-- or access point, itself a device. Deleting a device that others are
-- connected to is refused, so there is no ON DELETE action.
ALTER TABLE devices ADD COLUMN connected_to_id INTEGER REFERENCES devices (id);
-- Free text, e.g. `3`, `a`, `port 3`.
ALTER TABLE devices ADD COLUMN connected_port TEXT;
-- Where the link came from: `user` (automatic sources never change it) or
-- `router` (a Wi-Fi client of a mesh unit); NULL: nothing set it yet.
ALTER TABLE devices ADD COLUMN connected_source TEXT;

CREATE INDEX devices_connected_to_id ON devices (connected_to_id);
