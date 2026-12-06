-- Devices whose presence is published over MQTT (and announced to Home
-- Assistant through MQTT discovery). Off by default.
ALTER TABLE devices ADD COLUMN mqtt_publish BOOLEAN NOT NULL DEFAULT FALSE;
