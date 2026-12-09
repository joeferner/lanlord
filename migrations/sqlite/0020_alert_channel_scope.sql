-- Which devices a channel gets alerts about. TRUE: only devices that match
-- one of its rows with exclude = FALSE; FALSE: every device. A device that
-- matches a row with exclude = TRUE gets none either way. Alerts that are
-- not about a known device (new devices, unknown DHCP servers) ignore this.
ALTER TABLE alert_channels ADD COLUMN devices_only BOOLEAN NOT NULL DEFAULT FALSE;

-- A tag, location or device in a channel's list: exactly one is set. Rows go
-- with what they name, so a deleted tag, location or device leaves every
-- list it was in.
CREATE TABLE alert_channel_scope (
    channel_id  INTEGER NOT NULL REFERENCES alert_channels (id) ON DELETE CASCADE,
    exclude     BOOLEAN NOT NULL,
    tag_id      INTEGER REFERENCES tags (id) ON DELETE CASCADE,
    location_id INTEGER REFERENCES locations (id) ON DELETE CASCADE,
    device_id   INTEGER REFERENCES devices (id) ON DELETE CASCADE,
    CHECK ((tag_id IS NOT NULL) + (location_id IS NOT NULL) + (device_id IS NOT NULL) = 1)
);

CREATE INDEX alert_channel_scope_channel_id ON alert_channel_scope (channel_id);
CREATE INDEX alert_channel_scope_device_id ON alert_channel_scope (device_id);
CREATE INDEX alert_channel_scope_tag_id ON alert_channel_scope (tag_id);
