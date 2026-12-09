-- An email channel's settings, as JSON: SMTP server, port, encryption,
-- username, From and To addresses. The password is in token. NULL for other
-- kinds.
ALTER TABLE alert_channels ADD COLUMN email TEXT;
