-- Alert channels can take "Static IP device changed address" alerts.
ALTER TABLE alert_channels ADD COLUMN ip_changes BOOLEAN NOT NULL DEFAULT TRUE;
