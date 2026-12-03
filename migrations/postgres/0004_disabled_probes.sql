-- The one switch for all active probes (`active_probing_enabled`) became a
-- switch per probe (`disabled_probes`). Probing that was turned off stays off
-- for every probe, including ones added later.
INSERT INTO settings (key, value)
SELECT 'disabled_probes', '["nmap","snmp"]' FROM settings
WHERE key = 'active_probing_enabled' AND value = 'false';
DELETE FROM settings WHERE key = 'active_probing_enabled';
