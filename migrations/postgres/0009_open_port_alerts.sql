-- Device events gain the kinds `port_opened` and `port_closed` (a probe found
-- a port open that was not, or no longer found one; `detail` names it), and
-- alert channels can take "New open ports" alerts.
ALTER TABLE alert_channels ADD COLUMN open_ports BOOLEAN NOT NULL DEFAULT TRUE;
