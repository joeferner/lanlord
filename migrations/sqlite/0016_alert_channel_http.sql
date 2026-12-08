-- Extra HTTP headers sent to an alert channel's server, e.g. the access
-- token of a reverse proxy in front of it: a JSON array of
-- {"name": ..., "value": ...}. NULL: none.
ALTER TABLE alert_channels ADD COLUMN headers TEXT;
-- FALSE: accept any TLS certificate from the server (self-signed, expired,
-- wrong name).
ALTER TABLE alert_channels ADD COLUMN tls_verify BOOLEAN NOT NULL DEFAULT TRUE;
-- PEM certificate(s) of a CA trusted besides the system's, e.g. a home CA
-- that signed the server's certificate. NULL: none.
ALTER TABLE alert_channels ADD COLUMN ca_cert TEXT;
