-- A webhook channel's request body, with placeholders such as {ip} filled in
-- for each alert. NULL: the default JSON body.
ALTER TABLE alert_channels ADD COLUMN body_template TEXT;
