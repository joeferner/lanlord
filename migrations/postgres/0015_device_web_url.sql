-- The device's own web UI (e.g. https://nas.lan:5001/), set by the user;
-- shown as a link. NULL: none.
ALTER TABLE devices ADD COLUMN web_url TEXT;
