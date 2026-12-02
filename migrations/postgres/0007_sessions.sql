-- Logins (auth mode `oidc`). The cookie holds a random token; only its
-- SHA-256 hash is stored, so a leaked database cannot be used to log in.
CREATE TABLE sessions (
    token_hash TEXT        PRIMARY KEY,
    -- The provider's `sub` claim.
    subject    TEXT        NOT NULL,
    name       TEXT,
    email      TEXT,
    -- admin | viewer, mapped from the groups claim at login.
    role       TEXT        NOT NULL,
    -- Sent to the provider's end_session_endpoint as id_token_hint at logout.
    id_token   TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    -- Extended on activity (sliding expiry).
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sessions_expires_at ON sessions (expires_at);
