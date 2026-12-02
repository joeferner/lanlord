-- API tokens for scripts and integrations (`Authorization: Bearer <token>`).
-- Only the SHA-256 hash of a token is stored; it is shown once, at creation.
CREATE TABLE api_tokens (
    id           INTEGER     PRIMARY KEY AUTOINCREMENT,
    name         TEXT        NOT NULL,
    token_hash   TEXT        NOT NULL UNIQUE,
    -- The token's first characters, so users can tell their tokens apart.
    prefix       TEXT        NOT NULL,
    -- admin | viewer
    role         TEXT        NOT NULL,
    -- Display name of the admin who created it (NULL in auth mode `none`).
    created_by   TEXT,
    created_at   TEXT        NOT NULL,
    -- NULL: never expires.
    expires_at   TEXT,
    last_used_at TEXT
);
