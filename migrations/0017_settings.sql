-- +goose Up
-- Installation-wide settings changed at run time through the management API
-- (DESIGN.md sections 5 and 9): one row, versioned like every resource. What
-- the configuration file holds (issuer, passkey domain, session timeouts,
-- require_post_quantum) stays there; these are the defaults it does not.
CREATE TABLE settings (
    singleton                       boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    -- Token lifetimes, in seconds, for applications that do not set their own.
    default_access_token_lifetime   integer     NOT NULL DEFAULT 600 CHECK (default_access_token_lifetime BETWEEN 60 AND 3600),
    default_id_token_lifetime       integer     NOT NULL DEFAULT 600 CHECK (default_id_token_lifetime BETWEEN 60 AND 3600),
    default_refresh_token_lifetime  integer     NOT NULL DEFAULT 2592000 CHECK (default_refresh_token_lifetime BETWEEN 3600 AND 7776000),
    -- The fewest characters a new password may have. Never below Katra's own 12.
    password_min_length             integer     NOT NULL DEFAULT 12 CHECK (password_min_length BETWEEN 12 AND 64),
    version                         bigint      NOT NULL DEFAULT 1,
    update_time                     timestamptz NOT NULL DEFAULT now()
);
INSERT INTO settings DEFAULT VALUES;
