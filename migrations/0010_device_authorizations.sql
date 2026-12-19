-- +goose Up
-- The device authorization grant (RFC 8628, DESIGN.md section 7, M2 step 8):
-- a TV or CLI asks for a device code and shows a short user code; a person
-- enters it at /login/device and approves or denies, while the device polls
-- the token endpoint.
--
-- Expiry times here are set and checked on Katra's clock (oidc.Deps.Now); the
-- database's now() is used only to delete expired rows.
CREATE TABLE device_authorizations (
    id               uuid        PRIMARY KEY,
    -- The device code (256 random bits) and the user code (8 letters, without
    -- the hyphen), both stored as SHA-256.
    device_code_hash bytea       NOT NULL UNIQUE CHECK (length(device_code_hash) = 32),
    user_code_hash   bytea       NOT NULL UNIQUE CHECK (length(user_code_hash) = 32),
    application_id   uuid        NOT NULL REFERENCES applications ON DELETE CASCADE,
    scopes           text[]      NOT NULL,
    create_time      timestamptz NOT NULL,
    expiry           timestamptz NOT NULL,
    -- The polling interval, raised by slow_down, and the last poll.
    interval_seconds integer     NOT NULL CHECK (interval_seconds > 0),
    last_poll_time   timestamptz,
    status           text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    -- When the person was sent to sign in again to meet the access policy:
    -- a sign-in since then that still falls short is a refusal, not a loop.
    step_up_time     timestamptz,
    -- Who answered, and when. An approval carries the sign-in it was made
    -- with, which the grant takes.
    user_id          uuid        REFERENCES users ON DELETE CASCADE,
    decision_time    timestamptz,
    auth_time        timestamptz,
    acr              text,
    amr              text[],
    aaguid           uuid,
    -- When the device redeemed it, and the grant it got: redeeming it again
    -- revokes that grant.
    used_time        timestamptz,
    grant_id         uuid        REFERENCES grants ON DELETE SET NULL,
    CHECK (status = 'pending' OR (user_id IS NOT NULL AND decision_time IS NOT NULL)),
    CHECK (status <> 'approved' OR (auth_time IS NOT NULL AND acr IS NOT NULL AND amr IS NOT NULL)),
    CHECK (used_time IS NULL OR status = 'approved')
);
CREATE INDEX device_authorizations_expiry ON device_authorizations (expiry);
