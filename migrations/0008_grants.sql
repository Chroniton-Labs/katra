-- +goose Up
-- Grants and refresh tokens (DESIGN.md section 7, M2 step 7), the post-quantum
-- rule on access policies, and what an authorization request and code need to
-- carry for them.
--
-- Expiry times here are set and checked on Katra's clock (oidc.Deps.Now); the
-- database's now() is used only to delete expired rows.

-- An access policy may demand post-quantum signatures: an application using it
-- with a classical signing algorithm gets no tokens.
ALTER TABLE access_policies ADD COLUMN require_post_quantum boolean NOT NULL DEFAULT false;

-- The level an application asked for with acr_values (section 6), a
-- requirement alongside the access policy's. NULL when none was recognised.
ALTER TABLE authorization_requests
    ADD COLUMN acr_level text CHECK (acr_level IN ('mfa', 'passkey', 'hardware'));

-- The passkey model of the sign-in a code came from, so a refresh can decide
-- `hardware` under the policy as it is then.
ALTER TABLE authorization_codes ADD COLUMN aaguid uuid;

-- A grant: what a person let an application have, and the sign-in it came
-- from. Every token belongs to one; revoking it ends them all.
CREATE TABLE grants (
    id              uuid        PRIMARY KEY,
    user_id         uuid        NOT NULL REFERENCES users ON DELETE CASCADE,
    application_id  uuid        NOT NULL REFERENCES applications ON DELETE CASCADE,
    scopes          text[]      NOT NULL,
    -- The browser session the grant ends with. NULL for an offline_access
    -- grant, which outlives it.
    session_id      uuid        REFERENCES sessions ON DELETE CASCADE,
    auth_time       timestamptz NOT NULL,
    -- urn:katra:acr:<level> as reached at the sign-in, the RFC 8176 amr, and
    -- the passkey model, if one was used.
    acr             text        NOT NULL,
    amr             text[]      NOT NULL,
    aaguid          uuid,
    -- The code redeemed for it, so redeeming the code again revokes it.
    -- NULL for grants made otherwise (the device flow).
    code_id         uuid        UNIQUE REFERENCES authorization_codes ON DELETE SET NULL,
    create_time     timestamptz NOT NULL,
    revoked_time    timestamptz
);
CREATE INDEX grants_user ON grants (user_id);
CREATE INDEX grants_session ON grants (session_id) WHERE session_id IS NOT NULL;
CREATE INDEX grants_revoked ON grants (revoked_time) WHERE revoked_time IS NOT NULL;

-- Refresh tokens: katra_rt_ plus 256 random bits, stored as SHA-256. Rotated
-- on every use: a used token is kept until it expires, so presenting it again
-- is recognised as reuse and revokes the grant.
CREATE TABLE refresh_tokens (
    id           uuid        PRIMARY KEY,
    token_hash   bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    grant_id     uuid        NOT NULL REFERENCES grants ON DELETE CASCADE,
    create_time  timestamptz NOT NULL,
    expiry       timestamptz NOT NULL,
    used_time    timestamptz
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);
CREATE INDEX refresh_tokens_expiry ON refresh_tokens (expiry);
