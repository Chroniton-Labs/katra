-- +goose Up
-- The authorization endpoint (DESIGN.md section 7, M2 steps 6-7): requests
-- waiting for the person to sign in, step up or consent; consents people
-- remember; and authorization codes.
--
-- Expiry times here are set and checked on Katra's clock (oidc.Deps.Now); the
-- database's now() is used only to delete expired rows.

-- The passkey model a session was started with, so a policy's hardware list
-- decides `hardware` assurance (section 5). NULL for other methods.
ALTER TABLE sessions ADD COLUMN aaguid uuid;

-- PKCE is required unless a confidential (web) application turns it off for a
-- client known to check the nonce. Public clients never can.
ALTER TABLE applications
    ADD COLUMN require_pkce boolean NOT NULL DEFAULT true,
    ADD CONSTRAINT applications_pkce_public CHECK (require_pkce OR type = 'web');

-- A validated authorization request, kept while the person signs in, steps up
-- or consents. The browser carries an opaque handle; only its SHA-256 is here.
CREATE TABLE authorization_requests (
    id               uuid        PRIMARY KEY,
    handle_hash      bytea       NOT NULL UNIQUE CHECK (length(handle_hash) = 32),
    application_id   uuid        NOT NULL REFERENCES applications ON DELETE CASCADE,
    redirect_uri     text        NOT NULL,
    -- Granted scopes: those requested that the application is configured for.
    scopes           text[]      NOT NULL,
    state            text,
    nonce            text,
    -- S256 only; NULL when none was sent.
    code_challenge   text,
    -- The prompt values sent: none, login, consent.
    prompt           text[]      NOT NULL DEFAULT '{}',
    max_age_seconds  integer     CHECK (max_age_seconds >= 0),
    create_time      timestamptz NOT NULL,
    expiry           timestamptz NOT NULL,
    -- When the person was last sent to step up for this request: a sign-in
    -- after it that still falls short is refused, not sent round again.
    step_up_time     timestamptz,
    -- The person's answer on the consent page, and who gave it.
    consent          text        CHECK (consent IN ('granted', 'denied')),
    consent_user_id  uuid        REFERENCES users ON DELETE CASCADE,
    CHECK ((consent IS NULL) = (consent_user_id IS NULL))
);
CREATE INDEX authorization_requests_expiry ON authorization_requests (expiry);

-- Consent a person gave an `explicit` application, for these scopes. A later
-- request for no more than these is not asked again.
CREATE TABLE consents (
    user_id         uuid        NOT NULL REFERENCES users ON DELETE CASCADE,
    application_id  uuid        NOT NULL REFERENCES applications ON DELETE CASCADE,
    scopes          text[]      NOT NULL,
    time            timestamptz NOT NULL,
    PRIMARY KEY (user_id, application_id)
);

-- Authorization codes: 256 random bits, stored as SHA-256, single-use. Bound
-- to the client, redirect URI, PKCE challenge, scopes, nonce and the sign-in
-- they came from. A used code is kept until well past its expiry, so a second
-- redemption is recognised and can revoke what the first one issued.
CREATE TABLE authorization_codes (
    id              uuid        PRIMARY KEY,
    code_hash       bytea       NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    application_id  uuid        NOT NULL REFERENCES applications ON DELETE CASCADE,
    redirect_uri    text        NOT NULL,
    -- The S256 challenge. NULL only when the application does not require PKCE
    -- and the request sent none; a challenge that was sent is always kept.
    code_challenge  text,
    scopes          text[]      NOT NULL,
    nonce           text,
    session_id      uuid        NOT NULL REFERENCES sessions ON DELETE CASCADE,
    user_id         uuid        NOT NULL REFERENCES users ON DELETE CASCADE,
    auth_time       timestamptz NOT NULL,
    -- The acr value (urn:katra:acr:<level>) and RFC 8176 amr of the sign-in.
    acr             text        NOT NULL,
    amr             text[]      NOT NULL,
    create_time     timestamptz NOT NULL,
    expiry          timestamptz NOT NULL,
    used_time       timestamptz
);
CREATE INDEX authorization_codes_expiry ON authorization_codes (expiry);
