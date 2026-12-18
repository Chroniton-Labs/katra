-- +goose Up
-- Token signing keys (DESIGN.md sections 7 and 14). Per algorithm there is at
-- most one `active` key, which signs, and one `next` key, published in the JWKS
-- ahead of use so that relying parties already have it when it takes over.
-- A `retired` key stays published until `expiry`, so tokens it signed still
-- verify; then it is deleted.
CREATE TABLE signing_keys (
    id              uuid        PRIMARY KEY,
    -- The JWK "kid": the key's RFC 7638 thumbprint.
    kid             text        NOT NULL UNIQUE,
    algorithm       text        NOT NULL CHECK (algorithm IN ('ML-DSA-65', 'RS256', 'ES256', 'EdDSA')),
    state           text        NOT NULL CHECK (state IN ('next', 'active', 'retired')),
    public_jwk      jsonb       NOT NULL,
    -- PKCS #8, sealed under the KEK with context "signing-key:<id>".
    private_key     bytea       NOT NULL,
    create_time     timestamptz NOT NULL DEFAULT now(),
    activate_time   timestamptz,
    retire_time     timestamptz,
    expiry          timestamptz,
    CHECK ((state = 'retired') = (retire_time IS NOT NULL AND expiry IS NOT NULL)),
    CHECK (state = 'next' OR activate_time IS NOT NULL)
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (algorithm) WHERE state = 'active';
CREATE UNIQUE INDEX signing_keys_one_next ON signing_keys (algorithm) WHERE state = 'next';
