-- +goose Up
-- private_key_jwt client assertions are single-use (RFC 7523 section 3): each
-- "jti" is kept until the assertion expires, and a second use is refused.
CREATE TABLE client_assertion_jtis (
    client_id  text        NOT NULL,
    jti        text        NOT NULL,
    expiry     timestamptz NOT NULL,
    PRIMARY KEY (client_id, jti)
);
CREATE INDEX client_assertion_jtis_expiry ON client_assertion_jtis (expiry);
