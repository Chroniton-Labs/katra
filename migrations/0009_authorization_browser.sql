-- +goose Up
-- A pending authorization request is bound to the browser that started it:
-- a __Host- cookie holds a random value whose SHA-256 is stored here, and
-- resuming the request or answering its consent page needs it (DESIGN.md
-- section 7). Requests live 15 minutes; any in flight across this upgrade
-- were made without the cookie and are dropped.
DELETE FROM authorization_requests;
ALTER TABLE authorization_requests
    ADD COLUMN browser_hash bytea NOT NULL CHECK (length(browser_hash) = 32);
