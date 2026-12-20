-- +goose Up
-- Katra's console is an OIDC client of Katra itself (DESIGN.md sections 9
-- and 11): a built-in public spa client with a fixed ID, created here so it
-- exists in every installation, at every schema version that knows it,
-- without a write at start-up. It is reserved: the management API reads it
-- but never changes or deletes it, and its name cannot be taken. Its
-- redirect URI is not stored: it is <server.public_url>/console/callback,
-- derived when it is used. Its only scope is katra-api; it gets no ID token.
--
-- Its access policy admits everyone, as one explicit rule, and is reserved
-- too: what a person may do is decided by their roles at the API, not by
-- who may sign in to the console.
INSERT INTO access_policies (id, name, description)
VALUES ('00000000-0000-7000-8000-000000000002', 'katra-console',
        'Built in: everyone may sign in to the Katra console. What they can do there is decided by their roles.');

INSERT INTO access_policy_rules (id, policy_id, position, effect, everyone)
VALUES ('00000000-0000-7000-8000-000000000003', '00000000-0000-7000-8000-000000000002', 0, 'allow', true);

INSERT INTO applications (
    id, name, display_name, description, type, redirect_uris, grant_types, scopes,
    token_endpoint_auth_method, signing_algorithm, access_token_lifetime, id_token_lifetime,
    refresh_token_lifetime, consent, access_policy_id, require_pkce)
VALUES ('00000000-0000-7000-8000-000000000001', 'katra-console', 'Katra console',
        'Built in: the console, signing people in to the management API.', 'spa', '{}',
        '{authorization_code,refresh_token}', '{katra-api}', 'none', 'ML-DSA-65', 600, 600,
        2592000, 'implicit', '00000000-0000-7000-8000-000000000002', true);
