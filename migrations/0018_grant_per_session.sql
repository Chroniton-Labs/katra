-- +goose Up
-- One grant per application per browser session (DESIGN.md section 7). An
-- application that authorizes again in a session where it already holds a
-- live grant for the same scopes (a page load that signs in silently, a
-- second tab, a step-up) gets its new code and tokens on that grant instead
-- of a new one. Offline and device grants stay one per authorization.
--
-- The sign-in a token carries (auth_time, acr, amr, the passkey model) now
-- belongs to each authorization, not to the grant: two authorizations on one
-- grant may come from different sign-ins (one stepped up), and a refresh on
-- one must not take the other's. Each authorization's refresh tokens form a
-- chain that rotates on its own; reusing a rotated-out token still revokes
-- the whole grant.

-- An authorization a grant was made or reused for: the sign-in it came from
-- and, for an authorization code, the code, so redeeming that code again
-- revokes the grant.
CREATE TABLE grant_authorizations (
    id           uuid        PRIMARY KEY,
    grant_id     uuid        NOT NULL REFERENCES grants ON DELETE CASCADE,
    -- NULL for a device authorization (the device authorization row names
    -- its grant) and once the code is deleted.
    code_id      uuid        UNIQUE REFERENCES authorization_codes ON DELETE SET NULL,
    auth_time    timestamptz NOT NULL,
    -- urn:katra:acr:<level> as reached at the sign-in, the RFC 8176 amr, and
    -- the passkey model, if one was used.
    acr          text        NOT NULL,
    amr          text[]      NOT NULL,
    aaguid       uuid,
    create_time  timestamptz NOT NULL
);
CREATE INDEX grant_authorizations_grant ON grant_authorizations (grant_id);

-- Every grant so far came from one authorization; it keeps the grant's ID.
INSERT INTO grant_authorizations (id, grant_id, code_id, auth_time, acr, amr, aaguid, create_time)
SELECT id, id, code_id, auth_time, acr, amr, aaguid, create_time FROM grants;

-- A refresh token belongs to the authorization whose chain it continues.
ALTER TABLE refresh_tokens ADD COLUMN authorization_id uuid REFERENCES grant_authorizations ON DELETE CASCADE;
UPDATE refresh_tokens SET authorization_id = grant_id;
ALTER TABLE refresh_tokens ALTER COLUMN authorization_id SET NOT NULL;
CREATE INDEX refresh_tokens_authorization ON refresh_tokens (authorization_id);

ALTER TABLE grants
    DROP COLUMN auth_time,
    DROP COLUMN acr,
    DROP COLUMN amr,
    DROP COLUMN aaguid,
    DROP COLUMN code_id;

-- A session-bound grant is found by its scopes as a set: they are kept
-- sorted, so equal sets compare equal.
UPDATE grants SET scopes = ARRAY(SELECT DISTINCT s FROM unnest(scopes) AS s ORDER BY s) WHERE session_id IS NOT NULL;

-- Merge the live session-bound grants that would share a row from now on into
-- the newest of each set: its authorizations and refresh tokens move to it,
-- so their applications can still refresh, and the others are revoked (their
-- access tokens stop working; the console signs in again on its own).
WITH merges AS (
    SELECT id, keep FROM (
        SELECT id, first_value(id) OVER (PARTITION BY session_id, application_id, scopes ORDER BY create_time DESC, id DESC) AS keep
        FROM grants WHERE session_id IS NOT NULL AND revoked_time IS NULL
    ) ranked WHERE id <> keep
), moved_authorizations AS (
    UPDATE grant_authorizations ga SET grant_id = m.keep FROM merges m WHERE ga.grant_id = m.id
), moved_refresh_tokens AS (
    UPDATE refresh_tokens rt SET grant_id = m.keep FROM merges m WHERE rt.grant_id = m.id
), revoked AS (
    UPDATE grants g SET revoked_time = now() FROM merges m WHERE g.id = m.id
)
INSERT INTO audit_events (id, actor_type, action, target_type, target_id, result, details)
SELECT gen_random_uuid(), 'system', 'grant.revoke', 'grant', m.id::text, 'success',
       jsonb_build_object('reason', 'merged into grant ' || m.keep::text)
FROM merges m;

-- At most one live grant per application per browser session for a set of
-- scopes: two authorizations racing in one session find the same row.
CREATE UNIQUE INDEX grants_session_application ON grants (session_id, application_id, scopes)
    WHERE session_id IS NOT NULL AND revoked_time IS NULL;
