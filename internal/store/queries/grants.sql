-- Makes a grant, or for a session-bound one finds the live grant the session
-- already holds for the application and these (sorted) scopes, and returns
-- its ID. The unique index makes a racing authorization in the same session
-- wait for this one, then find its grant. Offline grants are always new.
-- name: CreateOrReuseGrant :one
INSERT INTO grants (id, user_id, application_id, scopes, session_id, create_time)
VALUES (@id, @user_id, @application_id, @scopes, sqlc.narg(session_id), @create_time)
ON CONFLICT (session_id, application_id, scopes) WHERE session_id IS NOT NULL AND revoked_time IS NULL
DO UPDATE SET session_id = EXCLUDED.session_id
RETURNING *;

-- The live grant a session holds for an application and these sorted scopes.
-- name: FindSessionGrant :one
SELECT * FROM grants
WHERE session_id = @session_id AND application_id = @application_id AND scopes = @scopes::text[] AND revoked_time IS NULL;

-- name: CreateGrantAuthorization :exec
INSERT INTO grant_authorizations (id, grant_id, code_id, auth_time, acr, amr, aaguid, create_time)
VALUES (@id, @grant_id, sqlc.narg(code_id), @auth_time, @acr, @amr, sqlc.narg(aaguid), @create_time);

-- name: GetGrant :one
SELECT * FROM grants WHERE id = @id;

-- name: RevokeGrant :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz WHERE id = @id AND revoked_time IS NULL
RETURNING id, user_id, application_id;

-- Revokes the grant a code was redeemed for, when the code comes back.
-- name: RevokeGrantByCode :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE id = (SELECT grant_id FROM grant_authorizations WHERE code_id = @code_id::uuid) AND revoked_time IS NULL
RETURNING id, user_id, application_id;

-- Revokes the grants a browser session's sign-in made, when it signs out.
-- Offline grants belong to no session and stay.
-- name: RevokeSessionGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE session_id = @session_id::uuid AND revoked_time IS NULL
RETURNING id, user_id, application_id;

-- Revokes every grant a person holds, offline and device grants included,
-- when their account is recovered.
-- name: RevokeUserGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE user_id = @user_id AND revoked_time IS NULL
RETURNING id, user_id, application_id;

-- Carries a session's grants over to the session that replaces it when the
-- same person signs in again in the same browser. The new session is made in
-- the same transaction and holds no grant yet, so none collide.
-- name: MoveSessionGrants :execrows
UPDATE grants SET session_id = @new_session_id::uuid
WHERE session_id = @old_session_id::uuid AND revoked_time IS NULL;

-- name: CreateRefreshToken :exec
INSERT INTO refresh_tokens (id, token_hash, grant_id, authorization_id, create_time, expiry)
VALUES (@id, @token_hash, @grant_id, @authorization_id, @create_time, @expiry);

-- A refresh token with its grant and the authorization whose chain it
-- continues. The caller checks the expiry on its own clock.
-- name: GetRefreshToken :one
SELECT sqlc.embed(refresh_tokens), sqlc.embed(grants), sqlc.embed(grant_authorizations) FROM refresh_tokens
JOIN grants ON grants.id = refresh_tokens.grant_id
JOIN grant_authorizations ON grant_authorizations.id = refresh_tokens.authorization_id
WHERE refresh_tokens.token_hash = @token_hash;

-- Rotates a refresh token out. No row means it was used already.
-- name: UseRefreshToken :execrows
UPDATE refresh_tokens SET used_time = @used_time::timestamptz WHERE id = @id AND used_time IS NULL;

-- name: GetGrantSession :one
SELECT * FROM sessions WHERE id = @id;

-- The names of the groups among ids that an application may see.
-- name: VisibleGroupNames :many
SELECT g.name FROM groups g
JOIN application_groups ag ON ag.group_id = g.id
WHERE ag.application_id = @application_id AND g.id = ANY(@group_ids::uuid[])
ORDER BY g.name;

-- A used refresh token is kept until it expires, so its reuse is recognised.
-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM refresh_tokens WHERE expiry < now();

-- Revoked grants are kept 30 days for the record, then deleted with their
-- refresh tokens. A grant with no session ends when its last refresh token
-- expires, or at once if it never had one; it is deleted once every access
-- token it can have issued has expired too (an hour, the longest lifetime,
-- after it was made: each refresh token outlives the access token minted
-- with it).
-- name: DeleteEndedGrants :execrows
DELETE FROM grants g
WHERE g.revoked_time < now() - interval '30 days'
   OR (g.session_id IS NULL AND g.revoked_time IS NULL AND g.create_time < now() - interval '1 hour'
       AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.grant_id = g.id AND rt.expiry > now()));

-- Revokes the grants a person's browser sessions made, when those sessions
-- end because a credential was revoked. Offline grants stay.
-- name: RevokeUserSessionGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE user_id = @user_id AND session_id IS NOT NULL AND revoked_time IS NULL
RETURNING id, user_id, application_id;

-- The applications a person is connected to, in application ID order, from
-- their live grants on the caller's clock: not revoked, and either bound to a
-- live session or offline with an unused, unexpired refresh token (grantLive
-- and DeleteEndedGrants). Last used is the latest authorization or refresh.
-- name: ListConnectedApplications :many
WITH live AS (
    SELECT g.id, g.application_id, g.scopes, g.create_time,
           greatest(g.create_time,
                    (SELECT max(ga.create_time) FROM grant_authorizations ga WHERE ga.grant_id = g.id),
                    (SELECT max(rt.create_time) FROM refresh_tokens rt WHERE rt.grant_id = g.id)) AS last_use_time
    FROM grants g
    LEFT JOIN sessions s ON s.id = g.session_id
    WHERE g.user_id = @user_id AND g.revoked_time IS NULL
      AND (sqlc.narg(exclude_application)::uuid IS NULL OR g.application_id <> sqlc.narg(exclude_application)::uuid)
      AND CASE WHEN g.session_id IS NOT NULL
            THEN s.revoked_time IS NULL AND s.idle_expiry > @now::timestamptz AND s.absolute_expiry > @now::timestamptz
            ELSE EXISTS (SELECT 1 FROM refresh_tokens rt
                         WHERE rt.grant_id = g.id AND rt.used_time IS NULL AND rt.expiry > @now::timestamptz)
          END
)
SELECT a.id, a.name, a.display_name,
       min(l.create_time)::timestamptz AS create_time,
       max(l.last_use_time)::timestamptz AS last_use_time,
       ARRAY(SELECT DISTINCT sc FROM live l2, unnest(l2.scopes) AS sc
             WHERE l2.application_id = a.id ORDER BY sc)::text[] AS scopes,
       count(*) AS grants
FROM live l
JOIN applications a ON a.id = l.application_id
WHERE sqlc.narg(after)::uuid IS NULL OR a.id > sqlc.narg(after)::uuid
GROUP BY a.id
ORDER BY a.id LIMIT @lim;

-- Revokes every grant a person holds for an application, offline and device
-- grants included, when they disconnect it.
-- name: RevokeUserApplicationGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE user_id = @user_id AND application_id = @application_id AND revoked_time IS NULL
RETURNING id, user_id, application_id;
