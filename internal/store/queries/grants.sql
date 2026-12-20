-- name: CreateGrant :exec
INSERT INTO grants (id, user_id, application_id, scopes, session_id, auth_time, acr, amr, aaguid, code_id, create_time)
VALUES (@id, @user_id, @application_id, @scopes, sqlc.narg(session_id), @auth_time, @acr, @amr, sqlc.narg(aaguid),
        sqlc.narg(code_id), @create_time);

-- name: GetGrant :one
SELECT * FROM grants WHERE id = @id;

-- name: RevokeGrant :execrows
UPDATE grants SET revoked_time = @revoked_time::timestamptz WHERE id = @id AND revoked_time IS NULL;

-- Revokes the grant a code was redeemed for, when the code comes back.
-- name: RevokeGrantByCode :execrows
UPDATE grants SET revoked_time = @revoked_time::timestamptz WHERE code_id = @code_id AND revoked_time IS NULL;

-- Revokes the grants a browser session's sign-in made, when it signs out.
-- Offline grants belong to no session and stay.
-- name: RevokeSessionGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE session_id = @session_id::uuid AND revoked_time IS NULL
RETURNING id;

-- Revokes every grant a person holds, offline and device grants included,
-- when their account is recovered.
-- name: RevokeUserGrants :many
UPDATE grants SET revoked_time = @revoked_time::timestamptz
WHERE user_id = @user_id AND revoked_time IS NULL
RETURNING id;

-- Carries a session's grants over to the session that replaces it when the
-- same person signs in again in the same browser.
-- name: MoveSessionGrants :execrows
UPDATE grants SET session_id = @new_session_id::uuid
WHERE session_id = @old_session_id::uuid AND revoked_time IS NULL;

-- name: CreateRefreshToken :exec
INSERT INTO refresh_tokens (id, token_hash, grant_id, create_time, expiry)
VALUES (@id, @token_hash, @grant_id, @create_time, @expiry);

-- The caller checks the expiry on its own clock.
-- name: GetRefreshToken :one
SELECT sqlc.embed(refresh_tokens), sqlc.embed(grants) FROM refresh_tokens
JOIN grants ON grants.id = refresh_tokens.grant_id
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
RETURNING id;
