-- name: CreateSession :one
INSERT INTO sessions (id, token_hash, user_id, assurance, amr, auth_time, idle_expiry, absolute_expiry, user_agent, source_addr, aaguid)
VALUES (@id, @token_hash, @user_id, @assurance, @amr, @auth_time, @idle_expiry, @absolute_expiry, @user_agent, @source_addr, sqlc.narg(aaguid))
RETURNING *;

-- A session counts only while it is unrevoked, unexpired, and its person is
-- active: disabling someone signs them out everywhere at once.
-- name: GetLiveSession :one
SELECT sqlc.embed(sessions) FROM sessions
JOIN users ON users.id = sessions.user_id AND users.status = 'active'
WHERE sessions.token_hash = $1
  AND sessions.revoked_time IS NULL
  AND sessions.idle_expiry > now()
  AND sessions.absolute_expiry > now();

-- name: TouchSession :exec
UPDATE sessions SET last_seen = now(), idle_expiry = least(@idle_expiry::timestamptz, absolute_expiry)
WHERE id = $1;

-- Step-up: new token, higher assurance, fresh auth_time, and the AAGUID of
-- the passkey used (NULL for other methods).
-- name: ElevateSession :exec
UPDATE sessions SET token_hash = @token_hash, assurance = @assurance, amr = @amr, aaguid = sqlc.narg(aaguid), auth_time = now()
WHERE id = @id AND revoked_time IS NULL;

-- name: RevokeSession :execrows
UPDATE sessions SET revoked_time = now()
WHERE id = $1 AND user_id = $2 AND revoked_time IS NULL;

-- Returns the sessions it ended, for the audit log.
-- name: RevokeUserSessions :many
UPDATE sessions SET revoked_time = now()
WHERE user_id = $1 AND revoked_time IS NULL
RETURNING id;

-- name: ListUserSessions :many
SELECT * FROM sessions
WHERE user_id = $1 AND revoked_time IS NULL AND idle_expiry > now() AND absolute_expiry > now()
ORDER BY last_seen DESC;

-- name: DeleteDeadSessions :execrows
DELETE FROM sessions
WHERE absolute_expiry < now() - interval '30 days'
   OR revoked_time < now() - interval '30 days'
   OR idle_expiry < now() - interval '30 days';

-- A person's live sessions for the management API, in creation order, on the
-- caller's clock.
-- name: ListLiveUserSessions :many
SELECT * FROM sessions
WHERE user_id = @user_id AND revoked_time IS NULL
  AND idle_expiry > @now::timestamptz AND absolute_expiry > @now::timestamptz
  AND (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
ORDER BY id LIMIT @lim;

-- name: GetUserSession :one
SELECT * FROM sessions WHERE id = @id AND user_id = @user_id;
