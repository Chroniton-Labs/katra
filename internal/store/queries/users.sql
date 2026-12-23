-- name: CountUsers :one
SELECT count(*) FROM users;

-- name: CreateUser :one
INSERT INTO users (id, username, username_key, display_name, email, email_verified, status, webauthn_handle, locale, labels)
VALUES (@id, @username::text, lower(@username::text), @display_name, sqlc.narg(email), @email_verified, @status,
    @webauthn_handle, @locale, coalesce(sqlc.narg(labels)::jsonb, '{}'))
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE id = $1;

-- name: GetUserByUsername :one
SELECT * FROM users WHERE username_key = lower(@username::text);

-- name: GetUserByWebAuthnHandle :one
SELECT * FROM users WHERE webauthn_handle = $1;

-- name: SetUserStatus :one
UPDATE users SET status = $2, version = version + 1, update_time = now()
WHERE id = $1
RETURNING *;

-- Serializes `katra bootstrap` runs; released at the end of the transaction.
-- name: LockBootstrap :exec
SELECT pg_advisory_xact_lock(7021768893571527026);

-- name: ListUsers :many
SELECT * FROM users
WHERE (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
  AND (sqlc.narg(q)::text IS NULL OR strpos(lower(username), lower(sqlc.narg(q)::text)) > 0 OR strpos(lower(display_name), lower(sqlc.narg(q)::text)) > 0 OR strpos(lower(coalesce(email, '')), lower(sqlc.narg(q)::text)) > 0)
ORDER BY id LIMIT @lim;

-- Locked while a change decides what it may do: status changes depend on the
-- status it has now.
-- name: LockUser :one
SELECT * FROM users WHERE id = @id FOR UPDATE;

-- Optimistic concurrency: no row when the version moved on.
-- name: UpdateUser :one
UPDATE users SET username = @username::text, username_key = lower(@username::text), display_name = @display_name,
    email = sqlc.narg(email), email_verified = @email_verified, locale = @locale, labels = @labels, status = @status,
    version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- Credentials, sessions, invitations, grants, role bindings and group
-- memberships go with the person.
-- name: DeleteUser :execrows
DELETE FROM users WHERE id = @id AND version = @version;
