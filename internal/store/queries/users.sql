-- name: CountUsers :one
SELECT count(*) FROM users;

-- name: CreateUser :one
INSERT INTO users (id, username, username_key, display_name, email, status, webauthn_handle)
VALUES ($1, $2, lower($2), $3, $4, $5, $6)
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
