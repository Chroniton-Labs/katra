-- name: CreateLoginFlow :one
INSERT INTO login_flows (id, token_hash, kind, user_id, invitation_id, state, expiry)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: GetLoginFlow :one
SELECT * FROM login_flows WHERE token_hash = $1 AND expiry > now();

-- name: UpdateLoginFlow :exec
UPDATE login_flows SET user_id = $2, state = $3 WHERE id = $1;

-- name: DeleteLoginFlow :exec
DELETE FROM login_flows WHERE id = $1;

-- name: DeleteExpiredLoginFlows :execrows
DELETE FROM login_flows WHERE expiry < now();
