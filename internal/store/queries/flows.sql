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

-- TakeLoginFlow uses up a flow named by its token, of kind and for user,
-- unless it expired by now: a single-use handle.
-- name: TakeLoginFlow :one
DELETE FROM login_flows
WHERE token_hash = @token_hash AND kind = @kind AND user_id = @user_id AND expiry > @now
RETURNING *;

-- Ends every sign-in, enrollment or ceremony in progress for a person, when
-- they are disabled.
-- name: DeleteUserLoginFlows :execrows
DELETE FROM login_flows WHERE user_id = @user_id;

-- name: DeleteExpiredLoginFlows :execrows
DELETE FROM login_flows WHERE expiry < now();

-- CountLiveLoginFlows counts a person's flows of kind that have not expired
-- by now.
-- name: CountLiveLoginFlows :one
SELECT count(*) FROM login_flows WHERE user_id = @user_id AND kind = @kind AND expiry > @now;
