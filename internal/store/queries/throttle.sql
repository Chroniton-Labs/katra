-- name: EnsureThrottle :exec
INSERT INTO auth_throttle (key) VALUES ($1) ON CONFLICT (key) DO NOTHING;

-- name: LockThrottle :one
SELECT * FROM auth_throttle WHERE key = $1 FOR UPDATE;

-- name: SaveThrottle :exec
UPDATE auth_throttle
SET failures = $2, window_start = $3, locked_until = $4, lockouts = $5, update_time = now()
WHERE key = $1;

-- The latest lockout still in force among keys; no row when none is.
-- name: ThrottleLockedUntil :one
SELECT locked_until FROM auth_throttle
WHERE key = ANY(@keys::text[]) AND locked_until > now()
ORDER BY locked_until DESC
LIMIT 1;

-- name: ResetThrottle :exec
UPDATE auth_throttle SET failures = 0, window_start = now(), update_time = now() WHERE key = $1;

-- name: DeleteStaleThrottles :execrows
DELETE FROM auth_throttle
WHERE update_time < now() - interval '7 days' AND (locked_until IS NULL OR locked_until < now());
