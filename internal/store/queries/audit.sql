-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, actor_type, actor_id, action, target_type, target_id, result, source_addr, user_agent, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: ListAuditEvents :many
SELECT * FROM audit_events ORDER BY time DESC, id DESC LIMIT $1;

-- The audit log for the management API, newest first. Every filter is
-- optional; before_time and before_id are the last event of the previous
-- page, so pages stay put while events are added.
-- name: SearchAuditEvents :many
SELECT * FROM audit_events
WHERE (sqlc.narg(actor_type)::text IS NULL OR actor_type = sqlc.narg(actor_type)::text)
  AND (sqlc.narg(actor_id)::uuid IS NULL OR actor_id = sqlc.narg(actor_id)::uuid)
  AND (sqlc.narg(target_type)::text IS NULL OR target_type = sqlc.narg(target_type)::text)
  AND (sqlc.narg(target_id)::text IS NULL OR target_id = sqlc.narg(target_id)::text)
  AND (sqlc.narg(action)::text IS NULL OR action = sqlc.narg(action)::text)
  AND (sqlc.narg(result)::text IS NULL OR result = sqlc.narg(result)::text)
  AND (sqlc.narg(since)::timestamptz IS NULL OR time >= sqlc.narg(since)::timestamptz)
  AND (sqlc.narg(until)::timestamptz IS NULL OR time < sqlc.narg(until)::timestamptz)
  AND (sqlc.narg(before_time)::timestamptz IS NULL
       OR (time, id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)::uuid))
ORDER BY time DESC, id DESC
LIMIT @lim;
