-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, actor_type, actor_id, action, target_type, target_id, result, source_addr, user_agent, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: ListAuditEvents :many
SELECT * FROM audit_events ORDER BY time DESC, id DESC LIMIT $1;
