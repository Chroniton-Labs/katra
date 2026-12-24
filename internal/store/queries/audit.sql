-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, actor_type, actor_id, action, target_type, target_id, result, source_addr, user_agent, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: ListAuditEvents :many
SELECT * FROM audit_events ORDER BY time DESC, id DESC LIMIT $1;

-- The audit log for the management API, newest first. Every filter is
-- optional; before_time and before_id are the last event of the previous
-- page, so pages stay put while events are added.
-- name: SearchAuditEvents :many
SELECT *, audit_post_quantum_gap(details)::boolean AS post_quantum_gap FROM audit_events
WHERE (sqlc.narg(actor_type)::text IS NULL OR actor_type = sqlc.narg(actor_type)::text)
  AND (sqlc.narg(actor_id)::uuid IS NULL OR actor_id = sqlc.narg(actor_id)::uuid)
  AND (sqlc.narg(target_type)::text IS NULL OR target_type = sqlc.narg(target_type)::text)
  AND (sqlc.narg(target_id)::text IS NULL OR target_id = sqlc.narg(target_id)::text)
  AND (sqlc.narg(action)::text IS NULL OR action = sqlc.narg(action)::text)
  AND (sqlc.narg(result)::text IS NULL OR result = sqlc.narg(result)::text)
  AND (sqlc.narg(actions)::text[] IS NULL OR action = ANY(sqlc.narg(actions)::text[]))
  AND (NOT @refusals::boolean OR result <> 'success')
  AND (NOT @gaps::boolean OR audit_post_quantum_gap(details))
  AND (sqlc.narg(since)::timestamptz IS NULL OR time >= sqlc.narg(since)::timestamptz)
  AND (sqlc.narg(until)::timestamptz IS NULL OR time < sqlc.narg(until)::timestamptz)
  AND (sqlc.narg(before_time)::timestamptz IS NULL
       OR (time, id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)::uuid))
ORDER BY time DESC, id DESC
LIMIT @lim;

-- What happened to a person's own account, newest first: events about them,
-- their sign-ins to applications, and their grants. What they did to someone
-- else's account is not theirs, and what only followed from another event
-- (part_of) is told by that one.
-- name: ListActivity :many
SELECT *, audit_post_quantum_gap(details)::boolean AS post_quantum_gap FROM audit_events
WHERE ((target_type = 'user' AND target_id = @target_id::text)
       OR (target_type = 'application' AND actor_id = @user_id::uuid)
       OR (target_type = 'grant' AND details->>'user_id' = @target_id::text))
  AND details->>'part_of' IS NULL
  AND action = ANY(@actions::text[])
  AND (sqlc.narg(before_time)::timestamptz IS NULL
       OR (time, id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)::uuid))
ORDER BY time DESC, id DESC
LIMIT @lim;

-- What things are called now, by ID, for the events that mention them. A
-- grant is called after its application.
-- name: AuditNames :many
SELECT u.id, coalesce(nullif(u.display_name, ''), u.username)::text AS name FROM users u WHERE u.id = ANY(@ids::uuid[])
UNION ALL SELECT g.id, g.name::text FROM groups g WHERE g.id = ANY(@ids::uuid[])
UNION ALL SELECT s.id, s.name::text FROM service_accounts s WHERE s.id = ANY(@ids::uuid[])
UNION ALL SELECT a.id, coalesce(nullif(a.display_name, ''), a.name)::text FROM applications a WHERE a.id = ANY(@ids::uuid[])
UNION ALL SELECT p.id, p.name::text FROM access_policies p WHERE p.id = ANY(@ids::uuid[])
UNION ALL SELECT l.id, coalesce(nullif(l.display_name, ''), l.name)::text FROM links l WHERE l.id = ANY(@ids::uuid[])
UNION ALL SELECT gr.id, coalesce(nullif(ga.display_name, ''), ga.name)::text
          FROM grants gr JOIN applications ga ON ga.id = gr.application_id WHERE gr.id = ANY(@ids::uuid[]);
