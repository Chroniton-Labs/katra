-- name: CreateAccessPolicy :one
INSERT INTO access_policies (id, name, description, labels, hardware_aaguids, require_post_quantum)
VALUES (@id, @name, @description, @labels, @hardware_aaguids, @require_post_quantum)
RETURNING *;

-- name: GetAccessPolicy :one
SELECT * FROM access_policies WHERE id = @id;

-- name: GetAccessPolicyByName :one
SELECT * FROM access_policies WHERE name = @name;

-- name: ListAccessPolicies :many
SELECT * FROM access_policies
WHERE (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
  AND (sqlc.narg(q)::text IS NULL OR strpos(lower(name), lower(sqlc.narg(q)::text)) > 0 OR strpos(lower(description), lower(sqlc.narg(q)::text)) > 0)
ORDER BY id LIMIT @lim;

-- name: UpdateAccessPolicy :one
UPDATE access_policies SET name = @name, description = @description, labels = @labels,
    hardware_aaguids = @hardware_aaguids, require_post_quantum = @require_post_quantum, version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteAccessPolicy :execrows
DELETE FROM access_policies WHERE id = @id AND version = @version;

-- name: DeleteAccessPolicyRules :exec
DELETE FROM access_policy_rules WHERE policy_id = @policy_id;

-- name: CreateAccessPolicyRule :exec
INSERT INTO access_policy_rules (id, policy_id, position, effect, everyone, assurance, max_age_seconds)
VALUES (@id, @policy_id, @position, @effect, @everyone, sqlc.narg(assurance), sqlc.narg(max_age_seconds));

-- name: CreateAccessPolicyRuleSubject :exec
INSERT INTO access_policy_rule_subjects (rule_id, group_id, service_account_id)
VALUES (@rule_id, sqlc.narg(group_id), sqlc.narg(service_account_id));

-- name: ListAccessPolicyRules :many
SELECT * FROM access_policy_rules WHERE policy_id = @policy_id ORDER BY position;

-- name: ListAccessPolicyRuleSubjects :many
SELECT s.* FROM access_policy_rule_subjects s
JOIN access_policy_rules r ON r.id = s.rule_id
WHERE r.policy_id = @policy_id;
