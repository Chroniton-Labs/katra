-- name: CreateRoleBinding :exec
INSERT INTO role_bindings (id, user_id, role) VALUES ($1, $2, $3)
ON CONFLICT (user_id, role) DO NOTHING;

-- name: CountRoleHolders :one
SELECT count(*) FROM role_bindings WHERE role = $1;

-- name: UserRoles :many
SELECT role FROM role_bindings WHERE user_id = $1 ORDER BY role;
