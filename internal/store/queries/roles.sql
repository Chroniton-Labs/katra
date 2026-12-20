-- name: CreateRoleBinding :exec
INSERT INTO role_bindings (id, user_id, role) VALUES ($1, $2, $3)
ON CONFLICT (user_id, role) DO NOTHING;

-- name: UserRoles :many
SELECT role FROM role_bindings WHERE user_id = $1 ORDER BY role;

-- name: ListRoleHolders :many
SELECT users.* FROM users
JOIN role_bindings ON role_bindings.user_id = users.id
WHERE role_bindings.role = $1
ORDER BY users.username_key;

-- name: CreateSubjectRoleBinding :one
INSERT INTO role_bindings (id, user_id, service_account_id, group_id, role)
VALUES (@id, sqlc.narg(user_id), sqlc.narg(service_account_id), sqlc.narg(group_id), @role)
RETURNING *;

-- name: GetRoleBinding :one
SELECT * FROM role_bindings WHERE id = @id;

-- Every filter is optional and exact. subject_type picks which subject
-- column must be set; subject_id matches whichever one is.
-- name: ListRoleBindings :many
SELECT * FROM role_bindings
WHERE (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
  AND (sqlc.narg(subject_type)::text IS NULL OR CASE sqlc.narg(subject_type)::text
        WHEN 'user' THEN user_id IS NOT NULL
        WHEN 'service_account' THEN service_account_id IS NOT NULL
        WHEN 'group' THEN group_id IS NOT NULL
        ELSE false END)
  AND (sqlc.narg(subject_id)::uuid IS NULL
        OR coalesce(user_id, service_account_id, group_id) = sqlc.narg(subject_id)::uuid)
  AND (sqlc.narg(role)::text IS NULL OR role = sqlc.narg(role)::text)
ORDER BY id LIMIT @lim;

-- name: DeleteRoleBinding :execrows
DELETE FROM role_bindings WHERE id = @id;

-- A person's roles: their own and those of every group they are in.
-- name: EffectiveUserRoles :many
WITH RECURSIVE g(id) AS (
    SELECT m.group_id FROM group_members m WHERE m.user_id = @user_id
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT DISTINCT rb.role FROM role_bindings rb
WHERE rb.user_id = @user_id OR rb.group_id IN (SELECT g.id FROM g)
ORDER BY rb.role;

-- name: EffectiveServiceAccountRoles :many
WITH RECURSIVE g(id) AS (
    SELECT m.group_id FROM group_members m WHERE m.service_account_id = @service_account_id
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT DISTINCT rb.role FROM role_bindings rb
WHERE rb.service_account_id = @service_account_id OR rb.group_id IN (SELECT g.id FROM g)
ORDER BY rb.role;

-- Whether a group, or any group it is inside, holds a role: changing its
-- members changes who holds that role.
-- name: GroupHoldsRole :one
WITH RECURSIVE g(id) AS (
    SELECT @group_id::uuid
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT EXISTS (SELECT 1 FROM role_bindings rb WHERE rb.group_id IN (SELECT g.id FROM g));

-- Serializes changes that could leave no owner: removing an owner binding,
-- or disabling or deleting a person who holds one.
-- name: LockOwnerBindings :exec
SELECT id FROM role_bindings WHERE role = 'owner' FOR UPDATE;

-- Active owners other than @user_id: the people who could still administer
-- and recover the installation without database access. One still invited
-- has no way in until someone sends them a new link.
-- name: CountOtherOwners :one
SELECT count(*) FROM role_bindings rb
JOIN users u ON u.id = rb.user_id
WHERE rb.role = 'owner' AND rb.user_id <> @user_id::uuid AND u.status = 'active';
