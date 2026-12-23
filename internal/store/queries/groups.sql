-- name: CreateGroup :one
INSERT INTO groups (id, name, description, labels) VALUES (@id, @name, @description, @labels)
RETURNING *;

-- name: GetGroup :one
SELECT * FROM groups WHERE id = @id;

-- name: GetGroupByName :one
SELECT * FROM groups WHERE name = @name;

-- name: ListGroups :many
SELECT * FROM groups
WHERE (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
  AND (sqlc.narg(q)::text IS NULL OR strpos(lower(name), lower(sqlc.narg(q)::text)) > 0 OR strpos(lower(description), lower(sqlc.narg(q)::text)) > 0)
ORDER BY id LIMIT @lim;

-- Optimistic concurrency: no row when the version moved on.
-- name: UpdateGroup :one
UPDATE groups SET name = @name, description = @description, labels = @labels,
    version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteGroup :execrows
DELETE FROM groups WHERE id = @id AND version = @version;

-- name: AddGroupMember :execrows
INSERT INTO group_members (group_id, user_id, service_account_id, member_group_id)
VALUES (@group_id, sqlc.narg(user_id), sqlc.narg(service_account_id), sqlc.narg(member_group_id))
ON CONFLICT DO NOTHING;

-- name: HasGroupMember :one
SELECT EXISTS (
    SELECT 1 FROM group_members
    WHERE group_id = @group_id
      AND user_id IS NOT DISTINCT FROM sqlc.narg(user_id)
      AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id)
      AND member_group_id IS NOT DISTINCT FROM sqlc.narg(member_group_id)
);

-- name: RemoveGroupMember :execrows
DELETE FROM group_members
WHERE group_id = @group_id
  AND user_id IS NOT DISTINCT FROM sqlc.narg(user_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id)
  AND member_group_id IS NOT DISTINCT FROM sqlc.narg(member_group_id);

-- name: ListGroupMembers :many
SELECT * FROM group_members WHERE group_id = @group_id ORDER BY create_time, user_id, service_account_id, member_group_id;

-- Every group that (transitively) contains @ancestor, @ancestor included: used
-- to refuse adding a group to one of its own descendants.
-- name: GroupDescendants :many
WITH RECURSIVE d(id) AS (
    SELECT @ancestor::uuid
    UNION
    SELECT gm.member_group_id FROM group_members gm JOIN d ON gm.group_id = d.id
    WHERE gm.member_group_id IS NOT NULL
)
SELECT id FROM d;

-- The groups a user belongs to, directly or through nesting.
-- name: UserGroupIDs :many
WITH RECURSIVE g(id) AS (
    SELECT m.group_id FROM group_members m WHERE m.user_id = @user_id
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT id FROM g;

-- name: ServiceAccountGroupIDs :many
WITH RECURSIVE g(id) AS (
    SELECT m.group_id FROM group_members m WHERE m.service_account_id = @service_account_id
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT id FROM g;

-- Serializes membership changes, so two concurrent additions cannot make a
-- cycle that neither would alone.
-- name: LockGroupMembership :exec
SELECT pg_advisory_xact_lock(461195322484);

-- The groups a person is directly in.
-- name: UserDirectGroupIDs :many
SELECT group_id FROM group_members WHERE user_id = @user_id ORDER BY group_id;
