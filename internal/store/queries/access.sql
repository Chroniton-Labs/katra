-- What people and groups may open, for the pages that explain it.

-- A group and every group it is inside, whose access its members also have.
-- name: GroupAndContaining :many
WITH RECURSIVE g(id) AS (
    SELECT @group_id::uuid
    UNION
    SELECT gm.group_id FROM group_members gm JOIN g ON gm.member_group_id = g.id
)
SELECT id::uuid FROM g;

-- The roles bound to a person, or to any of groups; no group for their own.
-- name: RolesHeld :many
SELECT role, group_id FROM role_bindings
WHERE user_id = sqlc.narg(user_id)::uuid OR group_id = ANY(@groups::uuid[])
ORDER BY role, group_id;

-- name: AllApplications :many
SELECT * FROM applications ORDER BY lower(coalesce(nullif(display_name, ''), name)), id;

-- name: RenamePasskey :execrows
UPDATE credentials SET nickname = @nickname WHERE id = @id AND user_id = @user_id AND type = 'passkey';

-- Which of groups each link is shown to.
-- name: LinkGroupsAmong :many
SELECT link_id, group_id FROM link_groups WHERE group_id = ANY(@groups::uuid[]) ORDER BY link_id, group_id;
