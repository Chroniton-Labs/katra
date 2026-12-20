-- name: CreateInvitation :one
INSERT INTO invitations (id, token_hash, purpose, user_id, created_by, expiry, created_by_service_account, created_by_type)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: InvitationGroupIDs :many
SELECT group_id FROM invitation_groups WHERE invitation_id = @invitation_id ORDER BY group_id;

-- Revokes every invitation still open for a person, when they are disabled.
-- name: RevokeUserOpenInvitations :many
UPDATE invitations SET revoked_time = now()
WHERE user_id = @user_id AND used_time IS NULL AND revoked_time IS NULL
RETURNING id;

-- name: AddInvitationGroup :exec
INSERT INTO invitation_groups (invitation_id, group_id) VALUES (@invitation_id, @group_id)
ON CONFLICT DO NOTHING;

-- An invitation as the API shows it: whether it has expired (on the clock
-- that MarkInvitationUsed checks) and the groups it adds its person to.
-- name: GetInvitationDetail :one
SELECT sqlc.embed(invitations), (invitations.expiry <= now())::boolean AS expired,
    array(SELECT ig.group_id FROM invitation_groups ig WHERE ig.invitation_id = invitations.id ORDER BY ig.group_id)::uuid[] AS group_ids
FROM invitations WHERE invitations.id = @id;

-- name: ListInvitationDetails :many
SELECT sqlc.embed(invitations), (invitations.expiry <= now())::boolean AS expired,
    array(SELECT ig.group_id FROM invitation_groups ig WHERE ig.invitation_id = invitations.id ORDER BY ig.group_id)::uuid[] AS group_ids
FROM invitations
WHERE (sqlc.narg(user_id)::uuid IS NULL OR invitations.user_id = sqlc.narg(user_id)::uuid)
  AND (sqlc.narg(after)::uuid IS NULL OR invitations.id > sqlc.narg(after)::uuid)
ORDER BY invitations.id LIMIT @lim;

-- Revoking keeps the row, so the invitation's history stays readable.
-- name: RevokeInvitation :execrows
UPDATE invitations SET revoked_time = now()
WHERE id = @id AND used_time IS NULL AND revoked_time IS NULL;

-- Adds the person to the groups their invitation names, as it is used.
-- Returns the groups they were not already in.
-- name: JoinInvitationGroups :many
INSERT INTO group_members (group_id, user_id)
SELECT ig.group_id, @user_id::uuid FROM invitation_groups ig WHERE ig.invitation_id = @invitation_id
ON CONFLICT DO NOTHING
RETURNING group_id;

-- name: GetUsableInvitation :one
SELECT * FROM invitations
WHERE token_hash = $1 AND used_time IS NULL AND revoked_time IS NULL AND expiry > now();

-- name: GetInvitation :one
SELECT * FROM invitations WHERE id = $1;

-- Used exactly once: a second caller racing the first changes no row.
-- name: MarkInvitationUsed :execrows
UPDATE invitations SET used_time = now()
WHERE id = $1 AND used_time IS NULL AND revoked_time IS NULL AND expiry > now();

-- Issuing a new invitation replaces any still open for the same person and
-- purpose, so only the latest link works.
-- name: RevokeOpenInvitations :execrows
UPDATE invitations SET revoked_time = now()
WHERE user_id = $1 AND purpose = $2 AND used_time IS NULL AND revoked_time IS NULL;

-- Invitations that were used, revoked or expired more than 30 days ago. The
-- audit log keeps the history; the row only matters while the link works.
-- name: DeleteEndedInvitations :execrows
DELETE FROM invitations
WHERE used_time < now() - interval '30 days'
   OR revoked_time < now() - interval '30 days'
   OR expiry < now() - interval '30 days';
