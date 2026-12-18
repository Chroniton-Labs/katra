-- name: CreateInvitation :one
INSERT INTO invitations (id, token_hash, purpose, user_id, created_by, expiry)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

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
