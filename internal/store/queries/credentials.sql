-- name: CreateCredential :one
INSERT INTO credentials (id, user_id, type, nickname)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: CreatePasskey :exec
INSERT INTO passkeys (credential_id, webauthn_id, public_key, algorithm, aaguid, sign_count, transports,
                      user_verified, backup_eligible, backup_state, attestation_fmt)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ListUserPasskeys :many
SELECT sqlc.embed(credentials), sqlc.embed(passkeys)
FROM credentials JOIN passkeys ON passkeys.credential_id = credentials.id
WHERE credentials.user_id = $1
ORDER BY credentials.create_time;

-- name: RecordPasskeyUse :exec
WITH c AS (UPDATE credentials SET last_used = now() WHERE credentials.id = @credential_id)
UPDATE passkeys SET sign_count = @sign_count, backup_state = @backup_state
WHERE passkeys.credential_id = @credential_id;

-- name: ListUserCredentials :many
SELECT * FROM credentials WHERE user_id = $1 ORDER BY create_time;

-- name: DeleteCredential :execrows
DELETE FROM credentials WHERE id = $1 AND user_id = $2;
