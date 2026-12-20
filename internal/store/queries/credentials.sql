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

-- name: CreatePassword :exec
INSERT INTO passwords (credential_id, hash) VALUES ($1, $2);

-- name: GetUserPassword :one
SELECT credentials.id, passwords.hash
FROM credentials JOIN passwords ON passwords.credential_id = credentials.id
WHERE credentials.user_id = $1;

-- name: UpdatePasswordHash :exec
UPDATE passwords SET hash = $2 WHERE credential_id = $1;

-- name: CreateTOTP :exec
INSERT INTO totp_secrets (credential_id, secret, last_step, confirmed) VALUES ($1, $2, $3, true);

-- Locked, so two concurrent sign-ins cannot both use one code.
-- name: LockUserTOTP :one
SELECT credentials.id, totp_secrets.secret, totp_secrets.last_step
FROM credentials JOIN totp_secrets ON totp_secrets.credential_id = credentials.id
WHERE credentials.user_id = $1 AND totp_secrets.confirmed
FOR UPDATE OF totp_secrets;

-- name: SetTOTPLastStep :exec
UPDATE totp_secrets SET last_step = $2 WHERE credential_id = $1;

-- name: CreateRecoveryCode :exec
INSERT INTO recovery_codes (credential_id, mac, mac_key_id) VALUES ($1, $2, $3);

-- name: ListUnusedRecoveryCodes :many
SELECT recovery_codes.* FROM recovery_codes
JOIN credentials ON credentials.id = recovery_codes.credential_id
WHERE credentials.user_id = $1 AND recovery_codes.used_time IS NULL
ORDER BY recovery_codes.mac;

-- name: UseRecoveryCode :execrows
UPDATE recovery_codes SET used_time = now()
WHERE credential_id = $1 AND mac = $2 AND used_time IS NULL;

-- name: DeleteUserCredentialsOfType :exec
DELETE FROM credentials WHERE user_id = $1 AND type = $2;

-- name: TouchCredential :exec
UPDATE credentials SET last_used = now() WHERE id = $1;

-- name: HasCredentialOfType :one
SELECT EXISTS (SELECT 1 FROM credentials WHERE user_id = $1 AND type = $2);

-- name: CountUnusedRecoveryCodes :one
SELECT count(*) FROM recovery_codes
JOIN credentials ON credentials.id = recovery_codes.credential_id
WHERE credentials.user_id = $1 AND recovery_codes.used_time IS NULL;

-- Locks the person's credentials, so two removals cannot race past the
-- "keep one way to sign in" check.
-- name: LockUserCredentials :many
SELECT * FROM credentials WHERE user_id = $1 ORDER BY create_time FOR UPDATE;

-- Every credential a person has, with the algorithm of the passkeys.
-- name: ListUserCredentialDetails :many
SELECT sqlc.embed(credentials), passkeys.algorithm
FROM credentials LEFT JOIN passkeys ON passkeys.credential_id = credentials.id
WHERE credentials.user_id = @user_id
ORDER BY credentials.create_time, credentials.id;

-- name: RevokeCredential :one
DELETE FROM credentials WHERE id = @id AND user_id = @user_id
RETURNING type;
