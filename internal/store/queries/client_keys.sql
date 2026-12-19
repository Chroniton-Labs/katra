-- name: CreateClientKey :one
INSERT INTO client_keys (id, application_id, service_account_id, kind, secret_hash, public_jwk, algorithm, description, expiry)
VALUES (@id, sqlc.narg(application_id), sqlc.narg(service_account_id), @kind, sqlc.narg(secret_hash),
        sqlc.narg(public_jwk), sqlc.narg(algorithm), @description, sqlc.narg(expiry))
RETURNING *;

-- name: GetClientKey :one
SELECT * FROM client_keys WHERE id = @id;

-- name: ListClientKeys :many
SELECT * FROM client_keys
WHERE application_id IS NOT DISTINCT FROM sqlc.narg(application_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id)
ORDER BY create_time, id;

-- name: CountClientKeys :one
SELECT count(*) FROM client_keys
WHERE application_id IS NOT DISTINCT FROM sqlc.narg(application_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id);

-- name: DeleteClientKey :execrows
DELETE FROM client_keys WHERE id = @id;

-- name: GetClientKeyBySecretHash :one
SELECT * FROM client_keys WHERE secret_hash = @secret_hash AND (expiry IS NULL OR expiry > now());

-- name: TouchClientKey :exec
UPDATE client_keys SET last_used = now() WHERE id = @id;

-- name: ListActivePublicKeys :many
SELECT * FROM client_keys
WHERE kind = 'public_key'
  AND application_id IS NOT DISTINCT FROM sqlc.narg(application_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id)
  AND (expiry IS NULL OR expiry > now());

-- name: DeleteOtherSecrets :execrows
DELETE FROM client_keys
WHERE kind = 'secret' AND id <> @keep
  AND application_id IS NOT DISTINCT FROM sqlc.narg(application_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id);

-- name: ExpireOtherSecrets :execrows
UPDATE client_keys SET expiry = LEAST(COALESCE(expiry, @expiry::timestamptz), @expiry::timestamptz)
WHERE kind = 'secret' AND id <> @keep
  AND application_id IS NOT DISTINCT FROM sqlc.narg(application_id)
  AND service_account_id IS NOT DISTINCT FROM sqlc.narg(service_account_id);
