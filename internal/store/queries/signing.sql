-- name: ListPublishedSigningKeys :many
SELECT * FROM signing_keys
WHERE state IN ('next', 'active') OR expiry > now()
ORDER BY algorithm, create_time;

-- name: CreateSigningKey :exec
INSERT INTO signing_keys (id, kid, algorithm, state, public_jwk, private_key, activate_time)
VALUES (@id, @kid, @algorithm, @state, @public_jwk, @private_key,
        CASE WHEN @state::text = 'active' THEN now() END);

-- name: RetireSigningKey :exec
UPDATE signing_keys SET state = 'retired', retire_time = now(), expiry = @expiry
WHERE id = @id AND state = 'active';

-- name: ActivateSigningKey :exec
UPDATE signing_keys SET state = 'active', activate_time = now()
WHERE id = @id AND state = 'next';

-- name: DeleteExpiredSigningKeys :execrows
DELETE FROM signing_keys WHERE state = 'retired' AND expiry <= now();

-- Serializes rotation across replicas for the rest of the transaction.
-- name: LockSigningKeys :exec
SELECT pg_advisory_xact_lock(461195322483);
