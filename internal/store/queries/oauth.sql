-- Records a client assertion's jti. No row means it was used before.
-- name: UseClientAssertion :execrows
INSERT INTO client_assertion_jtis (client_id, jti, expiry) VALUES (@client_id, @jti, @expiry)
ON CONFLICT DO NOTHING;

-- name: DeleteExpiredClientAssertions :execrows
DELETE FROM client_assertion_jtis WHERE expiry < now();
