-- name: CreateDeviceAuthorization :exec
INSERT INTO device_authorizations (id, device_code_hash, user_code_hash, application_id, scopes, create_time, expiry,
                                   interval_seconds)
VALUES (@id, @device_code_hash, @user_code_hash, @application_id, @scopes, @create_time, @expiry, @interval_seconds);

-- Locks the row while a poll decides its answer. The caller checks the
-- expiry on its own clock.
-- name: LockDeviceAuthorization :one
SELECT * FROM device_authorizations WHERE device_code_hash = @device_code_hash FOR UPDATE;

-- name: PollDeviceAuthorization :exec
UPDATE device_authorizations SET last_poll_time = @last_poll_time::timestamptz, interval_seconds = @interval_seconds
WHERE id = @id;

-- The caller checks the expiry on its own clock.
-- name: GetDeviceAuthorizationByUserCode :one
SELECT * FROM device_authorizations WHERE user_code_hash = @user_code_hash;

-- name: SetDeviceStepUp :exec
UPDATE device_authorizations SET step_up_time = @step_up_time::timestamptz WHERE id = @id;

-- No row means someone answered first.
-- name: ApproveDeviceAuthorization :execrows
UPDATE device_authorizations
SET status = 'approved', user_id = @user_id, decision_time = @decision_time::timestamptz,
    auth_time = @auth_time::timestamptz, acr = @acr::text, amr = @amr::text[], aaguid = sqlc.narg(aaguid)
WHERE id = @id AND status = 'pending';

-- No row means someone answered first.
-- name: DenyDeviceAuthorization :execrows
UPDATE device_authorizations SET status = 'denied', user_id = @user_id, decision_time = @decision_time::timestamptz
WHERE id = @id AND status = 'pending';

-- Spends an approved device code on the grant made for it. No row means it
-- was spent already.
-- name: UseDeviceAuthorization :execrows
UPDATE device_authorizations SET used_time = @used_time::timestamptz, grant_id = @grant_id
WHERE id = @id AND status = 'approved' AND used_time IS NULL;

-- Kept an hour past expiry, so a late poll still hears expired_token.
-- name: DeleteExpiredDeviceAuthorizations :execrows
DELETE FROM device_authorizations WHERE expiry < now() - interval '1 hour';
