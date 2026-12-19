-- name: CreateAuthorizationRequest :exec
INSERT INTO authorization_requests (
    id, handle_hash, application_id, redirect_uri, scopes, state, nonce, code_challenge, prompt,
    max_age_seconds, acr_level, browser_hash, create_time, expiry
) VALUES (
    @id, @handle_hash, @application_id, @redirect_uri, @scopes, sqlc.narg(state), sqlc.narg(nonce),
    sqlc.narg(code_challenge), @prompt, sqlc.narg(max_age_seconds), sqlc.narg(acr_level), @browser_hash, @create_time, @expiry
);

-- The caller checks the expiry on its own clock.
-- name: GetAuthorizationRequest :one
SELECT * FROM authorization_requests WHERE handle_hash = @handle_hash;

-- name: SetAuthorizationStepUp :exec
UPDATE authorization_requests SET step_up_time = @step_up_time WHERE id = @id;

-- name: SetAuthorizationConsent :execrows
UPDATE authorization_requests SET consent = @consent, consent_user_id = @consent_user_id WHERE id = @id;

-- Ends a request. No row means another tab already finished it.
-- name: DeleteAuthorizationRequest :execrows
DELETE FROM authorization_requests WHERE id = @id;

-- name: DeleteExpiredAuthorizationRequests :execrows
DELETE FROM authorization_requests WHERE expiry < now();

-- name: GetConsentScopes :one
SELECT scopes FROM consents WHERE user_id = @user_id AND application_id = @application_id;

-- Remembers consent to scopes, adding to what the person already agreed to.
-- name: SaveConsent :exec
INSERT INTO consents (user_id, application_id, scopes, time) VALUES (@user_id, @application_id, @scopes, @time)
ON CONFLICT (user_id, application_id) DO UPDATE SET
    scopes = ARRAY(SELECT DISTINCT s FROM unnest(consents.scopes || EXCLUDED.scopes) AS s ORDER BY s),
    time = EXCLUDED.time;

-- name: CreateAuthorizationCode :exec
INSERT INTO authorization_codes (
    id, code_hash, application_id, redirect_uri, code_challenge, scopes, nonce, session_id, user_id,
    auth_time, acr, amr, aaguid, create_time, expiry
) VALUES (
    @id, @code_hash, @application_id, @redirect_uri, sqlc.narg(code_challenge), @scopes, sqlc.narg(nonce),
    @session_id, @user_id, @auth_time, @acr, @amr, sqlc.narg(aaguid), @create_time, @expiry
);

-- The caller checks the expiry on its own clock.
-- name: GetAuthorizationCode :one
SELECT * FROM authorization_codes WHERE code_hash = @code_hash;

-- Redeems a code. No row means it was redeemed already.
-- name: UseAuthorizationCode :execrows
UPDATE authorization_codes SET used_time = @used_time::timestamptz WHERE id = @id AND used_time IS NULL;

-- Codes are kept an hour past their expiry, so a late second redemption is
-- still recognised as reuse.
-- name: DeleteExpiredAuthorizationCodes :execrows
DELETE FROM authorization_codes WHERE expiry < now() - interval '1 hour';
