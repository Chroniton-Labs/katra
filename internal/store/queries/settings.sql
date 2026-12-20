-- name: GetSettings :one
SELECT * FROM settings;

-- name: UpdateSettings :one
UPDATE settings SET
    default_access_token_lifetime = @default_access_token_lifetime,
    default_id_token_lifetime = @default_id_token_lifetime,
    default_refresh_token_lifetime = @default_refresh_token_lifetime,
    password_min_length = @password_min_length,
    version = version + 1, update_time = now()
WHERE version = @version
RETURNING *;
