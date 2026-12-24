-- name: GetSettings :one
SELECT * FROM settings;

-- name: UpdateSettings :one
UPDATE settings SET
    default_access_token_lifetime = @default_access_token_lifetime,
    default_id_token_lifetime = @default_id_token_lifetime,
    default_refresh_token_lifetime = @default_refresh_token_lifetime,
    password_min_length = @password_min_length,
    installation_name = @installation_name,
    accent_color = @accent_color,
    accent_color_dark = @accent_color_dark,
    version = version + 1, update_time = now()
WHERE version = @version
RETURNING *;

-- The settings at version, locked before any image's row; none when they are
-- not at it.
-- name: LockSettingsAt :one
SELECT * FROM settings WHERE version = @version FOR NO KEY UPDATE;

-- name: SetSettingsImages :one
UPDATE settings SET
    logo_sha256 = sqlc.narg(logo_sha256), logo_content_type = sqlc.narg(logo_content_type),
    logo_dark_sha256 = sqlc.narg(logo_dark_sha256), logo_dark_content_type = sqlc.narg(logo_dark_content_type),
    background_sha256 = sqlc.narg(background_sha256), background_content_type = sqlc.narg(background_content_type),
    version = version + 1, update_time = now()
WHERE version = @version
RETURNING *;
