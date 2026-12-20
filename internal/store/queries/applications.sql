-- name: CreateApplication :one
INSERT INTO applications (
    id, name, display_name, description, labels, type, redirect_uris, post_logout_redirect_uris,
    grant_types, scopes, token_endpoint_auth_method, signing_algorithm, access_token_lifetime,
    id_token_lifetime, refresh_token_lifetime, consent, access_policy_id, launch_url,
    initiate_login_uri, category, show_in_launcher, disabled, require_pkce
) VALUES (
    @id, @name, @display_name, @description, @labels, @type, @redirect_uris, @post_logout_redirect_uris,
    @grant_types, @scopes, @token_endpoint_auth_method, @signing_algorithm, @access_token_lifetime,
    @id_token_lifetime, @refresh_token_lifetime, @consent, sqlc.narg(access_policy_id), sqlc.narg(launch_url),
    sqlc.narg(initiate_login_uri), @category, @show_in_launcher, @disabled, @require_pkce
) RETURNING *;

-- name: GetApplication :one
SELECT * FROM applications WHERE id = @id;

-- name: GetApplicationByName :one
SELECT * FROM applications WHERE name = @name;

-- name: ListApplications :many
SELECT * FROM applications
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT @lim;

-- name: UpdateApplication :one
UPDATE applications SET
    name = @name, display_name = @display_name, description = @description, labels = @labels,
    type = @type, redirect_uris = @redirect_uris, post_logout_redirect_uris = @post_logout_redirect_uris,
    grant_types = @grant_types, scopes = @scopes, token_endpoint_auth_method = @token_endpoint_auth_method,
    signing_algorithm = @signing_algorithm, access_token_lifetime = @access_token_lifetime,
    id_token_lifetime = @id_token_lifetime, refresh_token_lifetime = @refresh_token_lifetime,
    consent = @consent, access_policy_id = sqlc.narg(access_policy_id), launch_url = sqlc.narg(launch_url),
    initiate_login_uri = sqlc.narg(initiate_login_uri), category = @category,
    show_in_launcher = @show_in_launcher, disabled = @disabled, require_pkce = @require_pkce,
    version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- The icon an application shows at version, locking its row first, before
-- any image's; no row when it is not at version.
-- name: ApplicationIconAt :one
SELECT icon_sha256, icon_content_type FROM applications WHERE id = @id AND version = @version
FOR NO KEY UPDATE;

-- name: SetApplicationIcon :one
UPDATE applications SET
    icon_sha256 = sqlc.narg(icon_sha256), icon_content_type = sqlc.narg(icon_content_type),
    version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteApplication :one
DELETE FROM applications WHERE id = @id AND version = @version
RETURNING icon_sha256, icon_content_type;

-- name: ApplicationGroupIDs :many
SELECT group_id FROM application_groups WHERE application_id = @application_id ORDER BY group_id;

-- name: ClearApplicationGroups :exec
DELETE FROM application_groups WHERE application_id = @application_id;

-- name: AddApplicationGroup :exec
INSERT INTO application_groups (application_id, group_id) VALUES (@application_id, @group_id);
