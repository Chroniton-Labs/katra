-- name: CreateApplication :one
INSERT INTO applications (
    id, name, display_name, description, labels, type, redirect_uris, post_logout_redirect_uris,
    grant_types, scopes, token_endpoint_auth_method, signing_algorithm, access_token_lifetime,
    id_token_lifetime, refresh_token_lifetime, consent, access_policy_id, launch_url,
    initiate_login_uri, category, show_in_launcher, disabled, require_pkce, icon_id
) VALUES (
    @id, @name, @display_name, @description, @labels, @type, @redirect_uris, @post_logout_redirect_uris,
    @grant_types, @scopes, @token_endpoint_auth_method, @signing_algorithm, @access_token_lifetime,
    @id_token_lifetime, @refresh_token_lifetime, @consent, sqlc.narg(access_policy_id), sqlc.narg(launch_url),
    sqlc.narg(initiate_login_uri), @category, @show_in_launcher, @disabled, @require_pkce, sqlc.narg(icon_id)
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
    icon_id = sqlc.narg(icon_id), version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteApplication :execrows
DELETE FROM applications WHERE id = @id AND version = @version;

-- name: ApplicationGroupIDs :many
SELECT group_id FROM application_groups WHERE application_id = @application_id ORDER BY group_id;

-- name: ClearApplicationGroups :exec
DELETE FROM application_groups WHERE application_id = @application_id;

-- name: AddApplicationGroup :exec
INSERT INTO application_groups (application_id, group_id) VALUES (@application_id, @group_id);
