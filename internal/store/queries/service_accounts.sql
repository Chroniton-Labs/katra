-- name: CreateServiceAccount :one
INSERT INTO service_accounts (id, name, description, labels) VALUES (@id, @name, @description, @labels)
RETURNING *;

-- name: GetServiceAccount :one
SELECT * FROM service_accounts WHERE id = @id;

-- name: GetServiceAccountByName :one
SELECT * FROM service_accounts WHERE name = @name;

-- name: ListServiceAccounts :many
SELECT * FROM service_accounts
WHERE (sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid)
  AND (sqlc.narg(q)::text IS NULL OR strpos(lower(name), lower(sqlc.narg(q)::text)) > 0 OR strpos(lower(description), lower(sqlc.narg(q)::text)) > 0)
ORDER BY id LIMIT @lim;

-- name: UpdateServiceAccount :one
UPDATE service_accounts SET name = @name, description = @description, labels = @labels,
    disabled = @disabled, version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteServiceAccount :execrows
DELETE FROM service_accounts WHERE id = @id AND version = @version;
