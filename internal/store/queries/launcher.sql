-- name: CreateIcon :one
INSERT INTO icons (id, content_type, sha256, width, height, size)
VALUES (@id, @content_type, @sha256, @width, @height, @size)
RETURNING *;

-- name: CreateIconData :exec
INSERT INTO icon_data (icon_id, data) VALUES (@icon_id, @data);

-- name: GetIcon :one
SELECT * FROM icons WHERE id = @id;

-- name: GetIconByName :one
SELECT * FROM icons WHERE name = @name;

-- name: ListIcons :many
SELECT * FROM icons
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT @lim;

-- name: IconsByID :many
SELECT * FROM icons WHERE id = ANY(@ids::uuid[]);

-- name: UpdateIcon :one
UPDATE icons SET name = sqlc.narg(name), labels = @labels, version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteIcon :execrows
DELETE FROM icons WHERE id = @id AND version = @version;

-- The bytes served at an icon's public URL. Icons with the same content are
-- the same bytes, so any of them will do.
-- name: IconContent :one
SELECT d.data FROM icons i JOIN icon_data d ON d.icon_id = i.id
WHERE i.sha256 = @sha256 AND i.content_type = @content_type
LIMIT 1;

-- name: CreateLink :one
INSERT INTO links (id, name, display_name, description, labels, url, icon_id, category, show_in_launcher, everyone)
VALUES (@id, @name, @display_name, @description, @labels, @url, sqlc.narg(icon_id), @category, @show_in_launcher, @everyone)
RETURNING *;

-- name: GetLink :one
SELECT * FROM links WHERE id = @id;

-- name: GetLinkByName :one
SELECT * FROM links WHERE name = @name;

-- name: ListLinks :many
SELECT * FROM links
WHERE sqlc.narg(after)::uuid IS NULL OR id > sqlc.narg(after)::uuid
ORDER BY id LIMIT @lim;

-- name: UpdateLink :one
UPDATE links SET
    name = @name, display_name = @display_name, description = @description, labels = @labels,
    url = @url, icon_id = sqlc.narg(icon_id), category = @category, show_in_launcher = @show_in_launcher,
    everyone = @everyone, version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteLink :execrows
DELETE FROM links WHERE id = @id AND version = @version;

-- name: LinkGroupIDs :many
SELECT group_id FROM link_groups WHERE link_id = @link_id ORDER BY group_id;

-- name: ClearLinkGroups :exec
DELETE FROM link_groups WHERE link_id = @link_id;

-- name: AddLinkGroup :exec
INSERT INTO link_groups (link_id, group_id) VALUES (@link_id, @group_id);

-- The applications that may have a launcher tile: enabled, shown, with a
-- launch_url. Whether the person may see each is the caller's to decide.
-- name: LauncherApplications :many
SELECT * FROM applications
WHERE NOT disabled AND show_in_launcher AND launch_url IS NOT NULL AND id <> @console_id
ORDER BY id;

-- The links shown to someone in groups (nesting already resolved).
-- name: LauncherLinks :many
SELECT l.* FROM links l
WHERE l.show_in_launcher
  AND (l.everyone OR EXISTS (
      SELECT 1 FROM link_groups lg WHERE lg.link_id = l.id AND lg.group_id = ANY(@groups::uuid[])))
ORDER BY l.id;
