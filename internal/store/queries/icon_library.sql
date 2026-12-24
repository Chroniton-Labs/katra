-- name: LibraryFile :one
SELECT content_type, content, fetched_time FROM icon_library WHERE name = @name;

-- name: PutLibraryFile :exec
INSERT INTO icon_library (name, content_type, content, fetched_time)
VALUES (@name, @content_type, @content, @fetched_time)
ON CONFLICT (name) DO UPDATE SET content_type = EXCLUDED.content_type, content = EXCLUDED.content, fetched_time = EXCLUDED.fetched_time;

-- Three months on an icon is fetched again when someone looks at it, so a
-- mended one replaces a broken one. Those chosen are in icons.
-- name: DeleteOldLibraryFiles :execrows
DELETE FROM icon_library WHERE fetched_time < now() - interval '90 days';
