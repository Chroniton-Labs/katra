-- Stores an icon's image, once however many owners show it. When it is
-- already stored, the no-op update locks its row instead (FOR NO KEY UPDATE),
-- so it cannot be deleted as unused before this transaction's owner refers
-- to it; one deleted meanwhile is stored again.
-- name: PutIcon :exec
INSERT INTO icons (sha256, content_type, width, height, size, data)
VALUES (@sha256, @content_type, @width, @height, @size, @data)
ON CONFLICT (sha256, content_type) DO UPDATE SET width = EXCLUDED.width;

-- Locks an image before DeleteIconIfUnused decides whether anything still
-- shows it: an owner taking it up at the same time has either committed by
-- then, or waits and stores it again.
-- name: LockIcon :exec
SELECT 1 FROM icons WHERE sha256 = @sha256 AND content_type = @content_type FOR UPDATE;

-- name: DeleteIconIfUnused :exec
DELETE FROM icons i
WHERE i.sha256 = @sha256 AND i.content_type = @content_type
  AND NOT EXISTS (SELECT 1 FROM applications a WHERE a.icon_sha256 = i.sha256)
  AND NOT EXISTS (SELECT 1 FROM links l WHERE l.icon_sha256 = i.sha256)
  AND NOT EXISTS (SELECT 1 FROM settings s WHERE i.sha256 IN (s.logo_sha256, s.logo_dark_sha256, s.background_sha256));

-- The bytes served at an icon's public URL.
-- name: IconContent :one
SELECT data FROM icons WHERE sha256 = @sha256 AND content_type = @content_type;

-- name: CreateLink :one
INSERT INTO links (id, name, display_name, description, labels, url, category, show_in_launcher, everyone)
VALUES (@id, @name, @display_name, @description, @labels, @url, @category, @show_in_launcher, @everyone)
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
    url = @url, category = @category, show_in_launcher = @show_in_launcher,
    everyone = @everyone, version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- The icon a link shows at version, locking its row first, before any
-- image's; no row when it is not at version.
-- name: LinkIconAt :one
SELECT icon_sha256, icon_content_type FROM links WHERE id = @id AND version = @version
FOR NO KEY UPDATE;

-- name: SetLinkIcon :one
UPDATE links SET
    icon_sha256 = sqlc.narg(icon_sha256), icon_content_type = sqlc.narg(icon_content_type),
    version = version + 1, update_time = now()
WHERE id = @id AND version = @version
RETURNING *;

-- name: DeleteLink :one
DELETE FROM links WHERE id = @id AND version = @version
RETURNING icon_sha256, icon_content_type;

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

-- When a person last signed in to each application, or it last refreshed for
-- them, from the grants still kept; the console's own left out.
-- name: LauncherLastUse :many
SELECT g.application_id,
       max(greatest(g.create_time,
           (SELECT max(ga.create_time) FROM grant_authorizations ga WHERE ga.grant_id = g.id),
           (SELECT max(rt.create_time) FROM refresh_tokens rt WHERE rt.grant_id = g.id)))::timestamptz AS last_use_time
FROM grants g
WHERE g.user_id = @user_id AND g.application_id <> @console_id
GROUP BY g.application_id;

-- name: LauncherPins :one
SELECT pinned FROM launcher_preferences WHERE user_id = @user_id;

-- What a person pinned, locked until the change that read it commits.
-- name: LockLauncherPins :one
INSERT INTO launcher_preferences (user_id, pinned) VALUES (@user_id, '{}')
ON CONFLICT (user_id) DO UPDATE SET update_time = now()
RETURNING pinned;

-- Those of ids that are still an application or a link.
-- name: ExistingLauncherIDs :many
SELECT id FROM applications WHERE id = ANY(@ids::uuid[])
UNION ALL
SELECT id FROM links WHERE id = ANY(@ids::uuid[]);

-- name: SetLauncherPins :exec
UPDATE launcher_preferences SET pinned = @pinned, update_time = now() WHERE user_id = @user_id;

-- The links shown to someone in groups (nesting already resolved).
-- name: LauncherLinks :many
SELECT l.* FROM links l
WHERE l.show_in_launcher
  AND (l.everyone OR EXISTS (
      SELECT 1 FROM link_groups lg WHERE lg.link_id = l.id AND lg.group_id = ANY(@groups::uuid[])))
ORDER BY l.id;

-- Whether a person put the checklist away, and what of it is done.
-- name: GettingStarted :one
SELECT coalesce((SELECT lp.started FROM launcher_preferences lp WHERE lp.user_id = @user_id), false)::boolean AS dismissed,
       EXISTS (SELECT 1 FROM applications a WHERE a.id <> @console_id) AS application,
       EXISTS (SELECT 1 FROM groups) AS "group",
       EXISTS (SELECT 1 FROM settings s WHERE s.installation_name <> 'Katra' OR s.logo_sha256 IS NOT NULL
              OR s.accent_color <> '#3b4fd8' OR s.accent_color_dark <> '#7d8cff') AS branding,
       EXISTS (SELECT 1 FROM users u WHERE u.id <> @user_id AND (u.status = 'active' OR (u.status = 'invited' AND EXISTS (
           SELECT 1 FROM invitations i WHERE i.user_id = u.id AND i.used_time IS NULL AND i.revoked_time IS NULL AND i.expiry > now())))) AS person,
       -- A password signs in only with an authenticator app.
       ((SELECT count(*) FROM credentials c WHERE c.user_id = @user_id AND c.type = 'passkey')
        + (SELECT count(DISTINCT c.type) / 2 FROM credentials c WHERE c.user_id = @user_id AND c.type IN ('password', 'totp')) > 1)::boolean AS backup;

-- name: SetStarted :exec
INSERT INTO launcher_preferences (user_id, pinned, started) VALUES (@user_id, '{}', @started)
ON CONFLICT (user_id) DO UPDATE SET started = @started, update_time = now();
