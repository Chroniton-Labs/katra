-- +goose Up
-- Icons belong to the application or link they show (DESIGN.md sections 5
-- and 9) instead of being a resource of their own, uploaded and then chosen
-- by id. An owner names its image by content, its SHA-256 and type, as its
-- public URL does: /icons/<sha256>.<png|webp>. An image is stored once,
-- however many owners show it, and deleted once none does.

ALTER TABLE applications ADD COLUMN icon_sha256 bytea, ADD COLUMN icon_content_type text;
ALTER TABLE links ADD COLUMN icon_sha256 bytea, ADD COLUMN icon_content_type text;

-- Every owner keeps the icon it showed.
UPDATE applications a SET icon_sha256 = i.sha256, icon_content_type = i.content_type
FROM icons i WHERE i.id = a.icon_id;
UPDATE links l SET icon_sha256 = i.sha256, icon_content_type = i.content_type
FROM icons i WHERE i.id = l.icon_id;

ALTER TABLE applications DROP COLUMN icon_id;
ALTER TABLE links DROP COLUMN icon_id;

-- Icons nothing shows go, and so do all but the oldest of those with the
-- same content (the same bytes, as a PNG is stored re-encoded).
DELETE FROM icons i
WHERE NOT EXISTS (SELECT 1 FROM applications a WHERE a.icon_sha256 = i.sha256)
  AND NOT EXISTS (SELECT 1 FROM links l WHERE l.icon_sha256 = i.sha256);
DELETE FROM icons i USING icons j WHERE j.sha256 = i.sha256 AND j.id < i.id;

-- The bytes move into the row: nothing reads an icon's metadata alone any
-- more, and its name, labels and version went with it as a resource.
ALTER TABLE icons ADD COLUMN data bytea;
UPDATE icons i SET data = d.data FROM icon_data d WHERE d.icon_id = i.id;
DROP TABLE icon_data;
DROP INDEX icons_sha256;
ALTER TABLE icons DROP COLUMN id;
ALTER TABLE icons DROP COLUMN name;
ALTER TABLE icons DROP COLUMN labels;
ALTER TABLE icons DROP COLUMN version;
ALTER TABLE icons DROP COLUMN update_time;
ALTER TABLE icons ALTER COLUMN data SET NOT NULL;
-- The type follows from the bytes (a PNG is not a WebP); it is part of the
-- key so that an owner's reference gives the URL without a join.
ALTER TABLE icons ADD PRIMARY KEY (sha256, content_type);

ALTER TABLE applications
    ADD CONSTRAINT applications_icon_fkey FOREIGN KEY (icon_sha256, icon_content_type) REFERENCES icons (sha256, content_type),
    ADD CONSTRAINT applications_icon_check CHECK ((icon_sha256 IS NULL) = (icon_content_type IS NULL));
CREATE INDEX applications_icon ON applications (icon_sha256);
ALTER TABLE links
    ADD CONSTRAINT links_icon_fkey FOREIGN KEY (icon_sha256, icon_content_type) REFERENCES icons (sha256, content_type),
    ADD CONSTRAINT links_icon_check CHECK ((icon_sha256 IS NULL) = (icon_content_type IS NULL));
CREATE INDEX links_icon ON links (icon_sha256);
