-- +goose Up
-- The Apps launcher's content (DESIGN.md sections 5 and 11): icons uploaded
-- to Katra and served from its origin, links to things that do not sign in
-- through Katra, and an icon for applications.

-- An uploaded image: PNG or WebP only, its header checked on upload. Served
-- publicly at /icons/<sha256>.<png|webp>; the bytes are kept apart so that
-- reading an icon's metadata never loads them.
CREATE TABLE icons (
    id            uuid          PRIMARY KEY,
    -- Optional, as icons are referenced by id; when set, the same rule as
    -- the resource_name domain.
    name          text          CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    labels        jsonb         NOT NULL DEFAULT '{}',
    content_type  text          NOT NULL CHECK (content_type IN ('image/png', 'image/webp')),
    sha256        bytea         NOT NULL CHECK (length(sha256) = 32),
    width         integer       NOT NULL CHECK (width BETWEEN 16 AND 1024),
    height        integer       NOT NULL CHECK (height BETWEEN 16 AND 1024),
    size          integer       NOT NULL CHECK (size > 0),
    version       bigint        NOT NULL DEFAULT 1,
    create_time   timestamptz   NOT NULL DEFAULT now(),
    update_time   timestamptz   NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX icons_name_key ON icons (name) WHERE name IS NOT NULL;
CREATE INDEX icons_sha256 ON icons (sha256);

CREATE TABLE icon_data (
    icon_id  uuid  PRIMARY KEY REFERENCES icons ON DELETE CASCADE,
    data     bytea NOT NULL
);

-- A launcher entry for something that does not sign in through Katra. It
-- grants nothing. Its audience is everyone, or the groups in link_groups.
CREATE TABLE links (
    id                uuid          PRIMARY KEY,
    name              resource_name NOT NULL UNIQUE,
    display_name      text          NOT NULL,
    description       text          NOT NULL DEFAULT '',
    labels            jsonb         NOT NULL DEFAULT '{}',
    url               text          NOT NULL,
    icon_id           uuid          REFERENCES icons ON DELETE RESTRICT,
    category          text          NOT NULL DEFAULT '',
    show_in_launcher  boolean       NOT NULL DEFAULT true,
    everyone          boolean       NOT NULL DEFAULT false,
    version           bigint        NOT NULL DEFAULT 1,
    create_time       timestamptz   NOT NULL DEFAULT now(),
    update_time       timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX links_icon ON links (icon_id);

-- A group a link names cannot be deleted, as one a policy names cannot.
CREATE TABLE link_groups (
    link_id   uuid NOT NULL REFERENCES links ON DELETE CASCADE,
    group_id  uuid NOT NULL REFERENCES groups ON DELETE RESTRICT,
    PRIMARY KEY (link_id, group_id)
);
CREATE INDEX link_groups_group ON link_groups (group_id);

ALTER TABLE applications ADD COLUMN icon_id uuid REFERENCES icons ON DELETE RESTRICT;
CREATE INDEX applications_icon ON applications (icon_id);

-- show_in_launcher defaults to true (section 5); it shows a tile only once
-- the application has a launch_url. Until now the API defaulted it to false,
-- which nobody chose, and nothing read it.
ALTER TABLE applications ALTER COLUMN show_in_launcher SET DEFAULT true;
UPDATE applications SET show_in_launcher = true;
