-- +goose Up
-- What Katra fetched from the icon library (DESIGN.md section 11): its index,
-- fetched again when it is a week old, and icons people looked at, kept for
-- three months. An icon chosen from it becomes its owner's own, in icons.
CREATE TABLE icon_library (
    name         text PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 100),
    content_type text NOT NULL,
    content      bytea NOT NULL,
    fetched_time timestamptz NOT NULL
);
