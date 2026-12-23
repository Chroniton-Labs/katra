-- +goose Up
-- What each person pinned to the top of their Apps launcher, in order
-- (DESIGN.md section 11). The IDs are applications' and links', without a
-- foreign key: one that is gone, or that the person may no longer see, is
-- left out whenever the launcher is read.
CREATE TABLE launcher_preferences (
    user_id     uuid        PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    pinned      uuid[]      NOT NULL,
    update_time timestamptz NOT NULL DEFAULT now()
);
