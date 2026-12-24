-- +goose Up
-- Whether a person put away the console's Getting started checklist
-- (DESIGN.md section 11). Their launcher's row holds it, with their other
-- preference.
ALTER TABLE launcher_preferences ADD COLUMN started boolean NOT NULL DEFAULT false;
