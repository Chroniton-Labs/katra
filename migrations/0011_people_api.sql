-- +goose Up
-- People through the management API (DESIGN.md sections 5 and 9, M3 step 1):
-- invitations name the groups their person joins, and record a service
-- account that issued them as well as a person.

-- The groups a person joins when they use the invitation. A group deleted
-- meanwhile simply drops out.
CREATE TABLE invitation_groups (
    invitation_id  uuid NOT NULL REFERENCES invitations ON DELETE CASCADE,
    group_id       uuid NOT NULL REFERENCES groups ON DELETE CASCADE,
    PRIMARY KEY (invitation_id, group_id)
);
CREATE INDEX invitation_groups_group ON invitation_groups (group_id);

-- Who issued an invitation: a person (created_by), a service account, or
-- neither when the system did (`katra bootstrap`).
ALTER TABLE invitations
    ADD COLUMN created_by_service_account uuid REFERENCES service_accounts ON DELETE SET NULL,
    ADD CONSTRAINT invitations_one_creator CHECK (num_nonnulls(created_by, created_by_service_account) <= 1);
