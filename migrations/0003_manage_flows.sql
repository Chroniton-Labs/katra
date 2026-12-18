-- +goose Up
-- A signed-in person adding a credential from their account page: the
-- WebAuthn challenge needs a flow, like enrollment, but there is no invitation.
ALTER TABLE login_flows DROP CONSTRAINT login_flows_kind_check;
ALTER TABLE login_flows ADD CONSTRAINT login_flows_kind_check
    CHECK (kind IN ('signin', 'enroll', 'recover', 'stepup', 'manage'));
