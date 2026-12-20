-- +goose Up
-- An invitation is re-authorized when it is used (DESIGN.md section 9,
-- Settled in M3 (people)): its issuer must still be allowed to issue it. That
-- needs the issuer's kind on record, because a deleted issuer's column becomes
-- NULL and must never read as Katra itself (`katra bootstrap` and
-- `--recover-owner`, which are always allowed).
ALTER TABLE invitations ADD COLUMN created_by_type text;
-- Existing rows: the issuer column if it is still set, else the actor of the
-- invitation's audited creation. Anything else is an issuer since deleted.
UPDATE invitations i SET created_by_type = CASE
    WHEN i.created_by IS NOT NULL THEN 'user'
    WHEN i.created_by_service_account IS NOT NULL THEN 'service_account'
    ELSE coalesce((SELECT e.actor_type FROM audit_events e
                   WHERE e.action = 'invitation.create' AND e.details->>'invitation_id' = i.id::text
                     AND e.actor_type IN ('system', 'user', 'service_account')
                   LIMIT 1), 'user')
END;
ALTER TABLE invitations
    ALTER COLUMN created_by_type SET NOT NULL,
    DROP CONSTRAINT invitations_one_creator,
    ADD CONSTRAINT invitations_creator CHECK (
        (created_by_type = 'system' AND created_by IS NULL AND created_by_service_account IS NULL)
        OR (created_by_type = 'user' AND created_by_service_account IS NULL)
        OR (created_by_type = 'service_account' AND created_by IS NULL));

-- One person per email address, ignoring case: relying parties may link
-- accounts by verified address. Two people already sharing one stop this
-- migration; give one of them another address first.
CREATE UNIQUE INDEX users_email_key ON users (lower(email)) WHERE email IS NOT NULL;
