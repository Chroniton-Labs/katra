-- +goose NO TRANSACTION
-- +goose Up
-- The audit log's categories (DESIGN.md section 9), without holding up the
-- sign-ins that write to it: the indexes are built concurrently, which can't
-- happen in a transaction, so each statement can be run again after a
-- failure.

-- Whether an event's details record a signature or token that is not
-- post-quantum: decided here once, for the badge, the filter and its index.
CREATE OR REPLACE FUNCTION audit_post_quantum_gap(details jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN coalesce(details @> '{"post_quantum": false}'::jsonb
        OR details @> '{"post_quantum_tokens": false}'::jsonb
        OR details->>'algorithm' IN ('RS256', 'ES256', 'EdDSA'), false);
DROP INDEX CONCURRENTLY IF EXISTS audit_events_gaps;
CREATE INDEX CONCURRENTLY audit_events_gaps ON audit_events (time DESC, id DESC) WHERE audit_post_quantum_gap(details);
DROP INDEX CONCURRENTLY IF EXISTS audit_events_refusals;
CREATE INDEX CONCURRENTLY audit_events_refusals ON audit_events (time DESC, id DESC) WHERE result <> 'success';
-- A person's own activity finds the ends of their grants by this.
DROP INDEX CONCURRENTLY IF EXISTS audit_events_grant_user;
CREATE INDEX CONCURRENTLY audit_events_grant_user ON audit_events ((details->>'user_id'), time DESC) WHERE target_type = 'grant';
