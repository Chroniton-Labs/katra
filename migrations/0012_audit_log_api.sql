-- +goose Up
-- The audit log through the management API (DESIGN.md section 9, M3 step 2):
-- pages are read newest first by (time, id), and filtered by target or
-- action as well as by actor (audit_events_actor).
DROP INDEX audit_events_time;
CREATE INDEX audit_events_time ON audit_events (time DESC, id DESC);
CREATE INDEX audit_events_target ON audit_events (target_type, target_id, time DESC, id DESC);
CREATE INDEX audit_events_action ON audit_events (action, time DESC, id DESC);
