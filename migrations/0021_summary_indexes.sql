-- +goose Up
-- For the summaries the console's lists show (DESIGN.md section 9): a
-- person's latest sign-in, over ended sessions too, and the policies that
-- name a group.
CREATE INDEX sessions_user_auth_time ON sessions (user_id, auth_time DESC);
CREATE INDEX access_policy_rule_subjects_group ON access_policy_rule_subjects (group_id) WHERE group_id IS NOT NULL;
