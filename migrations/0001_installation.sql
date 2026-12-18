-- The installation itself: one row, created on first migration. `katra
-- bootstrap` (M1) records its first-run state here.

-- +goose Up
CREATE TABLE katra_installation (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    singleton  boolean     NOT NULL DEFAULT true UNIQUE CHECK (singleton),
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO katra_installation DEFAULT VALUES;
