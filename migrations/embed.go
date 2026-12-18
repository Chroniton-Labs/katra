// Package migrations holds Katra's database schema changes, embedded in the
// binary and applied by goose. Files are named NNNN_description.sql, numbered
// with no gaps, and start with a `-- +goose Up` line. Each runs in its own
// transaction. There are no down migrations.
//
// Within a minor version, migrations must be backward-compatible (expand, then
// contract in a later release), so replicas can be upgraded one at a time
// (DESIGN.md section 12).
package migrations

import "embed"

// FS holds every migration file.
//
//go:embed *.sql
var FS embed.FS
