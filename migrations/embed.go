// Package migrations holds Katra's database schema changes, embedded in the
// binary. Files are named NNNN_description.sql and applied in order, each in
// its own transaction.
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
