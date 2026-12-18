package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/chroniton-labs/katra/migrations"
)

// Migrations are applied by goose (github.com/pressly/goose). Katra adds three
// rules on top:
//
//   - files are numbered 1, 2, 3... with no gaps (goose itself allows gaps and
//     timestamps; a gap here means a file was lost in a merge);
//   - a database whose schema is newer than the binary is refused, rather than
//     silently used by code that does not know the newer tables;
//   - there are no down migrations. Changes are expand-then-contract across
//     releases (DESIGN.md section 12), and rolling back means deploying the
//     previous binary.

// Migration is one schema change.
type Migration struct {
	Version int
	Name    string
}

// migrationTable records applied migrations; goose owns its layout.
const migrationTable = "katra_schema_migrations"

// migrationLockKey is the advisory lock that serializes migrations across
// replicas. Any constant would do; this one spells "katra" in ASCII.
const migrationLockKey = 0x6b61747261

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migrations returns the embedded migrations in order.
func Migrations() ([]Migration, error) { return loadMigrations(migrations.FS) }

func loadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var ms []Migration
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration %q is not named NNNN_description.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		ms = append(ms, Migration{Version: v, Name: m[2]})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].Version < ms[j].Version })
	for i, m := range ms {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migration %04d_%s: expected version %d (no gaps or duplicates)", m.Version, m.Name, i+1)
		}
	}
	return ms, nil
}

// SchemaVersion returns the highest applied migration, 0 for an empty
// database. It only reads: goose's own version query creates the table, which
// a readiness probe should not do.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, migrationTable).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var v int
	err := s.pool.QueryRow(ctx, `SELECT coalesce(max(version_id), 0) FROM `+migrationTable+` WHERE is_applied`).Scan(&v)
	return v, err
}

// Migrate applies every pending migration, each in its own transaction, and
// returns the ones it applied. Concurrent callers (several replicas starting
// at once) wait on an advisory lock and find nothing left to do.
func (s *Store) Migrate(ctx context.Context) ([]Migration, error) {
	all, err := Migrations()
	if err != nil {
		return nil, err
	}
	// Goose speaks database/sql. This wraps the existing pool, so every
	// connection still passes the post-quantum TLS check in Open.
	// Closing it (via the provider below) leaves the pool open.
	db := stdlib.OpenDBFromPool(s.pool)

	locker, err := lock.NewPostgresSessionLocker(
		lock.WithLockID(migrationLockKey),
		lock.WithLockTimeout(1, 300), // poll every second, give up after five minutes
	)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName(migrationTable),
		goose.WithSessionLocker(locker),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	defer func() { _ = p.Close() }() // closes db

	current, _, err := p.GetVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the schema version: %w", err)
	}
	if current > int64(len(all)) {
		return nil, fmt.Errorf("database schema is at version %d, newer than this binary knows (%d): upgrade Katra", current, len(all))
	}

	results, err := p.Up(ctx)
	applied := make([]Migration, 0, len(results))
	for _, r := range results {
		if r.Error == nil {
			applied = append(applied, all[r.Source.Version-1])
		}
	}
	return applied, err
}

// ErrSchemaBehind means the database needs migrations this binary has.
var ErrSchemaBehind = errors.New("database schema is behind this binary: run `katra migrate`")
