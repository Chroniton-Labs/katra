// Package storetest gives integration tests a fresh, migrated database each,
// created through KATRATEST_DATABASE_URL and dropped when the test ends. Tests
// skip when the variable is unset.
//
// The store package's own integration tests use it from package store_test;
// tests inside package store cannot, since this package imports store.
//
// # The template
//
// Migrating a database takes far longer than copying one, so Open migrates
// once, into a template database, and gives each test a copy (CREATE DATABASE
// ... TEMPLATE). The template outlives the test run, for the next one to copy:
//
//   - It is named katra_test_tpl_<hash>, the hash covering everything that
//     decides what a migrated database holds: every migration file, the goose
//     release that records them, the role building it (the owner of every
//     object in it) and templateFormat. A changed migration means a new name,
//     so a template of other migrations never serves a test.
//   - It is built as katra_test_tplbuild_<hash>, sealed, and only then renamed.
//     A process killed mid-build leaves a build database, never a template,
//     and the next build drops it.
//   - Sealed means ALLOW_CONNECTIONS false and IS_TEMPLATE true: no session
//     can connect to it, so nothing can change it and no session can hold it
//     open (copying a database fails while anyone is connected to it), and
//     DROP DATABASE refuses it until IS_TEMPLATE is turned off again.
//
// Test binaries run concurrently, one process per package, and coordinate
// through session advisory locks in the KATRATEST_DATABASE_URL database. One
// lock (buildLock), held exclusively, admits one builder at a time; a process
// that finds its template missing takes it, checks again, and builds. And each
// process holds a shared lock on its own template's key (derived from its
// name) for as long as it lives. A builder drops the other templates its role
// owns, but only those whose key it can take exclusively without waiting: a
// template some live test process copies from is never dropped under it, so
// two checkouts at different migrations, tested at once, each keep their own
// instead of rebuilding over each other, and a template nobody uses any more
// goes at the next build.
//
// To drop a template by hand, while no test runs:
//
//	ALTER DATABASE katra_test_tpl_<hash> IS_TEMPLATE false;
//	DROP DATABASE katra_test_tpl_<hash>;
package storetest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/migrations"
)

// Env names the variable holding an administrative PostgreSQL URL.
const Env = "KATRATEST_DATABASE_URL"

// Quiet discards log output.
var Quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// templateFormat is hashed into the template's name. Change it when what a
// migrated database holds changes in a way the migration files and goose's
// version do not show (how store.Migrate records the schema, say), or how
// the template is built, so that templates built before are never used.
const templateFormat = "katra storetest template 1"

const (
	templatePrefix = "katra_test_tpl_"
	buildPrefix    = "katra_test_tplbuild_"

	// templateNames matches every template and build database, whatever its
	// hash: what a build may drop.
	templateNames = `^katra_test_tpl(build)?_[0-9a-f]{16}$`

	// templateKey is the advisory lock key of the template named $1: the 64
	// bits of hash its name ends in.
	templateKey = `('x' || right($1, 16))::bit(64)::bigint`

	// buildLock serializes building and dropping templates. It must never
	// change: every test process, whichever commit it was built from, must
	// agree on it. Spelled "katrt" in ASCII, it differs from the migration
	// and jobs locks.
	buildLock = 0x6b61747274
)

// admin is this process's one connection to the KATRATEST_DATABASE_URL
// database. It creates and drops the test databases, and holds the shared
// lock on this process's template until the process exits.
var admin struct {
	once sync.Once
	mu   sync.Mutex // parallel tests share it, and a connection is not safe to share
	conn *pgx.Conn
	err  error
}

// tpl is the template Open copies, ready once per process.
var tpl struct {
	once    sync.Once
	name    string
	version int // the schema version it holds: the number of migrations
	err     error
}

// Parallel tests each hold a database and a pool, and every package's test
// binary runs at once (go test runs GOMAXPROCS packages at a time, each
// GOMAXPROCS tests at a time), so without a cap they would exhaust the test
// server's max_connections (100 by default). A top-level test holds a slot
// while it has databases: one of slotCount session advisory locks in the
// KATRATEST_DATABASE_URL database, shared by every test process, taken on a
// connection of its own that also creates and drops its databases. A process
// holds at most maxLive slots, so that one package cannot take them all. With
// each test's pools capped at poolConns connections, a whole run needs at most
// slotCount*(1+poolConns) connections plus one per test process.
const (
	slotCount = 12
	maxLive   = 8
	poolConns = 4

	// slotBase is the advisory lock key of slot 0; the slots follow it. It
	// must never change, like buildLock: "kats" and a zero byte in ASCII,
	// apart from buildLock and the migration and jobs locks.
	slotBase = 0x6b61747300
)

// slot is a top-level test's admission: the connection holding its advisory
// lock, and how many of the test's databases (it may open several, or its
// subtests may, which must not wait on it) still exist.
type slot struct {
	mu   sync.Mutex // parallel subtests share the connection
	conn *pgx.Conn
	n    int
}

// live holds this process's slots: tokens counts them, held maps each
// admitted top-level test to its slot.
var live struct {
	tokens chan struct{}
	mu     sync.Mutex
	held   map[string]*slot
}

func init() {
	live.tokens = make(chan struct{}, maxLive)
	live.held = make(map[string]*slot)
}

// admit waits until t's top-level test holds a slot, and gives the slot up
// once the last of that test's databases is dropped: call it before
// registering the cleanup that drops the database.
func admit(t testing.TB) *slot {
	t.Helper()
	u := adminURL(t) // skips, before taking a token, when it is unset
	root, _, _ := strings.Cut(t.Name(), "/")
	live.mu.Lock()
	s := live.held[root]
	if s == nil {
		live.mu.Unlock()
		live.tokens <- struct{}{}
		c, err := claim(u)
		if err != nil {
			<-live.tokens
			t.Fatalf("waiting for a test database slot: %v", err)
		}
		live.mu.Lock()
		if s = live.held[root]; s != nil { // a subtest of the same test was admitted meanwhile
			_ = c.Close(context.Background())
			<-live.tokens
		} else {
			s = &slot{conn: c}
			live.held[root] = s
		}
	}
	s.n++
	live.mu.Unlock()
	t.Cleanup(func() {
		live.mu.Lock()
		defer live.mu.Unlock()
		if s.n--; s.n == 0 {
			delete(live.held, root)
			_ = s.conn.Close(context.Background()) // ends the session and its lock
			<-live.tokens
		}
	})
	return s
}

// claim connects and waits until the connection holds one of the slot locks.
func claim(u *url.URL) (*pgx.Conn, error) {
	ctx := context.Background()
	c, err := connect(ctx, u.String())
	if err != nil {
		return nil, err
	}
	for {
		first := int(time.Now().UnixNano() % slotCount) // spread the processes over the slots
		for i := range slotCount {
			var ok bool
			if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", slotBase+(first+i)%slotCount).Scan(&ok); err != nil {
				_ = c.Close(ctx)
				return nil, err
			}
			if ok {
				return c, nil
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// exec runs sql on the slot's connection.
func (s *slot) exec(sql string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.conn.Exec(context.Background(), sql)
	return err
}

// Open returns a store on a fresh database with every migration applied,
// copied from the template (see the package documentation).
func Open(t testing.TB) *store.Store {
	t.Helper()
	name, version := template(t)
	ctx := context.Background()
	// FILE_COPY copies the template's files instead of writing every page
	// of them to the WAL (WAL_LOG, the default). It costs a checkpoint before
	// and after each copy, but on a test server, with the template this small,
	// it is the faster of the two, also with many test processes copying.
	dbURL := create(t, " TEMPLATE "+ident(name)+" STRATEGY FILE_COPY")
	s, err := store.Open(ctx, config.Database{URL: dbURL, RequirePostQuantum: true, MaxConns: poolConns}, Quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	v, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v != version {
		t.Fatalf("template %s holds schema version %d, want %d: change templateFormat in storetest", name, v, version)
	}
	return s
}

// URL creates an empty database and returns a URL for it.
func URL(t testing.TB) string {
	t.Helper()
	return create(t, "")
}

// create creates a database, dropped when the test ends, and returns a URL for
// it. how follows the name in CREATE DATABASE.
func create(t testing.TB, how string) string {
	t.Helper()
	s := admit(t)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "katra_test_" + hex.EncodeToString(b)
	if err := s.exec("CREATE DATABASE " + ident(name) + how); err != nil {
		t.Fatalf("creating a test database: %v", err)
	}
	t.Cleanup(func() {
		if err := s.exec("DROP DATABASE " + ident(name) + " WITH (FORCE)"); err != nil {
			t.Errorf("dropping %s: %v", name, err)
		}
	})
	u := adminURL(t)
	u.Path = "/" + name
	return u.String()
}

// adminURL parses KATRATEST_DATABASE_URL, skipping the test when it is unset.
func adminURL(t testing.TB) *url.URL {
	t.Helper()
	raw := os.Getenv(Env)
	if raw == "" {
		t.Skipf("%s is not set; skipping integration test", Env)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		t.Fatalf("%s must be a postgres:// URL", Env)
	}
	return u
}

// onAdmin runs fn on the admin connection, connecting on first use.
func onAdmin(t testing.TB, fn func(ctx context.Context, c *pgx.Conn) error) error {
	t.Helper()
	u := adminURL(t)
	ctx := context.Background()
	admin.once.Do(func() { admin.conn, admin.err = connect(ctx, u.String()) })
	if admin.err != nil {
		return admin.err
	}
	admin.mu.Lock()
	defer admin.mu.Unlock()
	return fn(ctx, admin.conn)
}

// connect opens one connection through store.Open, so it passes the same
// post-quantum TLS checks as every other, and takes it out of the pool to
// keep it, and the session's locks, until the process exits.
func connect(ctx context.Context, dbURL string) (*pgx.Conn, error) {
	s, err := store.Open(ctx, config.Database{URL: dbURL, RequirePostQuantum: true}, Quiet)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	c, err := s.Pool().Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return c.Hijack(), nil
}

// template returns the name of this process's template and the schema
// version it holds, building it if no earlier run has.
func template(t testing.TB) (string, int) {
	t.Helper()
	u := adminURL(t)
	if err := onAdmin(t, func(ctx context.Context, c *pgx.Conn) error {
		tpl.once.Do(func() { tpl.name, tpl.version, tpl.err = prepare(ctx, c, u) })
		return tpl.err
	}); err != nil {
		t.Fatalf("preparing the template database: %v", err)
	}
	return tpl.name, tpl.version
}

// prepare names the template, takes the shared lock that keeps other
// processes from dropping it while this one lives, and builds it if missing.
func prepare(ctx context.Context, c *pgx.Conn, base *url.URL) (string, int, error) {
	ms, err := store.Migrations()
	if err != nil {
		return "", 0, err
	}
	name, err := templateName(ctx, c)
	if err != nil {
		return "", 0, err
	}
	if _, err := c.Exec(ctx, "SELECT pg_advisory_lock_shared("+templateKey+")", name); err != nil {
		return "", 0, err
	}
	found, err := exists(ctx, c, name)
	if err == nil && !found {
		err = build(ctx, c, base, name)
	}
	return name, len(ms), err
}

// templateName hashes everything that decides what a migrated database holds.
func templateName(ctx context.Context, c *pgx.Conn) (string, error) {
	var role string
	if err := c.QueryRow(ctx, "SELECT current_user").Scan(&role); err != nil {
		return "", err
	}
	goose, err := gooseVersion()
	if err != nil {
		return "", err
	}
	files, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q %q %q\n", templateFormat, goose, role)
	for _, f := range files {
		b, err := fs.ReadFile(migrations.FS, f.Name())
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%q %d\n", f.Name(), len(b))
		h.Write(b)
	}
	return fmt.Sprintf("%s%x", templatePrefix, h.Sum(nil)[:8]), nil
}

// gooseVersion returns the goose release linked into this binary: it creates
// and fills the table recording the migrations.
func gooseVersion() (string, error) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, m := range info.Deps {
			if m.Path == "github.com/pressly/goose/v3" {
				if m.Replace != nil {
					m = m.Replace
				}
				return m.Path + "@" + m.Version + " " + m.Sum, nil
			}
		}
	}
	return "", errors.New("the build information does not name goose's version")
}

func exists(ctx context.Context, c *pgx.Conn, name string) (bool, error) {
	var found bool
	err := c.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name).Scan(&found)
	return found, err
}

// build builds the template under buildLock, unless another process built it
// while this one waited for the lock.
func build(ctx context.Context, c *pgx.Conn, base *url.URL, name string) (err error) {
	if _, err := c.Exec(ctx, "SELECT pg_advisory_lock($1)", buildLock); err != nil {
		return err
	}
	defer func() {
		if _, uerr := c.Exec(ctx, "SELECT pg_advisory_unlock($1)", buildLock); uerr != nil {
			err = errors.Join(err, uerr)
			c.Close(ctx) //nolint:errcheck,gosec // closing ends the session, which drops the lock
		}
	}()
	if found, err := exists(ctx, c, name); err != nil || found {
		return err
	}
	if err := dropStale(ctx, c, name); err != nil {
		return err
	}

	tmp := buildPrefix + strings.TrimPrefix(name, templatePrefix)
	if _, err := c.Exec(ctx, "CREATE DATABASE "+ident(tmp)); err != nil {
		return err
	}
	u := *base
	u.Path = "/" + tmp
	s, err := store.Open(ctx, config.Database{URL: u.String(), RequirePostQuantum: true}, Quiet)
	if err != nil {
		return err
	}
	_, err = s.Migrate(ctx)
	s.Close() // every session must be gone before the rename
	if err != nil {
		return fmt.Errorf("migrating %s: %w", tmp, err)
	}
	if _, err := c.Exec(ctx, "ALTER DATABASE "+ident(tmp)+" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true"); err != nil {
		return err
	}
	_, err = c.Exec(ctx, "ALTER DATABASE "+ident(tmp)+" RENAME TO "+ident(name))
	return err
}

// dropStale drops, with buildLock held, every build database left by a
// process killed mid-build (no other build can be running) and every other
// template no live test process holds.
func dropStale(ctx context.Context, c *pgx.Conn, keep string) error {
	rows, err := c.Query(ctx, `SELECT datname FROM pg_database
		WHERE datdba = (SELECT oid FROM pg_roles WHERE rolname = current_user)
		  AND datname ~ $1 AND datname <> $2`, templateNames, keep)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, n := range names {
		if strings.HasPrefix(n, buildPrefix) {
			if err := drop(ctx, c, n); err != nil {
				return err
			}
			continue
		}
		var free bool
		if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock("+templateKey+")", n).Scan(&free); err != nil {
			return err
		}
		if !free {
			continue
		}
		err := drop(ctx, c, n)
		if _, uerr := c.Exec(ctx, "SELECT pg_advisory_unlock("+templateKey+")", n); uerr != nil {
			err = errors.Join(err, uerr)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func drop(ctx context.Context, c *pgx.Conn, name string) error {
	if _, err := c.Exec(ctx, "ALTER DATABASE "+ident(name)+" WITH IS_TEMPLATE false"); err != nil {
		return err
	}
	_, err := c.Exec(ctx, "DROP DATABASE "+ident(name)+" WITH (FORCE)")
	return err
}

func ident(name string) string { return pgx.Identifier{name}.Sanitize() }

// Ring returns a key ring with one fresh key.
func Ring(t testing.TB) *kek.Ring {
	t.Helper()
	line, err := kek.Generate("test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := kek.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
