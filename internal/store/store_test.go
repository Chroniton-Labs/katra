package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/config"
)

// TestDatabaseEnv names the variable holding an administrative PostgreSQL URL
// for integration tests. Each test gets a fresh database created through it and
// dropped afterwards. Deliberately not KATRA_-prefixed: `katra serve` rejects
// KATRA_ variables it does not know, and this one lives in developers' shells.
const TestDatabaseEnv = "KATRATEST_DATABASE_URL"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// testDatabase creates an empty database and returns a URL for it.
func testDatabase(t *testing.T) string {
	t.Helper()
	admin := os.Getenv(TestDatabaseEnv)
	if admin == "" {
		t.Skipf("%s is not set; skipping integration test", TestDatabaseEnv)
	}
	u, err := url.Parse(admin)
	if err != nil || u.Scheme == "" {
		t.Fatalf("%s must be a postgres:// URL", TestDatabaseEnv)
	}
	ctx := context.Background()
	s, err := Open(ctx, config.Database{URL: admin, RequirePostQuantum: true}, quiet)
	if err != nil {
		t.Fatalf("opening the admin database: %v", err)
	}
	defer s.Close()

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "katra_test_" + hex.EncodeToString(b)
	if _, err := s.Pool().Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("creating %s: %v", name, err)
	}
	t.Cleanup(func() {
		s, err := Open(context.Background(), config.Database{URL: admin, RequirePostQuantum: true}, quiet)
		if err != nil {
			t.Errorf("dropping %s: %v", name, err)
			return
		}
		defer s.Close()
		if _, err := s.Pool().Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("dropping %s: %v", name, err)
		}
	})
	u.Path = "/" + name
	return u.String()
}

func TestTLSPolicyRefusesUnencryptedURLs(t *testing.T) {
	for _, mode := range []string{"disable", "allow", "prefer"} {
		t.Run(mode, func(t *testing.T) {
			_, err := Open(context.Background(), config.Database{
				URL:                "postgres://katra@db.invalid/katra?sslmode=" + mode,
				RequirePostQuantum: true,
			}, quiet)
			if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") {
				t.Fatalf("err = %v, want a refusal pointing at sslmode=verify-full", err)
			}
		})
	}
}

func TestOpenDoesNotLeakTheURL(t *testing.T) {
	_, err := Open(context.Background(), config.Database{URL: "postgres://u:s3cret@[bad/x"}, quiet)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v, must fail without quoting the password", err)
	}
}

func TestLoadMigrationsRejectsGaps(t *testing.T) {
	_, err := loadMigrations(fstest.MapFS{
		"0001_a.sql": {Data: []byte("SELECT 1")},
		"0003_c.sql": {Data: []byte("SELECT 1")},
	})
	if err == nil {
		t.Fatal("a gap in migration numbers was accepted")
	}
	_, err = loadMigrations(fstest.MapFS{"1_bad.sql": {Data: []byte("SELECT 1")}})
	if err == nil {
		t.Fatal("a badly named migration was accepted")
	}
}

func TestEmbeddedMigrationsLoad(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("no migrations embedded")
	}
}

func TestIntegrationPostQuantumConnection(t *testing.T) {
	dbURL := testDatabase(t)
	s, err := Open(context.Background(), config.Database{URL: dbURL, RequirePostQuantum: true}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.KeyExchange(); !strings.Contains(got, "MLKEM") {
		t.Fatalf("negotiated key exchange %q, want a post-quantum group", got)
	}
}

func TestIntegrationMigrate(t *testing.T) {
	dbURL := testDatabase(t)
	ctx := context.Background()
	s, err := Open(ctx, config.Database{URL: dbURL, RequirePostQuantum: true}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if v, err := s.SchemaVersion(ctx); err != nil || v != 0 {
		t.Fatalf("fresh database: version %d, err %v", v, err)
	}
	all, _ := Migrations()

	// Several replicas starting at once: the lock must let exactly one apply.
	var wg sync.WaitGroup
	counts := make(chan int, 4)
	for range 4 {
		wg.Go(func() {
			applied, err := s.Migrate(ctx)
			if err != nil {
				t.Error(err)
			}
			counts <- len(applied)
		})
	}
	wg.Wait()
	close(counts)
	total := 0
	for n := range counts {
		total += n
	}
	if total != len(all) {
		t.Fatalf("concurrent Migrate applied %d migrations in total, want %d", total, len(all))
	}
	if v, err := s.SchemaVersion(ctx); err != nil || v != len(all) {
		t.Fatalf("after migrating: version %d, err %v", v, err)
	}
	var rows int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM katra_installation`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("katra_installation rows = %d, err %v", rows, err)
	}

	// A database ahead of the binary must be refused, not silently used.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO katra_schema_migrations (version_id, is_applied) VALUES ($1, true)`, len(all)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("err = %v, want a refusal of a newer schema", err)
	}
}
