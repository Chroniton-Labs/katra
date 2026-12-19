// Package storetest gives integration tests a fresh, migrated database each,
// created through KATRATEST_DATABASE_URL and dropped when the test ends. Tests
// skip when the variable is unset.
//
// The store package's own integration tests use it from package store_test;
// tests inside package store cannot, since this package imports store.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/store"
)

// Env names the variable holding an administrative PostgreSQL URL.
const Env = "KATRATEST_DATABASE_URL"

// Quiet discards log output.
var Quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// Open returns a store on a fresh database with every migration applied.
func Open(t testing.TB) *store.Store {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, config.Database{URL: URL(t), RequirePostQuantum: true}, Quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

// URL creates an empty database and returns a URL for it.
func URL(t testing.TB) string {
	t.Helper()
	admin := os.Getenv(Env)
	if admin == "" {
		t.Skipf("%s is not set; skipping integration test", Env)
	}
	u, err := url.Parse(admin)
	if err != nil || u.Scheme == "" {
		t.Fatalf("%s must be a postgres:// URL", Env)
	}
	ctx := context.Background()
	exec := func(sql string) error {
		s, err := store.Open(ctx, config.Database{URL: admin, RequirePostQuantum: true}, Quiet)
		if err != nil {
			return err
		}
		defer s.Close()
		_, err = s.Pool().Exec(ctx, sql)
		return err
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := pgx.Identifier{"katra_test_" + hex.EncodeToString(b)}.Sanitize()
	if err := exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("creating a test database: %v", err)
	}
	t.Cleanup(func() {
		if err := exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Errorf("dropping %s: %v", name, err)
		}
	})
	u.Path = "/" + name[1:len(name)-1]
	return u.String()
}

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
