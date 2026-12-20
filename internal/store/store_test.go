package store

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chroniton-labs/katra/internal/config"
)

// Tests of unexported code live here; integration tests are in package
// store_test (integration_test.go), where they can use storetest.

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestTLSPolicyRefusesUnencryptedURLs(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"disable", "allow", "prefer"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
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
	t.Parallel()
	_, err := Open(context.Background(), config.Database{URL: "postgres://u:s3cret@[bad/x"}, quiet)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v, must fail without quoting the password", err)
	}

}

func TestLoadMigrationsRejectsGaps(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("no migrations embedded")
	}

}
