package store_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

func TestIntegrationPostQuantumConnection(t *testing.T) {
	t.Parallel()
	dbURL := storetest.URL(t)
	s, err := store.Open(context.Background(), config.Database{URL: dbURL, RequirePostQuantum: true}, storetest.Quiet)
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
	t.Parallel()
	dbURL := storetest.URL(t)
	ctx := context.Background()
	s, err := store.Open(ctx, config.Database{URL: dbURL, RequirePostQuantum: true}, storetest.Quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if v, err := s.SchemaVersion(ctx); err != nil || v != 0 {
		t.Fatalf("fresh database: version %d, err %v", v, err)
	}
	all, _ := store.Migrations()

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
