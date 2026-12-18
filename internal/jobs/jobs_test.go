package jobs_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/jobs"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

func TestIntegrationCleanup(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	user := uuid.Must(uuid.NewV7())
	exec(t, st, `INSERT INTO users (id, username, username_key, status, webauthn_handle) VALUES ($1, 'ada', 'ada', 'active', $2)`, user, random(t))

	// Each table gets one row past its retention and one still needed.
	for _, ended := range []bool{true, false} {
		age := "'1 hour'"
		if ended {
			age = "'31 days'"
		}
		exec(t, st, `INSERT INTO sessions (id, token_hash, user_id, assurance, amr, auth_time, idle_expiry, absolute_expiry)
			VALUES ($1, $2, $3, 'passkey', '{hwk}', now(), now() - interval `+age+`, now() + interval '1 day')`, uuid.Must(uuid.NewV7()), random(t), user)
		exec(t, st, `INSERT INTO login_flows (id, token_hash, kind, expiry) VALUES ($1, $2, 'signin', now() + interval `+map[bool]string{true: "'-1 minute'", false: "'5 minutes'"}[ended]+`)`, uuid.Must(uuid.NewV7()), random(t))
		exec(t, st, `INSERT INTO auth_throttle (key, update_time) VALUES ($1, now() - interval `+map[bool]string{true: "'8 days'", false: "'1 hour'"}[ended]+`)`, uuid.NewString())
		exec(t, st, `INSERT INTO invitations (id, token_hash, purpose, user_id, expiry, used_time) VALUES ($1, $2, 'enroll', $3, now() + interval '1 day', now() - interval `+age+`)`, uuid.Must(uuid.NewV7()), random(t), user)
	}
	// A locked throttle is kept however old its last change.
	exec(t, st, `INSERT INTO auth_throttle (key, update_time, locked_until) VALUES ('locked', now() - interval '8 days', now() + interval '1 minute')`)

	ran, err := jobs.New(st, storetest.Quiet, 0, jobs.Cleanup()...).RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("RunOnce: ran %v, %v", ran, err)
	}
	for table, want := range map[string]int{"sessions": 1, "login_flows": 1, "auth_throttle": 2, "invitations": 1} {
		var n int
		if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%s: %d rows left, want %d", table, n, want)
		}
	}
}

func TestIntegrationOneReplicaAtATime(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	calls := 0
	task := jobs.Task{Name: "count", Run: func(context.Context, *db.Queries) (int64, error) { calls++; return 0, nil }}
	r := jobs.New(st, storetest.Quiet, 0, task)

	// Another replica holds the lock: this one skips the round.
	other, err := st.Pool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(0x6b6174726a)); err != nil {
		t.Fatal(err)
	}
	if ran, err := r.RunOnce(ctx); ran || err != nil {
		t.Fatalf("ran %v, %v while another replica held the lock", ran, err)
	}
	if _, err := other.Exec(ctx, "SELECT pg_advisory_unlock($1)", int64(0x6b6174726a)); err != nil {
		t.Fatal(err)
	}
	other.Release()

	// Free again, and the lock is released after each round.
	for range 2 {
		if ran, err := r.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("ran %v, %v with the lock free", ran, err)
		}
	}
	if calls != 2 {
		t.Fatalf("task ran %d times, want 2", calls)
	}
}

func TestIntegrationFailingTaskDoesNotStopOthers(t *testing.T) {
	st := storetest.Open(t)
	boom := errors.New("boom")
	ranSecond := false
	r := jobs.New(st, storetest.Quiet, 0,
		jobs.Task{Name: "first", Run: func(context.Context, *db.Queries) (int64, error) { return 0, boom }},
		jobs.Task{Name: "second", Run: func(context.Context, *db.Queries) (int64, error) { ranSecond = true; return 0, nil }},
	)
	if _, err := r.RunOnce(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("error %v, want boom", err)
	}
	if !ranSecond {
		t.Fatal("the second task did not run")
	}
}

func exec(t *testing.T, st *store.Store, sql string, args ...any) {
	t.Helper()
	if _, err := st.Pool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func random(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}
