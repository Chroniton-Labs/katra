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
	t.Parallel()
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
		exec(t, st, `INSERT INTO invitations (id, token_hash, purpose, user_id, expiry, used_time, created_by_type) VALUES ($1, $2, 'enroll', $3, now() + interval '1 day', now() - interval `+age+`, 'system')`, uuid.Must(uuid.NewV7()), random(t), user)
	}
	app := uuid.Must(uuid.NewV7())
	exec(t, st, `INSERT INTO applications (id, name, display_name, type, grant_types, scopes, token_endpoint_auth_method,
		signing_algorithm, access_token_lifetime, id_token_lifetime, refresh_token_lifetime, consent)
		VALUES ($1, 'wiki', 'Wiki', 'web', '{authorization_code}', '{openid}', 'client_secret_basic', 'RS256', 600, 600, 3600, 'implicit')`, app)
	sess := uuid.Must(uuid.NewV7())
	exec(t, st, `INSERT INTO sessions (id, token_hash, user_id, assurance, amr, auth_time, idle_expiry, absolute_expiry)
		VALUES ($1, $2, $3, 'passkey', '{hwk}', now(), now() + interval '1 day', now() + interval '1 day')`, sess, random(t), user)
	// Requests go when they expire; codes an hour later, so a late reuse is
	// still recognised.
	for _, expiry := range []string{"'-1 minute'", "'5 minutes'"} {
		exec(t, st, `INSERT INTO authorization_requests (id, handle_hash, application_id, redirect_uri, scopes, browser_hash, create_time, expiry)
			VALUES ($1, $2, $3, 'https://wiki.example/cb', '{openid}', $4, now(), now() + interval `+expiry+`)`, uuid.Must(uuid.NewV7()), random(t), app, random(t))
	}
	for _, expiry := range []string{"'-2 hours'", "'-1 minute'"} {
		exec(t, st, `INSERT INTO authorization_codes (id, code_hash, application_id, redirect_uri, scopes, session_id, user_id,
			auth_time, acr, amr, create_time, expiry)
			VALUES ($1, $2, $3, 'https://wiki.example/cb', '{openid}', $4, $5, now(), 'urn:katra:acr:passkey', '{hwk}', now(), now() + interval `+expiry+`)`,
			uuid.Must(uuid.NewV7()), random(t), app, sess, user)
	}
	// Device authorizations go an hour after they expire too.
	for _, expiry := range []string{"'-2 hours'", "'-1 minute'"} {
		exec(t, st, `INSERT INTO device_authorizations (id, device_code_hash, user_code_hash, application_id, scopes, create_time,
			expiry, interval_seconds)
			VALUES ($1, $2, $3, $4, '{openid}', now(), now() + interval `+expiry+`, 5)`, uuid.Must(uuid.NewV7()), random(t), random(t), app)
	}
	// Revoked grants go after 30 days; refresh tokens when they expire.
	live := uuid.Must(uuid.NewV7())
	for id, revoked := range map[uuid.UUID]string{live: "NULL", uuid.Must(uuid.NewV7()): "now() - interval '31 days'", uuid.Must(uuid.NewV7()): "now() - interval '1 day'"} {
		exec(t, st, `INSERT INTO grants (id, user_id, application_id, scopes, create_time, revoked_time)
			VALUES ($1, $2, $3, '{openid}', now(), `+revoked+`)`, id, user, app)
		authorize(t, st, id)
	}
	for _, expiry := range []string{"'-1 minute'", "'1 day'"} {
		exec(t, st, `INSERT INTO refresh_tokens (id, token_hash, grant_id, authorization_id, create_time, expiry)
			VALUES ($1, $2, $3, $3, now(), now() + interval `+expiry+`)`, uuid.Must(uuid.NewV7()), random(t), live)
	}
	// A grant with no session, made over an hour ago, goes once no refresh
	// token of it is live: kept with one, deleted with only an expired one or
	// none. A session-bound one of the same age stays (it ends with its
	// session).
	for _, refresh := range []string{"'1 day'", "'-1 minute'", ""} {
		id := uuid.Must(uuid.NewV7())
		exec(t, st, `INSERT INTO grants (id, user_id, application_id, scopes, create_time)
			VALUES ($1, $2, $3, '{openid}', now() - interval '2 hours')`, id, user, app)
		authorize(t, st, id)
		if refresh != "" {
			exec(t, st, `INSERT INTO refresh_tokens (id, token_hash, grant_id, authorization_id, create_time, expiry)
				VALUES ($1, $2, $3, $3, now(), now() + interval `+refresh+`)`, uuid.Must(uuid.NewV7()), random(t), id)
		}
	}
	exec(t, st, `INSERT INTO grants (id, user_id, application_id, scopes, session_id, create_time)
		VALUES ($1, $2, $3, '{openid}', $4, now() - interval '2 hours')`,
		uuid.Must(uuid.NewV7()), user, app, sess)
	// A locked throttle is kept however old its last change.
	exec(t, st, `INSERT INTO auth_throttle (key, update_time, locked_until) VALUES ('locked', now() - interval '8 days', now() + interval '1 minute')`)

	ran, err := jobs.New(st, storetest.Quiet, 0, jobs.Cleanup()...).RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("RunOnce: ran %v, %v", ran, err)
	}
	for table, want := range map[string]int{
		"sessions": 2, "login_flows": 1, "auth_throttle": 2, "invitations": 1, "authorization_requests": 1, "authorization_codes": 1,
		"grants": 4, "refresh_tokens": 2, "device_authorizations": 1,
	} {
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
	t.Parallel()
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
	t.Parallel()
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

// authorize records the authorization a grant was made for, under the
// grant's own ID, for its refresh tokens to belong to.
func authorize(t *testing.T, st *store.Store, grant uuid.UUID) {
	t.Helper()
	exec(t, st, `INSERT INTO grant_authorizations (id, grant_id, auth_time, acr, amr, create_time)
		VALUES ($1, $1, now(), 'urn:katra:acr:passkey', '{hwk}', now())`, grant)
}

func random(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}
