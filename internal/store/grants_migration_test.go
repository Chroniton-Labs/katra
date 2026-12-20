package store_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/migrations"
)

// Migration 18 moves each grant's sign-in to an authorization of its own and
// merges the live session-bound grants that now share a row, keeping every
// refresh-token chain working on the grant that stays.
func TestIntegrationGrantPerSessionMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(ctx, config.Database{URL: storetest.URL(t), RequirePostQuantum: true}, storetest.Quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, stdlib.OpenDBFromPool(s.Pool()), migrations.FS,
		goose.WithTableName("katra_schema_migrations"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if _, err := p.UpTo(ctx, 17); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := s.Pool().QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	random := func() []byte {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return b
	}
	user, app, sess := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	exec(`INSERT INTO users (id, username, username_key, display_name, status, webauthn_handle)
		VALUES ($1, 'ada', 'ada', 'Ada', 'active', $2)`, user, random())
	exec(`INSERT INTO applications (id, name, display_name, type, grant_types, scopes, token_endpoint_auth_method,
		signing_algorithm, access_token_lifetime, id_token_lifetime, refresh_token_lifetime, consent)
		VALUES ($1, 'app', 'App', 'web', '{authorization_code}', '{openid,profile}', 'client_secret_basic', 'RS256', 600, 600, 3600, 'implicit')`, app)
	exec(`INSERT INTO sessions (id, token_hash, user_id, assurance, amr, auth_time, idle_expiry, absolute_expiry)
		VALUES ($1, $2, $3, 'mfa', '{pwd}', now(), now() + interval '1 hour', now() + interval '1 hour')`, sess, random(), user)
	grant := func(scopes string, session *uuid.UUID, age, acr string) uuid.UUID {
		t.Helper()
		id := uuid.Must(uuid.NewV7())
		exec(`INSERT INTO grants (id, user_id, application_id, scopes, session_id, auth_time, acr, amr, create_time)
			VALUES ($1, $2, $3, $4, $5, now() - interval '`+age+`', $6, '{pwd}', now() - interval '`+age+`')`,
			id, user, app, scopes, session, acr)
		return id
	}
	refresh := func(grant uuid.UUID) {
		t.Helper()
		exec(`INSERT INTO refresh_tokens (id, token_hash, grant_id, create_time, expiry)
			VALUES ($1, $2, $3, now(), now() + interval '1 hour')`, uuid.Must(uuid.NewV7()), random(), grant)
	}
	// Three page loads in one session, one revoked grant there, one for
	// other scopes and an offline one.
	oldest := grant("{profile,openid}", &sess, "3 minutes", "urn:katra:acr:mfa")
	middle := grant("{openid,profile}", &sess, "2 minutes", "urn:katra:acr:mfa")
	newest := grant("{openid,profile}", &sess, "1 minute", "urn:katra:acr:passkey")
	revoked := grant("{openid,profile}", &sess, "4 minutes", "urn:katra:acr:mfa")
	exec(`UPDATE grants SET revoked_time = now() WHERE id = $1`, revoked)
	narrow := grant("{openid}", &sess, "1 minute", "urn:katra:acr:mfa")
	offline := grant("{openid,offline_access}", nil, "1 minute", "urn:katra:acr:mfa")
	for _, g := range []uuid.UUID{oldest, newest, offline} {
		refresh(g)
	}

	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	if n := count(`SELECT count(*) FROM grants WHERE revoked_time IS NULL`); n != 3 {
		t.Errorf("%d live grants, want 3 (the newest of the merged, the narrow and the offline one)", n)
	}
	if n := count(`SELECT count(*) FROM grants WHERE id = ANY($1) AND revoked_time IS NULL`, []uuid.UUID{newest, narrow, offline}); n != 3 {
		t.Error("the wrong grants stand")
	}
	if n := count(`SELECT count(*) FROM grants WHERE id = $1 AND scopes = '{openid,profile}'`, newest); n != 1 {
		t.Error("the merged grant's scopes are not sorted")
	}
	// Each authorization keeps its own sign-in; the merged ones move with
	// their refresh tokens.
	for g, acr := range map[uuid.UUID]string{oldest: "urn:katra:acr:mfa", middle: "urn:katra:acr:mfa", newest: "urn:katra:acr:passkey"} {
		if n := count(`SELECT count(*) FROM grant_authorizations WHERE id = $1 AND grant_id = $2 AND acr = $3`, g, newest, acr); n != 1 {
			t.Errorf("authorization %s did not move to the grant that stays with its sign-in", g)
		}
	}
	if n := count(`SELECT count(*) FROM refresh_tokens WHERE grant_id = $1 AND authorization_id = ANY($2)`, newest, []uuid.UUID{oldest, newest}); n != 2 {
		t.Errorf("%d refresh tokens on the grant that stays, want 2, each on its own chain", n)
	}
	if n := count(`SELECT count(*) FROM refresh_tokens WHERE grant_id = $1 AND authorization_id = $1`, offline); n != 1 {
		t.Error("the offline grant's refresh token lost its chain")
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND actor_type = 'system'
		AND target_id = ANY($1)`, []string{oldest.String(), middle.String()}); n != 2 {
		t.Errorf("%d merge revocations audited, want 2", n)
	}
	// From now on a second live grant for the session, application and
	// scopes is refused.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO grants (id, user_id, application_id, scopes, session_id, create_time)
		VALUES ($1, $2, $3, '{openid,profile}', $4, now())`, uuid.Must(uuid.NewV7()), user, app, sess); !store.IsUniqueViolation(err) {
		t.Errorf("a second live grant for the session: %v, want a unique violation", err)
	}

}
