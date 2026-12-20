package login_test

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/totp"
)

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool().Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) scalar(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// grant stores a grant of a minimal application for user, bound to
// sessionID (nil for an offline or device grant).
func (e *env) grant(user uuid.UUID, sessionID *uuid.UUID) uuid.UUID {
	e.t.Helper()
	app := uuid.Must(uuid.NewV7())
	e.exec(`INSERT INTO applications (id, name, display_name, type, grant_types, scopes, token_endpoint_auth_method,
		signing_algorithm, access_token_lifetime, id_token_lifetime, refresh_token_lifetime, consent)
		VALUES ($1, $2, 'App', 'web', '{authorization_code}', '{openid}', 'client_secret_basic', 'RS256', 600, 600, 3600, 'implicit')`,
		app, "app-"+app.String()[24:])
	id := uuid.Must(uuid.NewV7())
	e.exec(`INSERT INTO grants (id, user_id, application_id, scopes, session_id, auth_time, acr, amr, create_time)
		VALUES ($1, $2, $3, '{openid}', $4, now(), 'urn:katra:acr:mfa', '{pwd}', now())`, id, user, app, sessionID)
	return id
}

func (e *env) liveSession(user uuid.UUID) uuid.UUID {
	e.t.Helper()
	var id uuid.UUID
	if err := e.st.Pool().QueryRow(context.Background(),
		`SELECT id FROM sessions WHERE user_id = $1 AND revoked_time IS NULL ORDER BY create_time DESC LIMIT 1`, user).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// Recovering an account revokes every grant the person holds, offline and
// device grants included, not only their sessions.
func TestIntegrationRecoveryRevokesGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	inv := e.bootstrap("ada")
	enrollWithPassword(t, e.browser(), inv.Token, "correct horse battery staple")
	u, _ := e.st.Queries().GetUserByUsername(ctx, "ada")
	s := e.liveSession(u.ID)
	e.grant(u.ID, &s)
	e.grant(u.ID, nil) // offline_access
	e.grant(u.ID, nil) // device flow

	var rec identity.Invitation
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		_, rec, err = identity.RecoverOwner(ctx, q, e.rec, "ada")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	enrollWithPassword(t, e.browser(), rec.Token, "another horse battery staple")
	if n := e.scalar(`SELECT count(*) FROM grants WHERE revoked_time IS NULL`); n != 0 {
		t.Errorf("%d grants survived recovery", n)
	}
	if n := e.scalar(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'reason' = 'account recovered'`); n != 3 {
		t.Errorf("%d revocations audited", n)
	}

}

// Signing in again as the same person carries the session's grants over;
// someone else signing in in that browser leaves them with the old session.
func TestIntegrationSignInAgainKeepsGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	inv := e.bootstrap("ada")
	b := e.browser()
	const pw = "correct horse battery staple"
	secret := enrollWithPassword(t, b, inv.Token, pw)
	u, _ := e.st.Queries().GetUserByUsername(ctx, "ada")
	first := e.liveSession(u.ID)
	g := e.grant(u.ID, &first)

	// prompt=login, max_age, a step-up: the login app signs in again.
	if code, body := b.call("POST", "/login/api/password", map[string]string{"username": "ada", "password": pw}); code != 200 {
		t.Fatalf("password: %d %s", code, body)
	}
	if code, body := b.call("POST", "/login/api/totp", map[string]string{"code": totp.Code(secret, totp.Step(time.Now()))}); code != 200 {
		t.Fatalf("totp: %d %s", code, body)
	}
	second := e.liveSession(u.ID)
	if second == first {
		t.Fatal("no new session")
	}
	if n := e.scalar(`SELECT count(*) FROM grants WHERE id = $1 AND session_id = $2 AND revoked_time IS NULL`, g, second); n != 1 {
		t.Fatal("the grant did not move to the new session")
	}

	// Another person signs in in the same browser.
	handle := make([]byte, 32)
	_, _ = rand.Read(handle)
	bob, err := e.st.Queries().CreateUser(ctx, db.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Username: "bob", DisplayName: "Bob", Status: identity.StatusInvited, WebauthnHandle: handle,
	})
	if err != nil {
		t.Fatal(err)
	}
	var bobInv identity.Invitation
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		bobInv, err = identity.Invite(ctx, q, e.rec, identity.PurposeEnroll, bob.ID, nil, audit.Actor{Type: audit.ActorSystem}, time.Hour)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	enrollWithPassword(t, b, bobInv.Token, pw)
	if n := e.scalar(`SELECT count(*) FROM grants WHERE id = $1 AND session_id = $2`, g, second); n != 1 {
		t.Error("someone else's sign-in took the grant")
	}
	if n := e.scalar(`SELECT count(*) FROM sessions WHERE id = $1 AND revoked_time IS NOT NULL`, second); n != 1 {
		t.Error("ada's session survived bob signing in")
	}

}
