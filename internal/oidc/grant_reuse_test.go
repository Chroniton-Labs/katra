package oidc_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// claims are the verified claims of a token c issued.
func (e *env) claims(c rp, token string) map[string]any {
	e.t.Helper()
	_, claims := e.verified(token, signing.Algorithm(c.app.SigningAlgorithm))
	return claims
}

// grantOf is the grant an access token c issued names.
func (e *env) grantOf(c rp, tok tokenResponse) string {
	e.t.Helper()
	g, _ := e.claims(c, tok.AccessToken)["grant_id"].(string)
	if g == "" {
		e.t.Fatal("access token names no grant")
	}
	return g
}

// sessionOf is the session a cookie belongs to.
func (e *env) sessionOf(cookie string) uuid.UUID {
	e.t.Helper()
	var id uuid.UUID
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT id FROM sessions WHERE token_hash = $1`,
		session.HashToken(cookie)).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// refreshed refreshes a token, which must work, and returns the new ones.
func (e *env) refreshed(c rp, tok tokenResponse) tokenResponse {
	e.t.Helper()
	status, next := e.refresh(c, tok.RefreshToken)
	if status != http.StatusOK {
		e.t.Fatalf("refresh: %d %+v", status, next)
	}
	return next
}

// wantSignIn checks the sign-in an access token and, if there is one, an ID
// token carry.
func (e *env) wantSignIn(c rp, tok tokenResponse, acr string, authTime time.Time, amr string) {
	e.t.Helper()
	at := e.claims(c, tok.AccessToken)
	if at["acr"] != acr || at["auth_time"] != float64(authTime.Unix()) {
		e.t.Errorf("access token sign-in %v %v, want %s %d", at["acr"], at["auth_time"], acr, authTime.Unix())
	}
	if tok.IDToken == "" {
		return
	}
	id := e.claims(c, tok.IDToken)
	got, _ := id["amr"].([]any)
	if id["acr"] != acr || id["auth_time"] != float64(authTime.Unix()) || len(got) == 0 || got[0] != amr {
		e.t.Errorf("ID token sign-in %v %v %v, want %s %d %s", id["acr"], id["auth_time"], id["amr"], acr, authTime.Unix(), amr)
	}
}

// An application that signs in silently on every page load holds one grant
// per browser session, with a refresh-token chain per authorization.
func TestIntegrationGrantPerSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.login(u)
	c := e.rp("app", nil)

	tabs := []tokenResponse{e.flow(c, cookie), e.flow(c, cookie), e.flow(c, cookie)}
	g := e.grantOf(c, tabs[0])
	for _, tok := range tabs[1:] {
		if e.grantOf(c, tok) != g {
			t.Fatal("a silent sign-in in the same session made a new grant")
		}
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE application_id = $1`, c.app.ID); n != 1 {
		t.Fatalf("%d grants, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM grant_authorizations WHERE grant_id = $1`, g); n != 3 {
		t.Errorf("%d authorizations on the grant, want 3", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'token.issue' AND result = 'success'
		AND details->>'grant_type' = 'authorization_code' AND details->>'grant_id' = $1`, g); n != 3 {
		t.Errorf("%d token.issue events for the grant, want one per authorization", n)
	}
	// Each chain rotates on its own.
	for i := range tabs {
		tabs[i] = e.refreshed(c, tabs[i])
		if e.grantOf(c, tabs[i]) != g {
			t.Fatal("a refresh moved to another grant")
		}
	}

	// A second browser session gets a grant of its own.
	elsewhere := e.flow(c, e.login(u))
	if e.grantOf(c, elsewhere) == g {
		t.Fatal("another session shares the grant")
	}

	// Offline grants are one per authorization, in the same session too.
	off1 := e.flow(c, cookie, "scope", "openid offline_access")
	off2 := e.flow(c, cookie, "scope", "openid offline_access")
	if o1, o2 := e.grantOf(c, off1), e.grantOf(c, off2); o1 == o2 || o1 == g {
		t.Fatal("offline authorizations share a grant")
	}

	// Other scopes make a grant of their own; the first keeps its scopes and
	// so does every chain on it. The same set in another order is the same
	// grant.
	narrow := e.flow(c, cookie, "scope", "openid")
	if e.grantOf(c, narrow) == g {
		t.Fatal("other scopes joined the grant")
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE id = $1 AND scopes = '{openid,profile}'`, g); n != 1 {
		t.Error("the grant's scopes changed")
	}
	tabs[0] = e.refreshed(c, tabs[0])
	narrow = e.refreshed(c, narrow)
	if tabs[0].Scope != "openid profile" || narrow.Scope != "openid" {
		t.Errorf("refreshed scopes %q and %q", tabs[0].Scope, narrow.Scope)
	}
	reordered := e.flow(c, cookie, "scope", "profile openid")
	if e.grantOf(c, reordered) != g {
		t.Error("the same scopes in another order made a new grant")
	}

	// Disconnecting revokes every grant for the application, and every token
	// stops working.
	n, err := e.p.DisconnectApplication(ctx, u.ID, c.app.ID, audit.Actor{Type: audit.ActorSystem}, "test")
	if err != nil || n != 5 {
		t.Fatalf("disconnect revoked %d grants (%v), want 5", n, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'reason' = 'test'`); n != 5 {
		t.Errorf("%d grant.revoke events, want one per grant", n)
	}
	for _, tok := range append(tabs, elsewhere, off1, off2, narrow, reordered) {
		wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+tok.AccessToken), http.StatusUnauthorized, "invalid_token")
		invalidGrant(t)(e.refresh(c, tok.RefreshToken))
	}

}

// A code that grants no scopes (no scope asked for) is redeemed like any
// other, and a second one in the session joins the same grant.
func TestIntegrationGrantPerSessionNoScopes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	first := e.flow(c, cookie, "scope", "", "nonce", "")
	second := e.flow(c, cookie, "scope", "", "nonce", "")
	if e.grantOf(c, first) != e.grantOf(c, second) {
		t.Fatal("a second authorization without scopes made a new grant")
	}
}

// Authorizations racing in one session make one grant between them.
func TestIntegrationGrantPerSessionConcurrent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	codes := make([]string, 8)
	for i := range codes {
		codes[i] = wantCode(t, e.authorize(authParams(c.app), cookie))
	}
	type result struct {
		status int
		tok    tokenResponse
	}
	results := make(chan result, len(codes))
	for _, code := range codes {
		go func() {
			status, tok := e.redeem(c, code)
			results <- result{status, tok}
		}()
	}
	grants := map[string]bool{}
	for range codes {
		r := <-results
		if r.status != http.StatusOK {
			t.Fatalf("redeem: %d %+v", r.status, r.tok)
		}
		grants[e.grantOf(c, r.tok)] = true
	}
	if len(grants) != 1 {
		t.Fatalf("tokens name %d grants, want 1", len(grants))
	}
	if n := e.count(`SELECT count(*) FROM grants`); n != 1 {
		t.Fatalf("%d grants, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM grant_authorizations`); n != len(codes) {
		t.Errorf("%d authorizations, want %d", n, len(codes))
	}

}

// A rotated-out refresh token coming back revokes the whole shared grant:
// every tab of the application in that session is signed out of it.
func TestIntegrationSharedGrantRefreshReuse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cookie := e.login(e.person("ada"))
	c := e.rp("app", nil)
	a, b := e.flow(c, cookie), e.flow(c, cookie)
	a2 := e.refreshed(c, a)
	invalidGrant(t)(e.refresh(c, a.RefreshToken))
	invalidGrant(t)(e.refresh(c, b.RefreshToken))
	invalidGrant(t)(e.refresh(c, a2.RefreshToken))
	for _, tok := range []tokenResponse{a2, b} {
		wantBearerError(t, e.userinfo(http.MethodGet, "Bearer "+tok.AccessToken), http.StatusUnauthorized, "invalid_token")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'grant.revoke' AND details->>'reason' = 'refresh token reused'`); n != 1 {
		t.Errorf("%d revocations audited", n)
	}

}

// Authorizations sharing a grant keep their own sign-ins: a step-up for
// one changes neither the other's refreshed tokens nor what its access token
// is allowed.
func TestIntegrationSharedGrantSignIns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withAPI(true)
	ctx := context.Background()
	u := e.person("ada")
	if _, err := e.dir.Grant(ctx, system, directory.Member{Kind: directory.MemberUser, ID: u.ID}, directory.RoleUserManager); err != nil {
		t.Fatal(err)
	}
	aTime := e.clock.Add(-10 * time.Minute).Truncate(time.Second)
	cookie := e.signIn(u, session.AssuranceMFA, aTime, nil)
	c := e.rp("app", nil)
	a := e.flow(c, cookie)
	consoleA := e.consoleSignIn(cookie).AccessToken

	// A step-up in the same session, with a passkey.
	aaguid := uuid.New()
	id := e.sessionOf(cookie)
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		cookie, err = session.NewManager(e.st, time.Hour, time.Hour).Elevate(ctx, q, id, session.AssurancePasskey, []string{"hwk", "user"}, &aaguid)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s, err := e.st.Queries().GetGrantSession(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	bTime := s.AuthTime
	b := e.flow(c, cookie, "nonce", "n-2")
	consoleB := e.consoleSignIn(cookie).AccessToken

	g := e.grantOf(c, a)
	if e.grantOf(c, b) != g {
		t.Fatal("the step-up made a new grant")
	}
	e.wantSignIn(c, a, "urn:katra:acr:mfa", aTime, "pwd")
	e.wantSignIn(c, b, "urn:katra:acr:passkey", bTime, "hwk")
	if e.claims(c, a.IDToken)["nonce"] != "n-1" || e.claims(c, b.IDToken)["nonce"] != "n-2" {
		t.Error("an ID token carries another authorization's nonce")
	}
	if n := e.count(`SELECT count(*) FROM grant_authorizations WHERE grant_id = $1 AND aaguid = $2`, g, aaguid); n != 1 {
		t.Error("the step-up's passkey model was not recorded")
	}
	if n := e.count(`SELECT count(*) FROM grant_authorizations WHERE grant_id = $1 AND aaguid IS NULL`, g); n != 1 {
		t.Error("the first authorization took the step-up's passkey model")
	}

	// Each chain refreshes with its own sign-in, again and again.
	for range 2 {
		a, b = e.refreshed(c, a), e.refreshed(c, b)
		e.wantSignIn(c, a, "urn:katra:acr:mfa", aTime, "pwd")
		e.wantSignIn(c, b, "urn:katra:acr:passkey", bTime, "hwk")
		if a.IDToken == "" || e.claims(c, a.IDToken)["nonce"] != nil {
			t.Error("a refreshed ID token carries a nonce")
		}
	}

	// The console's tokens share a grant too, and each is judged on its own
	// sign-in: the first still needs a step-up to write, the second not.
	if e.wantCall(http.MethodGet, "/me", consoleA, "", http.StatusOK, "")["acr"] != "urn:katra:acr:mfa" ||
		e.wantCall(http.MethodGet, "/me", consoleB, "", http.StatusOK, "")["acr"] != "urn:katra:acr:passkey" {
		t.Error("a console token carries the other's sign-in")
	}
	e.wantCall(http.MethodPost, "/groups", consoleA, `{"name":"friends"}`, http.StatusForbidden, "step-up-required")
	e.wantCall(http.MethodPost, "/groups", consoleB, `{"name":"friends"}`, http.StatusCreated, "")
	if n := e.count(`SELECT count(*) FROM grants WHERE application_id = $1`, directory.ConsoleID); n != 1 {
		t.Errorf("%d console grants, want 1", n)
	}

}

// Signing in again in the same browser carries the grant, with every chain
// on it, over to the new session, where the application's next
// authorization joins it.
func TestIntegrationSharedGrantCarryOver(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	aTime := e.clock.Add(-time.Minute).Truncate(time.Second)
	first := e.signIn(u, session.AssuranceMFA, aTime, nil)
	c := e.rp("app", nil)
	a1, a2 := e.flow(c, first), e.flow(c, first)
	g := e.grantOf(c, a1)

	// What the login app does when the same person signs in again.
	bTime := e.clock.Truncate(time.Second)
	second := e.signIn(u, session.AssurancePasskey, bTime, nil)
	old, renewed := e.sessionOf(first), e.sessionOf(second)
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.RevokeSession(ctx, db.RevokeSessionParams{ID: old, UserID: u.ID}); err != nil {
			return err
		}
		_, err := q.MoveSessionGrants(ctx, db.MoveSessionGrantsParams{OldSessionID: old, NewSessionID: renewed})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	a1, a2 = e.refreshed(c, a1), e.refreshed(c, a2)
	b := e.flow(c, second)
	if e.grantOf(c, b) != g {
		t.Fatal("the new session's authorization did not join the carried-over grant")
	}
	for range 2 {
		a1, a2, b = e.refreshed(c, a1), e.refreshed(c, a2), e.refreshed(c, b)
		e.wantSignIn(c, a1, "urn:katra:acr:mfa", aTime, "pwd")
		e.wantSignIn(c, a2, "urn:katra:acr:mfa", aTime, "pwd")
		e.wantSignIn(c, b, "urn:katra:acr:passkey", bTime, "hwk")
	}
	if n := e.count(`SELECT count(*) FROM grants WHERE session_id = $1 AND revoked_time IS NULL`, renewed); n != 1 {
		t.Errorf("%d live grants in the new session, want 1", n)
	}

}
