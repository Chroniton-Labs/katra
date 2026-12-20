package login_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/login"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing/signingtest"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

// The logout confirmation page, with the logout endpoint behind it: the
// person confirms, the session ends with its grants, and resuming sends the
// browser back to the application.
func TestIntegrationLogoutConfirmation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.Open(t)
	rec := audit.New(storetest.Quiet)
	ring := storetest.Ring(t)
	keys := signingtest.New(st, ring)
	if err := keys.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	dir := directory.New(st, rec)
	sessions := session.NewManager(st, time.Hour, 24*time.Hour)
	provider := oidc.New(oidc.Deps{
		Issuer: origin, Keys: keys, Directory: dir, Store: st, Sessions: sessions, Audit: rec, Log: storetest.Quiet,
		Throttle: throttle.New(st), Ring: ring,
	})
	mux := http.NewServeMux()
	provider.Register(mux)
	login.New(login.Deps{
		Store: st, Sessions: sessions, Throttle: throttle.New(st), Audit: rec, Log: storetest.Quiet, Logouts: provider,
	}).Register(mux)
	srv := httptest.NewTLSServer(web.Middleware(web.Proxies{}, mux))
	t.Cleanup(srv.Close)
	e := &env{t: t, st: st, srv: srv, rec: rec}
	b := e.browser()
	b.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	system := audit.Actor{Type: audit.ActorSystem}
	policy, err := dir.CreateAccessPolicy(ctx, system, directory.AccessPolicySpec{
		Name: "everyone", Rules: []access.Rule{{Effect: access.Allow, Everyone: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	app, err := dir.CreateApplication(ctx, system, directory.ApplicationSpec{
		Name: "notes", DisplayName: "Notes", Type: directory.AppWeb, RedirectURIs: []string{"https://notes.example/cb"},
		PostLogoutRedirectURIs: []string{"https://notes.example/bye"}, AccessPolicyID: &policy.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Ada's browser is signed in, with a grant bound to the session and an
	// offline one.
	q := st.Queries()
	u, err := q.CreateUser(ctx, db.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Username: "ada", DisplayName: "Ada", Status: "active", WebauthnHandle: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() db.Session {
		t.Helper()
		token, hash := session.NewToken()
		s, err := q.CreateSession(ctx, db.CreateSessionParams{
			ID: uuid.Must(uuid.NewV7()), TokenHash: hash, UserID: u.ID, Assurance: session.AssurancePasskey,
			Amr: []string{"hwk"}, AuthTime: time.Now(), IdleExpiry: time.Now().Add(time.Hour),
			AbsoluteExpiry: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		base, _ := url.Parse(srv.URL)
		b.c.Jar.SetCookies(base, []*http.Cookie{{
			Name: session.CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		}})
		return s
	}
	s := signIn()
	grant := func(sessionID *uuid.UUID) uuid.UUID {
		t.Helper()
		id := uuid.Must(uuid.NewV7())
		if err := q.CreateGrant(ctx, db.CreateGrantParams{
			ID: id, UserID: u.ID, ApplicationID: app.ID, Scopes: []string{"openid"}, SessionID: sessionID,
			AuthTime: s.AuthTime, Acr: "urn:katra:acr:passkey", Amr: []string{"hwk"}, CreateTime: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	online, offline := grant(&s.ID), grant(nil)

	// No id_token_hint: the logout endpoint asks.
	status, location := b.get(oidc.LogoutPath + "?" + url.Values{
		"client_id": {app.ID.String()}, "post_logout_redirect_uri": {"https://notes.example/bye"}, "state": {"st"},
	}.Encode())
	loc, _ := url.Parse(location)
	request := loc.Query().Get("request")
	if loc.Path != "/login/logout" || request == "" {
		t.Fatalf("logout endpoint answered %d %s, want the confirmation page", status, loc)
	}
	var lr struct {
		Application string `json:"application"`
		SignedIn    bool   `json:"signed_in"`
	}
	status, body := b.call(http.MethodGet, "/login/api/logout?"+url.Values{"request": {request}}.Encode(), nil)
	if err := json.Unmarshal(body, &lr); status != http.StatusOK || err != nil || lr.Application != "Notes" || !lr.SignedIn {
		t.Fatalf("logout request: %d %s", status, body)
	}

	// An expired or forged request changes nothing.
	if status, body := b.call(http.MethodPost, "/login/api/logout", map[string]string{"request": "forged"}); status != http.StatusNotFound ||
		errType(body) != "request_expired" {
		t.Fatalf("forged request: %d %s", status, body)
	}
	if status, body := b.call(http.MethodGet, "/login/api/logout?request=forged", nil); status != http.StatusNotFound {
		t.Fatalf("forged request: %d %s", status, body)
	}

	// Confirming signs the browser out and revokes the session's grants.
	if status, body := b.call(http.MethodPost, "/login/api/logout", map[string]string{"request": request}); status != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", status, body)
	}
	if _, err := q.GetLiveSession(ctx, s.TokenHash); err == nil {
		t.Fatal("the session survived")
	}
	for id, revoked := range map[uuid.UUID]bool{online: true, offline: false} {
		g, err := q.GetGrant(ctx, id)
		if err != nil || (g.RevokedTime != nil) != revoked {
			t.Fatalf("grant %s revoked %v, want %v (%v)", id, g.RevokedTime, revoked, err)
		}
	}
	var n int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'session.end' AND actor_id = $1
		AND details->>'application_id' = $2`, u.ID, app.ID.String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d session.end events, %v", n, err)
	}

	// Resuming returns to the application with its state.
	if status, got := b.get(oidc.LogoutResumePath + "?" + url.Values{"request": {request}}.Encode()); got != "https://notes.example/bye?state=st" {
		t.Fatalf("resume answered %d %q", status, got)
	}

	// Signed out, the page has nothing to ask; confirming again is harmless.
	status, body = b.call(http.MethodGet, "/login/api/logout", nil)
	if err := json.Unmarshal(body, &lr); status != http.StatusOK || err != nil || lr.Application != "" || lr.SignedIn {
		t.Fatalf("signed out: %d %s", status, body)
	}
	if status, body := b.call(http.MethodPost, "/login/api/logout", map[string]string{}); status != http.StatusNoContent {
		t.Fatalf("confirm when signed out: %d %s", status, body)
	}

	// The browser's own sign-out, with no application asking.
	s = signIn()
	if status, body := b.call(http.MethodPost, "/login/api/logout", map[string]string{}); status != http.StatusNoContent {
		t.Fatalf("plain sign-out: %d %s", status, body)
	}
	if _, err := q.GetLiveSession(ctx, s.TokenHash); err == nil {
		t.Fatal("the session survived a plain sign-out")
	}

}

// get makes a top-level navigation and returns its status and Location,
// unfollowed.
func (b *browser) get(path string) (int, string) {
	b.e.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, b.e.srv.URL+path, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode, res.Header.Get("Location")
}
