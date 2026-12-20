package session_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/web"
)

func newUser(t *testing.T, s *store.Store, name string) db.User {
	t.Helper()
	id, _ := uuid.NewV7()
	handle := make([]byte, 32)
	_, _ = rand.Read(handle)
	u, err := s.Queries().CreateUser(context.Background(), db.CreateUserParams{
		ID: id, Username: name, Status: "active", WebauthnHandle: handle,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func withCookie(name, token string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: name, Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return r
}

func TestIntegrationSessions(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()
	m := session.NewManager(s, time.Hour, 24*time.Hour)
	u := newUser(t, s, "Ada")
	client := web.Client{Addr: netip.MustParseAddr("192.0.2.1"), UserAgent: "test"}

	var token string
	err := s.InTx(ctx, func(q *db.Queries) error {
		var err error
		token, _, err = m.Create(ctx, q, u.ID, session.AssuranceMFA, []string{"pwd", "otp"}, nil, client)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := m.Lookup(ctx, withCookie(session.CookieName, token))
	if err != nil || got.UserID != u.ID || got.SourceAddr != "192.0.2.1" {
		t.Fatalf("Lookup = %+v, %v", got, err)
	}
	// The database holds a hash, never the token.
	if string(got.TokenHash) == token {
		t.Fatal("token stored in the clear")
	}
	if _, err := m.Lookup(ctx, withCookie(session.CookieName, "forged")); !errors.Is(err, session.ErrNoSession) {
		t.Fatalf("forged token: %v", err)
	}
	if _, err := m.Lookup(ctx, httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)); !errors.Is(err, session.ErrNoSession) {
		t.Fatalf("no cookie: %v", err)
	}

	// Step-up rotates the token: the old one stops working.
	var elevated string
	stepUpKey := uuid.New()
	if err := s.InTx(ctx, func(q *db.Queries) error {
		var err error
		elevated, err = m.Elevate(ctx, q, got.ID, session.AssurancePasskey, []string{"hwk", "user"}, &stepUpKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Lookup(ctx, withCookie(session.CookieName, token)); !errors.Is(err, session.ErrNoSession) {
		t.Fatal("pre-step-up token still works")
	}
	// The step-up's passkey replaces the AAGUID the session started with.
	if up, err := m.Lookup(ctx, withCookie(session.CookieName, elevated)); err != nil || up.Assurance != session.AssurancePasskey ||
		up.Aaguid == nil || *up.Aaguid != stepUpKey {
		t.Fatalf("elevated session: %+v, %v", up, err)
	}

	// Disabling the person ends the session.
	if _, err := s.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: u.ID, Status: "disabled"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Lookup(ctx, withCookie(session.CookieName, elevated)); !errors.Is(err, session.ErrNoSession) {
		t.Fatal("disabled person still signed in")
	}
	if _, err := s.Queries().SetUserStatus(ctx, db.SetUserStatusParams{ID: u.ID, Status: "active"}); err != nil {
		t.Fatal(err)
	}

	// Revoking, only by its owner.
	other := newUser(t, s, "Grace")
	if n, _ := s.Queries().RevokeSession(ctx, db.RevokeSessionParams{ID: got.ID, UserID: other.ID}); n != 0 {
		t.Fatal("someone else revoked the session")
	}
	if n, _ := s.Queries().RevokeSession(ctx, db.RevokeSessionParams{ID: got.ID, UserID: u.ID}); n != 1 {
		t.Fatal("owner could not revoke")
	}
	if _, err := m.Lookup(ctx, withCookie(session.CookieName, elevated)); !errors.Is(err, session.ErrNoSession) {
		t.Fatal("revoked session still works")
	}

}

func TestIntegrationSessionExpiry(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()
	u := newUser(t, s, "Ada")
	m := session.NewManager(s, time.Millisecond, time.Hour)
	var token string
	_ = s.InTx(ctx, func(q *db.Queries) error {
		var err error
		token, _, err = m.Create(ctx, q, u.ID, session.AssuranceMFA, []string{"pwd"}, nil, web.Client{})
		return err
	})
	time.Sleep(20 * time.Millisecond)
	if _, err := m.Lookup(ctx, withCookie(session.CookieName, token)); !errors.Is(err, session.ErrNoSession) {
		t.Fatal("idle-expired session still works")
	}

}

func TestIntegrationFlows(t *testing.T) {
	t.Parallel()
	s := storetest.Open(t)
	ctx := context.Background()
	m := session.NewManager(s, time.Hour, 24*time.Hour)
	u := newUser(t, s, "Ada")

	var token string
	var f session.Flow
	err := s.InTx(ctx, func(q *db.Queries) error {
		var err error
		token, f, err = m.StartFlow(ctx, q, session.FlowSignIn, nil, nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	f.UserID = &u.ID
	f.State.Proven = []string{"password"}
	if err := m.SaveFlow(ctx, s.Queries(), f); err != nil {
		t.Fatal(err)
	}
	got, err := m.LookupFlow(ctx, withCookie(session.FlowCookieName, token))
	if err != nil || *got.UserID != u.ID || len(got.State.Proven) != 1 || got.Kind != session.FlowSignIn {
		t.Fatalf("LookupFlow = %+v, %v", got, err)
	}
	// A session cookie is not a flow cookie.
	if _, err := m.LookupFlow(ctx, withCookie(session.CookieName, token)); !errors.Is(err, session.ErrNoFlow) {
		t.Fatal("flow found through the session cookie name")
	}
	if err := m.EndFlow(ctx, s.Queries(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LookupFlow(ctx, withCookie(session.FlowCookieName, token)); !errors.Is(err, session.ErrNoFlow) {
		t.Fatal("ended flow still found")
	}

}

func TestCookies(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	session.SetCookie(rec, session.CookieName, "tok", time.Hour)
	c := rec.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("cookie attributes: %+v", c)
	}

}
