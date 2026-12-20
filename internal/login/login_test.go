package login_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/login"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/passkey/passkeytest"
	"github.com/chroniton-labs/katra/internal/password"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/web"
)

const origin = "https://identity.example.com"

type env struct {
	t   *testing.T
	st  *store.Store
	srv *httptest.Server
	rec *audit.Recorder
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := storetest.Open(t)
	rec := audit.New(storetest.Quiet)
	u, _ := url.Parse(origin)
	pk, err := passkey.New("identity.example.com", "Katra", u, storetest.Ring(t)) // its own ring is fine
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	ring := storetest.Ring(t)
	login.New(login.Deps{
		Store: st, Sessions: session.NewManager(st, time.Hour, 24*time.Hour), Passkeys: pk,
		Passwords: password.NewHasher(password.Params{Memory: 1024, Time: 1, Threads: 1}, 4),
		Throttle:  throttle.New(st), Ring: ring, Audit: rec, Log: storetest.Quiet, Issuer: "Katra",
	}).Register(mux)
	srv := httptest.NewTLSServer(web.Middleware(web.Proxies{}, mux))
	t.Cleanup(srv.Close)
	return &env{t: t, st: st, srv: srv, rec: rec}
}

// browser is one cookie jar: one person's browser.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := *e.srv.Client() // a copy: srv.Client() is shared
	c.Jar = jar
	return &browser{e: e, c: &c}
}

func (b *browser) call(method, path string, body any) (int, json.RawMessage) {
	b.e.t.Helper()
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, b.e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func errType(body json.RawMessage) string {
	var e web.ErrorBody
	_ = json.Unmarshal(body, &e)
	return e.Error.Type
}

func (e *env) bootstrap(name string) identity.Invitation {
	e.t.Helper()
	var inv identity.Invitation
	ctx := context.Background()
	if err := e.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		_, inv, err = identity.Bootstrap(ctx, q, e.rec, name, "Ada Lovelace")
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return inv
}

func TestIntegrationEnrollSignOutSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	inv := e.bootstrap("ada")
	phone := passkeytest.New(origin)
	model := uuid.New()
	phone.AAGUID = model
	b := e.browser()

	// Not signed in yet.
	if code, body := b.call("GET", "/login/api/session", nil); code != 401 || errType(body) != "unauthenticated" {
		t.Fatalf("session before enrollment: %d %s", code, body)
	}

	// Open the invitation.
	code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": inv.Token})
	if code != 200 || !strings.Contains(string(body), `"purpose":"enroll"`) || !strings.Contains(string(body), `"username":"ada"`) {
		t.Fatalf("invitation: %d %s", code, body)
	}

	// Create a post-quantum passkey.
	code, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	if code != 200 {
		t.Fatalf("register begin: %d %s", code, opts)
	}
	cred, key, err := phone.Register(opts, passkeytest.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	code, body = b.call("POST", "/login/api/passkey/register/finish", map[string]any{"credential": cred, "nickname": "Phone"})
	if code != 200 || !strings.Contains(string(body), `"post_quantum":true`) {
		t.Fatalf("register finish: %d %s", code, body)
	}

	// Signed in, as an owner, at passkey assurance.
	code, body = b.call("GET", "/login/api/session", nil)
	if code != 200 || !strings.Contains(string(body), `"assurance":"passkey"`) || !strings.Contains(string(body), `"owner"`) {
		t.Fatalf("session after enrollment: %d %s", code, body)
	}
	u, _ := e.st.Queries().GetUserByUsername(context.Background(), "ada")
	if u.Status != identity.StatusActive {
		t.Fatalf("status after enrollment: %s", u.Status)
	}

	// The invitation is spent: another browser cannot use it.
	if code, body := e.browser().call("POST", "/login/api/invitation", map[string]string{"token": inv.Token}); code != 404 || errType(body) != "invitation_invalid" {
		t.Fatalf("reused invitation: %d %s", code, body)
	}

	// Sign out.
	// Keep a copy of the session cookie, as a thief would.
	su, _ := url.Parse(e.srv.URL)
	stolen := b.c.Jar.Cookies(su)
	if len(stolen) != 1 || stolen[0].Name != session.CookieName {
		t.Fatalf("cookies before signing out: %v", stolen)
	}
	if code, _ := b.call("POST", "/login/api/signout", map[string]any{}); code != 204 {
		t.Fatalf("sign out: %d", code)
	}
	if code, _ := b.call("GET", "/login/api/session", nil); code != 401 {
		t.Fatal("still signed in after signing out")
	}
	thief := e.browser()
	thief.c.Jar.SetCookies(su, stolen)
	if code, _ := thief.call("GET", "/login/api/session", nil); code != 401 {
		t.Fatal("a copy of the session cookie still works after signing out")
	}

	// Sign back in with the passkey, on a fresh browser.
	b2 := e.browser()
	code, opts = b2.call("POST", "/login/api/passkey/signin/begin", map[string]any{"conditional": true})
	if code != 200 || !strings.Contains(string(opts), `"mediation":"conditional"`) {
		t.Fatalf("sign-in begin: %d %s", code, opts)
	}
	assertion, err := phone.SignIn(opts, key)
	if err != nil {
		t.Fatal(err)
	}
	code, body = b2.call("POST", "/login/api/passkey/signin/finish", map[string]any{"credential": assertion})
	if code != 200 || !strings.Contains(string(body), `"username":"ada"`) {
		t.Fatalf("sign-in finish: %d %s", code, body)
	}
	if code, _ := b2.call("GET", "/login/api/session", nil); code != 200 {
		t.Fatal("not signed in after passkey sign-in")
	}
	// Both sessions, from enrollment and from signing in, know the passkey's
	// model, so a policy's hardware list can decide on it.
	var withModel int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id = $1 AND aaguid = $2`, u.ID, model).Scan(&withModel); err != nil || withModel != 2 {
		t.Fatalf("%d sessions with the passkey's AAGUID, %v", withModel, err)
	}

	// A replayed assertion (same challenge, flow already used) fails.
	if code, body := b2.call("POST", "/login/api/passkey/signin/finish", map[string]any{"credential": assertion}); code != 409 || errType(body) != "flow_expired" {
		t.Fatalf("replayed assertion: %d %s", code, body)
	}

	// The audit log has the story.
	events, _ := e.st.Queries().ListAuditEvents(context.Background(), 50)
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Action+"/"+ev.Result] = true
	}
	for _, want := range []string{"installation.bootstrap/success", "user.enroll/success", "session.end/success", "session.create/success"} {
		if !seen[want] {
			t.Errorf("audit log lacks %s (have %v)", want, seen)
		}
	}

}

func TestIntegrationLoginRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	inv := e.bootstrap("ada")
	b := e.browser()

	if code, body := b.call("POST", "/login/api/invitation", map[string]string{"token": "made-up"}); code != 404 || errType(body) != "invitation_invalid" {
		t.Fatalf("made-up invitation: %d %s", code, body)
	}
	// No flow: registration cannot start.
	if code, body := b.call("POST", "/login/api/passkey/register/begin", map[string]any{}); code != 409 || errType(body) != "flow_expired" {
		t.Fatalf("register without flow: %d %s", code, body)
	}

	// A passkey nobody registered.
	stranger := passkeytest.New(origin)
	_, _ = b.call("POST", "/login/api/invitation", map[string]string{"token": inv.Token})
	_, opts := b.call("POST", "/login/api/passkey/register/begin", map[string]any{})
	_, unregistered, _ := stranger.Register(opts, passkeytest.ES256) // never finished
	_, opts = b.call("POST", "/login/api/passkey/signin/begin", map[string]any{})
	assertion, _ := stranger.SignIn(opts, unregistered)
	if code, body := b.call("POST", "/login/api/passkey/signin/finish", map[string]any{"credential": assertion}); code != 401 || errType(body) != "passkey_unknown" {
		t.Fatalf("unregistered passkey: %d %s", code, body)
	}

	// Cross-site and non-JSON requests never reach a handler.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.srv.URL+"/login/api/passkey/signin/begin", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site request: %d", resp.StatusCode)
	}
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, e.srv.URL+"/login/api/signout", strings.NewReader("a=b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("form post: %d", resp.StatusCode)
	}

	events, _ := e.st.Queries().ListAuditEvents(context.Background(), 50)
	failed := 0
	for _, ev := range events {
		if ev.Action == "session.create" && ev.Result == "failure" {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("%d failed sign-ins audited, want 1", failed)
	}

}
