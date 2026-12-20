package login_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

var system = audit.Actor{Type: audit.ActorSystem}

// deviceEnv serves the login API and the OIDC endpoints together, on
// Katra's injectable clock.
type deviceEnv struct {
	*env
	dir   *directory.Directory
	clock time.Time
}

func newDeviceEnv(t *testing.T) *deviceEnv {
	t.Helper()
	st := storetest.Open(t)
	rec := audit.New(storetest.Quiet)
	keys := signingtest.New(st, storetest.Ring(t))
	if err := keys.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	e := &deviceEnv{dir: directory.New(st, rec), clock: time.Now()}
	sessions := session.NewManager(st, time.Hour, 24*time.Hour)
	p := oidc.New(oidc.Deps{
		Issuer: origin, Keys: keys, Directory: e.dir, Store: st, Sessions: sessions, Audit: rec, Log: storetest.Quiet,
		Now: func() time.Time { return e.clock }, Throttle: throttle.New(st),
	})
	mux := http.NewServeMux()
	p.Register(mux)
	login.New(login.Deps{
		Store: st, Sessions: sessions, Throttle: throttle.New(st), Audit: rec, Log: storetest.Quiet,
		Authorizations: p, Devices: p,
	}).Register(mux)
	srv := httptest.NewTLSServer(web.Middleware(web.Proxies{}, mux))
	t.Cleanup(srv.Close)
	e.env = &env{t: t, st: st, srv: srv, rec: rec}
	return e
}

// tv makes a device application under a policy of rules.
func (e *deviceEnv) tv(name string, rules ...access.Rule) directory.Application {
	e.t.Helper()
	ctx := context.Background()
	pol, err := e.dir.CreateAccessPolicy(ctx, system, directory.AccessPolicySpec{Name: name + "-policy", Rules: rules})
	if err != nil {
		e.t.Fatal(err)
	}
	app, err := e.dir.CreateApplication(ctx, system, directory.ApplicationSpec{
		Name: name, DisplayName: "The " + name, Type: directory.AppDevice, Scopes: []string{"openid", "profile"},
		AccessPolicyID: &pol.ID,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return app
}

// oauth posts a form to an OAuth endpoint as the device would.
func (e *deviceEnv) oauth(path string, form url.Values) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// start asks for a device authorization and returns the device and user codes.
func (e *deviceEnv) start(app directory.Application) (string, string) {
	e.t.Helper()
	status, out := e.oauth(oidc.DeviceAuthorizationPath, url.Values{"client_id": {app.ID.String()}, "scope": {"openid profile"}})
	dc, _ := out["device_code"].(string)
	uc, _ := out["user_code"].(string)
	if status != http.StatusOK || dc == "" || uc == "" {
		e.t.Fatalf("device authorization: %d %v", status, out)
	}
	return dc, uc
}

func (e *deviceEnv) poll(app directory.Application, deviceCode string) (int, map[string]any) {
	e.t.Helper()
	return e.oauth(oidc.TokenPath, url.Values{
		"grant_type": {directory.GrantDeviceCode}, "client_id": {app.ID.String()}, "device_code": {deviceCode},
	})
}

func (e *deviceEnv) wantPoll(app directory.Application, deviceCode, code string) {
	e.t.Helper()
	if status, out := e.poll(app, deviceCode); status != http.StatusBadRequest || out["error"] != code {
		e.t.Fatalf("poll: %d %v, want %s", status, out, code)
	}
}

// person makes an active user.
func (e *deviceEnv) person(name string) db.User {
	e.t.Helper()
	handle := make([]byte, 32)
	copy(handle, name)
	u, err := e.st.Queries().CreateUser(context.Background(), db.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Username: name, DisplayName: name, Status: "active", WebauthnHandle: handle,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// signIn puts a session for u, signed in at authTime, into b's cookie jar.
func (e *deviceEnv) signIn(b *browser, u db.User, assurance string, authTime time.Time) {
	e.t.Helper()
	token, hash := session.NewToken()
	if _, err := e.st.Queries().CreateSession(context.Background(), db.CreateSessionParams{
		ID: uuid.Must(uuid.NewV7()), TokenHash: hash, UserID: u.ID, Assurance: assurance, Amr: []string{"pwd", "otp", "mfa"},
		AuthTime: authTime, IdleExpiry: time.Now().Add(time.Hour), AbsoluteExpiry: time.Now().Add(time.Hour),
	}); err != nil {
		e.t.Fatal(err)
	}
	u2, _ := url.Parse(e.srv.URL)
	b.c.Jar.SetCookies(u2, []*http.Cookie{{Name: session.CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode}})
}

type deviceView struct {
	Application string   `json:"application"`
	Scopes      []string `json:"scopes"`
	UserCode    string   `json:"user_code"`
}

type deviceAnswer struct {
	Outcome string `json:"outcome"`
	ACR     string `json:"acr"`
}

func (b *browser) answer(code string, approve bool) (int, deviceAnswer, json.RawMessage) {
	b.e.t.Helper()
	status, raw := b.call(http.MethodPost, "/login/api/device/answer", map[string]any{"code": code, "approve": approve})
	var out deviceAnswer
	_ = json.Unmarshal(raw, &out)
	return status, out, raw
}

func TestIntegrationDeviceApproval(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	app := e.tv("tv", access.Rule{Effect: access.Allow, Everyone: true})
	dc, uc := e.start(app)
	e.wantPoll(app, dc, "authorization_pending")

	// Signed out: nothing is said about the code.
	b := e.browser()
	if status, raw := b.call(http.MethodPost, "/login/api/device", map[string]string{"code": uc}); status != http.StatusUnauthorized ||
		errType(raw) != "unauthenticated" {
		t.Fatalf("signed out: %d %s", status, raw)
	}

	e.signIn(b, e.person("ada"), session.AssuranceMFA, e.clock.Add(-time.Minute))
	// Typed in lower case without the hyphen, the code still names it.
	status, raw := b.call(http.MethodPost, "/login/api/device", map[string]string{"code": strings.ToLower(strings.ReplaceAll(uc, "-", ""))})
	var view deviceView
	if err := json.Unmarshal(raw, &view); err != nil || status != http.StatusOK || view.Application != "The tv" ||
		view.UserCode != uc || strings.Join(view.Scopes, " ") != "openid profile" {
		t.Fatalf("device request: %d %s", status, raw)
	}

	e.clock = e.clock.Add(5 * time.Second)
	e.wantPoll(app, dc, "authorization_pending")
	e.wantPoll(app, dc, "slow_down")

	if status, out, raw := b.answer(uc, true); status != http.StatusOK || out.Outcome != "approved" {
		t.Fatalf("approve: %d %s", status, raw)
	}
	e.clock = e.clock.Add(10 * time.Second)
	status, tok := e.poll(app, dc)
	if status != http.StatusOK || tok["access_token"] == nil || tok["id_token"] == nil || tok["token_type"] != "Bearer" {
		t.Fatalf("tokens: %d %v", status, tok)
	}
	// Single-use.
	e.wantPoll(app, dc, "invalid_grant")
	// Answered: the code is gone for people too.
	if status, _, raw := b.answer(uc, true); status != http.StatusNotFound || errType(raw) != "device_code_invalid" {
		t.Errorf("answering twice: %d %s", status, raw)
	}
	var n int
	if err := e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'device.authorize' AND result = 'success'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d approval events: %v", n, err)
	}

	// Denying.
	dc, uc = e.start(app)
	if status, out, raw := b.answer(uc, false); status != http.StatusOK || out.Outcome != "denied" {
		t.Fatalf("deny: %d %s", status, raw)
	}
	e.wantPoll(app, dc, "access_denied")

}

func TestIntegrationDeviceApprovalPolicy(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	u := e.person("ada")
	app := e.tv("tv", access.Rule{Effect: access.Allow, Everyone: true, Assurance: access.Passkey})
	b := e.browser()
	e.signIn(b, u, session.AssuranceMFA, e.clock.Add(-time.Minute))

	// A step-up: sign in with a passkey, then answer again.
	dc, uc := e.start(app)
	if status, out, raw := b.answer(uc, true); status != http.StatusOK || out.Outcome != "step_up" || out.ACR != "passkey" {
		t.Fatalf("step-up: %d %s", status, raw)
	}
	e.signIn(b, u, session.AssurancePasskey, e.clock.Add(time.Second))
	if status, out, raw := b.answer(uc, true); status != http.StatusOK || out.Outcome != "approved" {
		t.Fatalf("approve after step-up: %d %s", status, raw)
	}
	e.clock = e.clock.Add(10 * time.Second)
	if status, tok := e.poll(app, dc); status != http.StatusOK {
		t.Fatalf("tokens: %d %v", status, tok)
	}

	// Signing in again without reaching the level ends it: no loop.
	e.signIn(b, u, session.AssuranceMFA, e.clock.Add(-time.Minute))
	dc, uc = e.start(app)
	if _, out, raw := b.answer(uc, true); out.Outcome != "step_up" {
		t.Fatalf("step-up: %s", raw)
	}
	e.signIn(b, u, session.AssuranceMFA, e.clock.Add(time.Second))
	if status, _, raw := b.answer(uc, true); status != http.StatusForbidden || errType(raw) != "access_denied" {
		t.Fatalf("step-up not met: %d %s", status, raw)
	}
	e.wantPoll(app, dc, "access_denied")

	// A policy that denies.
	closed := e.tv("closed", access.Rule{Effect: access.Deny, Everyone: true})
	dc, uc = e.start(closed)
	if status, _, raw := b.answer(uc, true); status != http.StatusForbidden || errType(raw) != "access_denied" {
		t.Fatalf("denying policy: %d %s", status, raw)
	}
	e.wantPoll(closed, dc, "access_denied")

}

func TestIntegrationDeviceCodeThrottle(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	app := e.tv("tv", access.Rule{Effect: access.Allow, Everyone: true})
	_, uc := e.start(app)
	b := e.browser()
	e.signIn(b, e.person("ada"), session.AssuranceMFA, e.clock.Add(-time.Minute))
	for range login.DeviceCodeEntry.Max {
		if status, raw := b.call(http.MethodPost, "/login/api/device", map[string]string{"code": "BBBB-BBBB"}); status != http.StatusNotFound ||
			errType(raw) != "device_code_invalid" {
			t.Fatalf("wrong code: %d %s", status, raw)
		}
	}
	// Locked out, even for the right code, and for answers too.
	if status, raw := b.call(http.MethodPost, "/login/api/device", map[string]string{"code": uc}); status != http.StatusTooManyRequests ||
		errType(raw) != "too_many_attempts" {
		t.Fatalf("past the limit: %d %s", status, raw)
	}
	if status, _, raw := b.answer(uc, true); status != http.StatusTooManyRequests {
		t.Fatalf("answer past the limit: %d %s", status, raw)
	}

}
