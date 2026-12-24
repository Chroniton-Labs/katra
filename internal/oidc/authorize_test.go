package oidc_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/chroniton-labs/katra/internal/access"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/store/db"
)

const (
	redirectURI = "https://app.example/cb"
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func challengeOf(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// person makes an active user.
func (e *env) person(name string) db.User {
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

// signIn gives u a session that signed in at authTime, and returns its cookie.
func (e *env) signIn(u db.User, assurance string, authTime time.Time, aaguid *uuid.UUID) string {
	e.t.Helper()
	token, hash := session.NewToken()
	amr := []string{"pwd", "otp", "mfa"}
	if assurance == session.AssurancePasskey {
		amr = []string{"hwk", "user"}
	}
	if _, err := e.st.Queries().CreateSession(context.Background(), db.CreateSessionParams{
		ID: uuid.Must(uuid.NewV7()), TokenHash: hash, UserID: u.ID, Assurance: assurance, Amr: amr, AuthTime: authTime,
		// An hour from Katra's clock, which never runs behind the real one
		// in these tests: the session is live for both.
		IdleExpiry: e.clock.Add(time.Hour), AbsoluteExpiry: e.clock.Add(time.Hour), Aaguid: aaguid,
	}); err != nil {
		e.t.Fatal(err)
	}
	return token
}

func (e *env) policy(name string, hardware []uuid.UUID, rules ...access.Rule) *uuid.UUID {
	e.t.Helper()
	p, err := e.dir.CreateAccessPolicy(context.Background(), system, directory.AccessPolicySpec{
		Name: name, Rules: rules, HardwareAAGUIDs: hardware,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return &p.ID
}

var everyone = access.Rule{Effect: access.Allow, Everyone: true}

// app makes a web application anyone may use; mod adjusts it first.
func (e *env) app(name string, mod func(*directory.ApplicationSpec)) directory.Application {
	e.t.Helper()
	spec := directory.ApplicationSpec{
		Name: name, DisplayName: "The " + name, Type: directory.AppWeb, RedirectURIs: []string{redirectURI},
		AccessPolicyID: e.policy(name+"-policy", nil, everyone),
	}
	if mod != nil {
		mod(&spec)
	}
	a, err := e.dir.CreateApplication(context.Background(), system, spec)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func authParams(app directory.Application, extra ...string) url.Values {
	v := url.Values{
		"response_type": {"code"}, "client_id": {app.ID.String()}, "redirect_uri": {redirectURI},
		"scope": {"openid profile"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {challengeOf(verifier)}, "code_challenge_method": {"S256"},
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == "" {
			v.Del(extra[i])
		} else {
			v.Set(extra[i], extra[i+1])
		}
	}
	return v
}

// visit makes a browser request with cookie (if any) and returns the
// redirect it answers with.
func (e *env) visit(method, target string, form url.Values, cookie string) *url.URL {
	e.t.Helper()
	var req *http.Request
	if method == http.MethodPost {
		req = httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://app.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	} else {
		if form != nil {
			target += "?" + form.Encode()
		}
		req = httptest.NewRequestWithContext(context.Background(), method, target, nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	var cookies []string
	if cookie != "" {
		cookies = append(cookies, session.CookieName+"="+cookie)
	}
	// The browser keeps its binding cookie; a cross-site POST does not send
	// it (SameSite=Lax).
	if e.browser != "" && method == http.MethodGet {
		cookies = append(cookies, oidc.BrowserCookieName+"="+e.browser)
	}
	if len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidc.BrowserCookieName {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
				e.t.Errorf("binding cookie %+v", c)
			}
			e.browser = c.Value
		}
	}
	if rec.Code != http.StatusFound && rec.Code != http.StatusSeeOther {
		e.t.Fatalf("%s %s: status %d, want a redirect: %s", method, target, rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		e.t.Errorf("Cache-Control %q", cc)
	}
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) authorize(params url.Values, cookie string) *url.URL {
	e.t.Helper()
	return e.visit(http.MethodGet, oidc.AuthorizePath, params, cookie)
}

// atClient checks that u is a redirect to the application carrying state and
// iss, and returns its query.
func atClient(t *testing.T, u *url.URL, state string) url.Values {
	t.Helper()
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != redirectURI || q.Get("iss") != issuer || q.Get("state") != state {
		t.Fatalf("redirect %s: want %s with state %q and iss", u, redirectURI, state)
	}
	return q
}

func wantError(t *testing.T, u *url.URL, code string) {
	t.Helper()
	q := atClient(t, u, "st-1")
	if q.Get("error") != code || q.Get("code") != "" {
		t.Fatalf("redirect %s: want error %s", u, code)
	}
}

func wantCode(t *testing.T, u *url.URL) string {
	t.Helper()
	q := atClient(t, u, "st-1")
	if q.Get("code") == "" || q.Get("error") != "" {
		t.Fatalf("redirect %s: want a code", u)
	}
	return q.Get("code")
}

// handleFrom finds the request handle in a redirect to the login app.
func handleFrom(t *testing.T, u *url.URL) string {
	t.Helper()
	q := u.Query()
	if rt := q.Get("return_to"); rt != "" {
		r, err := url.Parse(rt)
		if err != nil || r.Path != oidc.ResumePath {
			t.Fatalf("return_to %q", rt)
		}
		q = r.Query()
	}
	h := q.Get("request")
	if h == "" {
		t.Fatalf("no request handle in %s", u)
	}
	return h
}

// wantSignIn checks u is the login app's sign-in page with these prompt and
// acr parameters, and returns the request handle.
func wantSignIn(t *testing.T, u *url.URL, prompt, acr string) string {
	t.Helper()
	q := u.Query()
	if u.Host != "" || u.Path != "/login/" || q.Get("prompt") != prompt || q.Get("acr") != acr {
		t.Fatalf("redirect %s: want sign-in with prompt %q acr %q", u, prompt, acr)
	}
	return handleFrom(t, u)
}

func resumePath(handle string) string {
	return oidc.ResumePath + "?" + url.Values{"request": {handle}}.Encode()
}

func (e *env) storedCode(code string) db.AuthorizationCode {
	e.t.Helper()
	h := sha256.Sum256([]byte(code))
	var c db.AuthorizationCode
	err := e.st.Pool().QueryRow(context.Background(),
		`SELECT id, code_hash, application_id, redirect_uri, code_challenge, scopes, nonce, session_id, user_id,
		        auth_time, acr, amr, create_time, expiry, used_time
		   FROM authorization_codes WHERE code_hash = $1`, h[:]).Scan(
		&c.ID, &c.CodeHash, &c.ApplicationID, &c.RedirectUri, &c.CodeChallenge, &c.Scopes, &c.Nonce, &c.SessionID,
		&c.UserID, &c.AuthTime, &c.Acr, &c.Amr, &c.CreateTime, &c.Expiry, &c.UsedTime)
	if err != nil {
		e.t.Fatalf("code not stored under its SHA-256: %v", err)
	}
	return c
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestIntegrationAuthorizeBeforeRedirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	app := e.app("wiki", nil)
	off := e.app("off", func(s *directory.ApplicationSpec) { s.Disabled = true })

	for name, tc := range map[string]struct {
		params url.Values
		reason string
	}{
		"no client_id":           {authParams(app, "client_id", ""), oidc.ReasonUnknownApplication},
		"malformed client_id":    {authParams(app, "client_id", "wiki"), oidc.ReasonUnknownApplication},
		"unknown client_id":      {authParams(app, "client_id", uuid.NewString()), oidc.ReasonUnknownApplication},
		"disabled application":   {authParams(off), oidc.ReasonUnknownApplication},
		"no redirect_uri":        {authParams(app, "redirect_uri", ""), oidc.ReasonRedirectURI},
		"unregistered redirect":  {authParams(app, "redirect_uri", "https://evil.example/cb"), oidc.ReasonRedirectURI},
		"redirect not exact":     {authParams(app, "redirect_uri", redirectURI+"?x=1"), oidc.ReasonRedirectURI},
		"bad redirect, bad type": {authParams(app, "redirect_uri", "https://evil.example/cb", "response_type", "token"), oidc.ReasonRedirectURI},
		"client_id twice": {func() url.Values {
			v := authParams(app)
			v.Add("client_id", app.ID.String())
			return v
		}(), oidc.ReasonInvalidRequest},
	} {
		u := e.authorize(tc.params, "")
		if u.Host != "" || u.Path != "/login/error" || u.Query().Get("reason") != tc.reason {
			t.Errorf("%s: redirected to %s, want the error page with %s", name, u, tc.reason)
		}
	}
	// A device application has no redirect URIs at all.
	dev, err := e.dir.CreateApplication(ctx, system, directory.ApplicationSpec{Name: "tv", Type: directory.AppDevice})
	if err != nil {
		t.Fatal(err)
	}
	if u := e.authorize(authParams(dev), ""); u.Path != "/login/error" {
		t.Errorf("device application: %s", u)
	}
	// An application created before its redirect URI is known signs nobody in.
	bare := e.app("bare", func(s *directory.ApplicationSpec) { s.RedirectURIs = nil })
	if u := e.authorize(authParams(bare), ""); u.Path != "/login/error" || u.Query().Get("reason") != oidc.ReasonRedirectURI {
		t.Errorf("application without redirect URIs: %s", u)
	}
	if n := e.count(`SELECT count(*) FROM authorization_requests`); n != 0 {
		t.Errorf("%d requests stored", n)
	}

}

func TestIntegrationAuthorizeErrorsAtRedirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	app := e.app("wiki", nil)
	for name, tc := range map[string]struct {
		params url.Values
		code   string
	}{
		"request object":     {authParams(app, "request", "eyJ..."), "request_not_supported"},
		"request_uri":        {authParams(app, "request_uri", "https://app.example/r"), "request_uri_not_supported"},
		"implicit":           {authParams(app, "response_type", "token"), "unsupported_response_type"},
		"no response_type":   {authParams(app, "response_type", ""), "invalid_request"},
		"fragment mode":      {authParams(app, "response_mode", "fragment"), "invalid_request"},
		"prompt none+login":  {authParams(app, "prompt", "none login"), "invalid_request"},
		"unknown prompt":     {authParams(app, "prompt", "create"), "invalid_request"},
		"negative max_age":   {authParams(app, "max_age", "-1"), "invalid_request"},
		"repeated parameter": {func() url.Values { v := authParams(app); v.Add("scope", "email"); return v }(), "invalid_request"},
	} {
		u := e.authorize(tc.params, "")
		q := atClient(t, u, "st-1")
		if q.Get("error") != tc.code || q.Get("error_description") == "" {
			t.Errorf("%s: %s, want %s", name, u, tc.code)
		}
	}
	// Without state, none comes back; iss always does.
	u := e.authorize(authParams(app, "state", "", "response_type", "token"), "")
	if q := u.Query(); q.Has("state") || q.Get("iss") != issuer {
		t.Errorf("no state: %s", u)
	}

}

func TestIntegrationAuthorizePKCE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.signIn(u, session.AssuranceMFA, e.clock.Add(-time.Minute), nil)
	spa := e.app("spa", func(s *directory.ApplicationSpec) { s.Type = directory.AppSPA })

	for _, params := range map[string]url.Values{
		"no challenge":             authParams(spa, "code_challenge", "", "code_challenge_method", ""),
		"plain":                    authParams(spa, "code_challenge_method", "plain", "code_challenge", verifier),
		"method defaults to plain": authParams(spa, "code_challenge_method", ""),
		"method alone":             authParams(spa, "code_challenge", ""),
		"not a SHA-256":            authParams(spa, "code_challenge", "short"),
	} {
		wantError(t, e.authorize(params, cookie), "invalid_request")
	}
	code := e.storedCode(wantCode(t, e.authorize(authParams(spa), cookie)))
	if code.CodeChallenge == nil || *code.CodeChallenge != challengeOf(verifier) {
		t.Errorf("challenge stored as %v", code.CodeChallenge)
	}

	// Only a web application may turn PKCE off.
	off := false
	_, err := e.dir.CreateApplication(ctx, system, directory.ApplicationSpec{
		Name: "spa2", Type: directory.AppSPA, RedirectURIs: []string{redirectURI}, RequirePKCE: &off,
	})
	var invalid *directory.InvalidError
	if !errors.As(err, &invalid) || invalid.Field != "require_pkce" {
		t.Fatalf("public client without PKCE: %v", err)
	}
	legacy := e.app("legacy", func(s *directory.ApplicationSpec) { s.RequirePKCE = &off })
	if legacy.PKCERequired() {
		t.Fatal("require_pkce not stored")
	}
	code = e.storedCode(wantCode(t, e.authorize(authParams(legacy, "code_challenge", "", "code_challenge_method", ""), cookie)))
	if code.CodeChallenge != nil {
		t.Errorf("challenge %v without one sent", *code.CodeChallenge)
	}
	// A challenge that is sent is kept, so the token endpoint holds the
	// client to it (no downgrade).
	code = e.storedCode(wantCode(t, e.authorize(authParams(legacy), cookie)))
	if code.CodeChallenge == nil || *code.CodeChallenge != challengeOf(verifier) {
		t.Errorf("sent challenge dropped: %v", code.CodeChallenge)
	}
	// And plain is refused even where PKCE is optional.
	wantError(t, e.authorize(authParams(legacy, "code_challenge_method", "plain"), cookie), "invalid_request")

}

func TestIntegrationAuthorizeCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	authTime := e.clock.Add(-time.Minute).Truncate(time.Microsecond)
	cookie := e.signIn(u, session.AssuranceMFA, authTime, nil)
	app := e.app("wiki", nil) // openid profile email

	// A form POST from the application's page lands on resume as a GET,
	// which carries the SameSite=Lax cookie.
	loc := e.visit(http.MethodPost, oidc.AuthorizePath, authParams(app, "scope", "openid groups profile unknown openid"), "")
	if loc.Path != oidc.ResumePath {
		t.Fatalf("POST: redirected to %s", loc)
	}
	code := wantCode(t, e.visit(http.MethodGet, loc.String(), nil, cookie))
	c := e.storedCode(code)
	if h := sha256.Sum256([]byte(code)); string(c.CodeHash) != string(h[:]) {
		t.Fatal("code hash")
	}
	if raw, _ := base64.RawURLEncoding.DecodeString(code); len(raw) != 32 {
		t.Errorf("code has %d bytes, want 32", len(raw))
	}
	if e.count(`SELECT count(*) FROM authorization_codes WHERE code_hash = $1`, []byte(code)) != 0 {
		t.Error("code stored in the clear")
	}
	if !c.Expiry.Equal(c.CreateTime.Add(60*time.Second)) || !c.CreateTime.Equal(e.clock.Truncate(time.Microsecond)) {
		t.Errorf("created %s, expires %s; clock %s", c.CreateTime, c.Expiry, e.clock)
	}
	if !slices.Equal(c.Scopes, []string{"openid", "profile"}) || c.Nonce == nil || *c.Nonce != "n-1" ||
		c.UserID != u.ID || c.ApplicationID != app.ID || c.RedirectUri != redirectURI || c.UsedTime != nil ||
		c.Acr != "urn:katra:acr:mfa" || !slices.Equal(c.Amr, []string{"pwd", "otp", "mfa"}) || !c.AuthTime.Equal(authTime) {
		t.Errorf("code row %+v", c)
	}
	// The request is spent: resuming it again gives no second code.
	if again := e.visit(http.MethodGet, loc.String(), nil, cookie); again.Path != "/login/error" ||
		again.Query().Get("reason") != oidc.ReasonRequestExpired {
		t.Errorf("resumed twice: %s", again)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.grant' AND result = 'success' AND actor_id = $1`, u.ID); n != 1 {
		t.Errorf("%d grant audit events", n)
	}

}

func TestIntegrationAuthorizeSignInAndExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	app := e.app("wiki", nil)

	// No session: to the login app, returning to resume.
	handle := wantSignIn(t, e.authorize(authParams(app), ""), "", "")
	cookie := e.signIn(u, session.AssuranceMFA, e.clock.Add(time.Second), nil)
	wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie))

	// A request waits 15 minutes on Katra's clock, then is gone.
	handle = wantSignIn(t, e.authorize(authParams(app), ""), "", "")
	e.clock = e.clock.Add(oidc.RequestLifetime)
	if u := e.visit(http.MethodGet, resumePath(handle), nil, cookie); u.Path != "/login/error" || u.Query().Get("reason") != oidc.ReasonRequestExpired {
		t.Errorf("expired request: %s", u)
	}
	if u := e.visit(http.MethodGet, resumePath("nonsense"), nil, cookie); u.Query().Get("reason") != oidc.ReasonRequestExpired {
		t.Errorf("unknown request: %s", u)
	}

}

func TestIntegrationAuthorizePromptNone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	cookie := e.signIn(u, session.AssuranceMFA, e.clock.Add(-time.Hour), nil)
	app := e.app("wiki", nil)
	strict := e.app("strict", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("passkeys", nil, access.Rule{Effect: access.Allow, Everyone: true, Assurance: access.Passkey})
	})
	explicit := e.app("third", func(s *directory.ApplicationSpec) { s.Consent = "explicit" })

	wantError(t, e.authorize(authParams(app, "prompt", "none"), ""), "login_required")
	wantError(t, e.authorize(authParams(app, "prompt", "none", "max_age", "0"), cookie), "login_required")
	wantError(t, e.authorize(authParams(app, "prompt", "none", "max_age", "60"), cookie), "login_required")
	wantError(t, e.authorize(authParams(strict, "prompt", "none"), cookie), "interaction_required")
	wantError(t, e.authorize(authParams(explicit, "prompt", "none"), cookie), "consent_required")
	wantCode(t, e.authorize(authParams(app, "prompt", "none"), cookie))

	// A disabled person's session no longer counts.
	if _, err := e.st.Queries().SetUserStatus(context.Background(), db.SetUserStatusParams{ID: u.ID, Status: "disabled"}); err != nil {
		t.Fatal(err)
	}
	wantError(t, e.authorize(authParams(app, "prompt", "none"), cookie), "login_required")
	wantSignIn(t, e.authorize(authParams(app), cookie), "", "")
	if n := e.count(`SELECT count(*) FROM authorization_codes`); n != 1 {
		t.Errorf("%d codes", n)
	}

}

func TestIntegrationAuthorizeFreshness(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	old := e.signIn(u, session.AssuranceMFA, e.clock.Add(-10*time.Minute), nil)
	app := e.app("wiki", nil)

	// select_account does nothing.
	wantCode(t, e.authorize(authParams(app, "prompt", "select_account"), old))
	wantCode(t, e.authorize(authParams(app, "max_age", "3600"), old))

	for _, extra := range [][]string{{"prompt", "login"}, {"max_age", "0"}, {"max_age", "60"}} {
		handle := wantSignIn(t, e.authorize(authParams(app, extra...), old), "login", "")
		// Resuming with the same old sign-in goes back to the login app.
		wantSignIn(t, e.visit(http.MethodGet, resumePath(handle), nil, old), "login", "")
		// A sign-in after the request satisfies it.
		e.clock = e.clock.Add(time.Second)
		fresh := e.signIn(u, session.AssuranceMFA, e.clock, nil)
		wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, fresh))
	}

}

func TestIntegrationAuthorizePolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.signIn(u, session.AssuranceMFA, e.clock.Add(-time.Minute), nil)

	g, err := e.dir.CreateGroup(ctx, system, directory.GroupSpec{Name: "kids"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.dir.AddMember(ctx, system, g.ID, directory.Member{Kind: directory.MemberUser, ID: u.ID}); err != nil {
		t.Fatal(err)
	}
	denied := e.app("adult", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("no-kids", nil, access.Rule{Effect: access.Deny, Groups: []uuid.UUID{g.ID}}, everyone)
	})
	wantError(t, e.authorize(authParams(denied), cookie), "access_denied")
	nobody := e.app("nobody", func(s *directory.ApplicationSpec) { s.AccessPolicyID = nil })
	wantError(t, e.authorize(authParams(nobody), cookie), "access_denied")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.grant' AND result = 'denied'`); n != 2 {
		t.Errorf("%d denials audited", n)
	}

	strict := e.app("strict", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("passkeys", nil, access.Rule{Effect: access.Allow, Groups: []uuid.UUID{g.ID}, Assurance: access.Passkey})
	})
	// Step-up: back to the login app with the level needed.
	handle := wantSignIn(t, e.authorize(authParams(strict), cookie), "login", "passkey")
	// Signing in again, still with a password, ends it: no loop.
	e.clock = e.clock.Add(time.Second)
	weak := e.signIn(u, session.AssuranceMFA, e.clock, nil)
	wantError(t, e.visit(http.MethodGet, resumePath(handle), nil, weak), "access_denied")

	// With a passkey it passes.
	handle = wantSignIn(t, e.authorize(authParams(strict), weak), "login", "passkey")
	e.clock = e.clock.Add(time.Second)
	strong := e.signIn(u, session.AssurancePasskey, e.clock, nil)
	c := e.storedCode(wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, strong)))
	if c.Acr != "urn:katra:acr:passkey" {
		t.Errorf("acr %s", c.Acr)
	}

	// Without a session, signing in first and stepping up after is allowed:
	// that first sign-in was not made for the step-up.
	handle = wantSignIn(t, e.authorize(authParams(strict), ""), "", "")
	e.clock = e.clock.Add(time.Second)
	first := e.signIn(u, session.AssuranceMFA, e.clock, nil)
	if h := wantSignIn(t, e.visit(http.MethodGet, resumePath(handle), nil, first), "login", "passkey"); h != handle {
		t.Error("step-up started a new request")
	}

}

// Katra does not verify attestation, so no passkey reaches hardware, not even
// one whose claimed AAGUID is on the list: the step-up ends in access_denied.
func TestIntegrationAuthorizeHardware(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.person("ada")
	key, other := uuid.New(), uuid.New()
	app := e.app("vault", func(s *directory.ApplicationSpec) {
		s.AccessPolicyID = e.policy("keys", []uuid.UUID{key}, access.Rule{Effect: access.Allow, Everyone: true, Assurance: access.Hardware})
	})
	synced := e.signIn(u, session.AssurancePasskey, e.clock.Add(-time.Minute), &other)
	handle := wantSignIn(t, e.authorize(authParams(app), synced), "login", "hardware")
	e.clock = e.clock.Add(time.Second)
	listed := e.signIn(u, session.AssurancePasskey, e.clock, &key)
	wantError(t, e.visit(http.MethodGet, resumePath(handle), nil, listed), "access_denied")
	wantSignIn(t, e.authorize(authParams(app), listed), "login", "hardware")
	// A session never claims hardware by itself.
	claimed := e.signIn(u, session.AssuranceHardware, e.clock.Add(-time.Minute), nil)
	wantSignIn(t, e.authorize(authParams(app), claimed), "login", "hardware")
	// acr_values cannot reach it either.
	other2 := e.app("plain", nil)
	wantSignIn(t, e.authorize(authParams(other2, "acr_values", "urn:katra:acr:hardware"), listed), "login", "hardware")

}

func TestIntegrationAuthorizeConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	cookie := e.signIn(u, session.AssuranceMFA, e.clock.Add(-time.Minute), nil)
	app := e.app("third", func(s *directory.ApplicationSpec) { s.Consent = "explicit" })
	actor := audit.Actor{Type: audit.ActorUser, ID: &u.ID}

	consentPage := func(loc *url.URL) string {
		t.Helper()
		if loc.Host != "" || loc.Path != "/login/consent" {
			t.Fatalf("redirect %s: want the consent page", loc)
		}
		return handleFrom(t, loc)
	}

	handle := consentPage(e.authorize(authParams(app), cookie))
	cr, err := e.p.ConsentRequest(ctx, handle, e.browser, u.ID)
	if err != nil || !cr.Needed || cr.Application != "The third" || !slices.Equal(cr.Scopes, []string{"openid", "profile"}) {
		t.Fatalf("consent request %+v, %v", cr, err)
	}
	// The sign-in page learns the application's name before anyone signs in,
	// in the browser that brought the request and no other.
	if name, icon, err := e.p.RequestApplication(ctx, handle, e.browser); err != nil || name != "The third" || icon != "" {
		t.Errorf("request application %q, %q, %v", name, icon, err)
	}
	for _, c := range [][2]string{{handle, "another browser"}, {handle, ""}, {"unknown", e.browser}, {"", e.browser}} {
		if name, _, err := e.p.RequestApplication(ctx, c[0], c[1]); !errors.Is(err, oidc.ErrNoRequest) || name != "" {
			t.Errorf("request application for %q from %q: %q, %v; want ErrNoRequest", c[0], c[1], name, err)
		}
	}
	if err := e.p.RecordConsent(ctx, handle, e.browser, u.ID, true, actor); err != nil {
		t.Fatal(err)
	}
	if cr, _ := e.p.ConsentRequest(ctx, handle, e.browser, u.ID); cr.Needed {
		t.Error("still needed after approving")
	}
	wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie))

	// Remembered for the same or fewer scopes...
	wantCode(t, e.authorize(authParams(app, "scope", "openid"), cookie))
	// ...asked again for more, and always under prompt=consent.
	consentPage(e.authorize(authParams(app, "scope", "openid email"), cookie))
	handle = consentPage(e.authorize(authParams(app, "prompt", "consent"), cookie))

	// Declining is access_denied.
	if err := e.p.RecordConsent(ctx, handle, e.browser, u.ID, false, actor); err != nil {
		t.Fatal(err)
	}
	wantError(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie), "access_denied")
	if _, err := e.p.ConsentRequest(ctx, handle, e.browser, u.ID); !errors.Is(err, oidc.ErrNoRequest) {
		t.Errorf("finished request: %v", err)
	}

	// An implicit application asks only under prompt=consent.
	first := e.app("first", nil)
	wantCode(t, e.authorize(authParams(first), cookie))
	consentPage(e.authorize(authParams(first, "prompt", "consent"), cookie))

	// Another person's answer does not count for this one.
	handle = consentPage(e.authorize(authParams(app, "prompt", "consent"), cookie))
	bob := e.person("bob")
	if err := e.p.RecordConsent(ctx, handle, e.browser, bob.ID, true, audit.Actor{Type: audit.ActorUser, ID: &bob.ID}); err != nil {
		t.Fatal(err)
	}
	consentPage(e.visit(http.MethodGet, resumePath(handle), nil, cookie))

	e.clock = e.clock.Add(oidc.RequestLifetime)
	if err := e.p.RecordConsent(ctx, handle, e.browser, u.ID, true, actor); !errors.Is(err, oidc.ErrNoRequest) {
		t.Errorf("expired request: %v", err)
	}
	if _, err := e.st.Queries().GetConsentScopes(ctx, db.GetConsentScopesParams{UserID: u.ID, ApplicationID: app.ID}); errors.Is(err, pgx.ErrNoRows) {
		t.Error("consent not remembered")
	}

}
