package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/session"
)

func wantErrorPage(t *testing.T, u *url.URL, reason string) {
	t.Helper()
	if u.Host != "" || u.Path != "/login/error" || u.Query().Get("reason") != reason {
		t.Fatalf("redirected to %s, want the error page with %s", u, reason)
	}
}

// A request handle works only in the browser that started it.
func TestIntegrationAuthorizeBrowserBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	app := e.app("third", func(s *directory.ApplicationSpec) { s.Consent = "explicit" })
	handle := wantSignIn(t, e.authorize(authParams(app), ""), "", "")
	mine := e.browser
	if mine == "" {
		t.Fatal("no binding cookie set")
	}
	cookie := e.signIn(u, session.AssuranceMFA, e.clock, nil)

	// Another browser, or none, finds no request; it is audited and left alone.
	foreign, _ := session.NewToken()
	for _, other := range []string{"", foreign} {
		e.browser = other
		wantErrorPage(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie), oidc.ReasonRequestExpired)
		if _, err := e.p.ConsentRequest(ctx, handle, other, u.ID); !errors.Is(err, oidc.ErrNoRequest) {
			t.Errorf("consent page in another browser: %v", err)
		}
		if err := e.p.RecordConsent(ctx, handle, other, u.ID, true, audit.Actor{Type: audit.ActorUser, ID: &u.ID}); !errors.Is(err, oidc.ErrNoRequest) {
			t.Errorf("consent answer from another browser: %v", err)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.resume' AND result = 'denied'`); n != 6 {
		t.Errorf("%d refusals audited", n)
	}

	// The browser that started it carries on; a second request there keeps
	// the same binding, so both tabs work.
	e.browser = mine
	wantSignIn(t, e.authorize(authParams(app), ""), "", "")
	if e.browser != mine {
		t.Error("a second request replaced the binding")
	}
	if _, err := e.p.ConsentRequest(ctx, handle, mine, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.p.RecordConsent(ctx, handle, mine, u.ID, true, audit.Actor{Type: audit.ActorUser, ID: &u.ID}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie))

	// A cross-site POST cannot send the cookie, so it gets a binding of its
	// own, which the GET that follows carries.
	loc := e.visit(http.MethodPost, oidc.AuthorizePath, authParams(e.app("first", nil)), "")
	if e.browser == mine {
		t.Error("POST did not bind the browser")
	}
	wantCode(t, e.visit(http.MethodGet, loc.String(), nil, cookie))

}

// Resuming applies the application's settings as they are now.
func TestIntegrationResumeRechecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	u := e.person("ada")
	update := func(app directory.Application, mod func(*directory.ApplicationSpec)) {
		t.Helper()
		spec := app.ApplicationSpec
		mod(&spec)
		if _, err := e.dir.UpdateApplication(ctx, system, app.ID, app.Version, spec); err != nil {
			t.Fatal(err)
		}
	}

	// A scope removed while the person signed in is not granted.
	app := e.app("wiki", nil)
	handle := wantSignIn(t, e.authorize(authParams(app, "scope", "openid profile email"), ""), "", "")
	update(app, func(s *directory.ApplicationSpec) { s.Scopes = []string{"openid", "email"} })
	cookie := e.signIn(u, session.AssuranceMFA, e.clock, nil)
	if c := e.storedCode(wantCode(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie))); len(c.Scopes) != 2 ||
		c.Scopes[0] != "openid" || c.Scopes[1] != "email" {
		t.Errorf("scopes %v", c.Scopes)
	}

	// PKCE turned on while the person signed in.
	lax := e.app("lax", func(s *directory.ApplicationSpec) { s.RequirePKCE = new(bool) })
	handle = wantSignIn(t, e.authorize(authParams(lax, "code_challenge", "", "code_challenge_method", ""), ""), "", "")
	update(lax, func(s *directory.ApplicationSpec) { s.RequirePKCE = nil })
	wantError(t, e.visit(http.MethodGet, resumePath(handle), nil, cookie), "invalid_request")

	// The application disabled, or the redirect URI removed: audited, and the
	// request is gone.
	for name, mod := range map[string]func(*directory.ApplicationSpec){
		"disabled":     func(s *directory.ApplicationSpec) { s.Disabled = true },
		"redirect URI": func(s *directory.ApplicationSpec) { s.RedirectURIs = []string{"https://app.example/other"} },
	} {
		a := e.app("app-"+map[string]string{"disabled": "off", "redirect URI": "moved"}[name], nil)
		handle := wantSignIn(t, e.authorize(authParams(a), ""), "", "")
		update(a, mod)
		u := e.visit(http.MethodGet, resumePath(handle), nil, cookie)
		if u.Path != "/login/error" {
			t.Fatalf("%s: %s", name, u)
		}
		if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.grant' AND result = 'failure'
			AND target_id = $1 AND details->>'reason' LIKE 'before redirect:%'`, a.ID.String()); n != 1 {
			t.Errorf("%s: %d failures audited", name, n)
		}
		if n := e.count(`SELECT count(*) FROM authorization_requests WHERE application_id = $1`, a.ID); n != 0 {
			t.Errorf("%s: request kept", name)
		}
	}

}

func TestIntegrationAuthorizeThrottle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	app := e.app("wiki", nil)

	// Parameter errors from callers without a session are not audited.
	wantError(t, e.authorize(authParams(app, "response_type", "token"), ""), "unsupported_response_type")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.grant'`); n != 0 {
		t.Errorf("%d anonymous parameter errors audited", n)
	}
	// Echoed parameter names never reach the redirect or the log.
	v := authParams(app)
	v.Add("\x00evil-name", "a")
	v.Add("\x00evil-name", "b")
	if d := e.authorize(v, "").Query().Get("error_description"); d != "A parameter was sent more than once." {
		t.Errorf("description %q", d)
	}

	// 60 anonymous requests per address in 15 minutes, counting those two.
	for i := 2; i < int(oidc.AnonymousAuthorize.Max); i++ {
		wantSignIn(t, e.authorize(authParams(app), ""), "", "")
	}
	wantErrorPage(t, e.authorize(authParams(app), ""), oidc.ReasonUnavailable)
	if n := e.count(`SELECT count(*) FROM authorization_requests`); n != int(oidc.AnonymousAuthorize.Max)-2 {
		t.Errorf("%d requests stored", n)
	}
	// Someone signed in is not held back.
	cookie := e.signIn(e.person("ada"), session.AssuranceMFA, e.clock.Add(-time.Minute), nil)
	wantCode(t, e.authorize(authParams(app), cookie))
	// A signed-in caller's parameter errors are audited.
	wantError(t, e.authorize(authParams(app, "response_type", "token"), cookie), "unsupported_response_type")
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'authorization.grant' AND result = 'failure'`); n != 1 {
		t.Errorf("%d signed-in parameter errors audited", n)
	}

}
